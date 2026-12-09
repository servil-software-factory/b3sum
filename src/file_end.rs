//! Unified file-end, descriptor-identity, and bounded-read state machines for `b3sum` (#468).
//!
//! Ordinary reading paths in `b3sum` share three invariants enforced here
//! (memory-mapped paths hash the mapped extent, and `--outboard` streams
//! non-mapped inputs in bounded groups while retaining only the tree nodes —
//! see `crate::outboard`):
//! 1. **Only a waiting read returning 0 ends a file.** A non-blocking cache
//!    probe (`RWF_NOWAIT`) returning `0` or an error (such as `EAGAIN` or
//!    sandbox `EPERM`) never ends a file; a real blocking read error (`EIO`,
//!    etc.) is propagated rather than swallowed as a cache miss.
//! 2. **Initialized prefix length lives in `Vec::len()`.** Buffers grow safely
//!    without callers carrying an unchecked raw offset, and small-hint regular
//!    files promote to incremental streaming once they exceed [`SMALL_MEM_CAP`]
//!    so a virtual or growing file reporting a tiny size cannot exhaust memory.
//! 3. **Descriptor identity is validated by the OS (`fstat` / `stat`), never
//!    by lexical path equality alone.** Relative paths under `/dev` and `/proc`
//!    (including from `/`) are nominated lexically and confirmed via `stat`;
//!    only genuine consumable streams (FIFOs/pipes, Unix sockets, terminals —
//!    not block devices or cloning char devices) reuse fd 0 directly; on macOS,
//!    verified `fd(4)` regular-file aliases (`/dev/stdin`, `/dev/fd/0`) hash
//!    fd 0 from byte 0 via positioned `pread` or `mmap` without moving fd 0's
//!    shared offset.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};

/// Ceiling for reading a small-hinted file into a single contiguous `Vec<u8>`.
/// Files whose reads pass this bound promote to incremental streaming hashing.
pub(crate) const SMALL_MEM_CAP: usize = 4 << 20;

/// Identity of an open Unix file description's stream target.
/// On Linux, non-cloning terminals are keyed by their underlying tty device
/// number (`TIOCGDEV`, falling back to `st_rdev`) so `/dev/tty` and its
/// controlling `/dev/pts/N` slave share one identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamId {
    Inode {
        dev: u64,
        ino: u64,
    },
    #[cfg(target_os = "linux")]
    Tty(u64),
}

/// File semantics relevant to descriptor aliasing and offset ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileKind {
    /// Regular file (`S_IFREG`).
    Regular,
    /// Consumable non-seekable stream: pipe/FIFO (`S_IFIFO`), socket
    /// (`S_IFSOCK`), or a terminal (`S_IFCHR` where `isatty(fd) == 1`).
    /// Excludes seekable block devices (`S_IFBLK`) and cloning devices such as
    /// `/dev/ptmx`, whose named open yields an independent description.
    Stream,
    /// Any other special file (directories, block devices, non-tty char devices).
    Other,
}

/// Metadata queried directly from an open file descriptor via `fstat` (needs
/// no spare file descriptor).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FdMeta {
    pub(crate) id: StreamId,
    pub(crate) kind: FileKind,
    pub(crate) mode_type: libc::mode_t,
    pub(crate) len: u64,
}

impl FdMeta {
    #[inline]
    pub(crate) fn is_file(self) -> bool {
        self.kind == FileKind::Regular
    }
}

/// Whether `rdev` is Linux's cloning PTY master multiplexor `/dev/ptmx` (5, 2).
#[cfg(target_os = "linux")]
#[inline]
fn is_ptmx_rdev(rdev: u64) -> bool {
    rdev == libc::makedev(5, 2)
}

/// Whether `fd` is a non-cloning terminal whose pathname reopens the same
/// stream (excludes cloning PTY masters such as `/dev/ptmx` / `posix_openpt`).
fn is_reopenable_tty_fd(fd: RawFd, rdev: libc::dev_t) -> bool {
    // Sound: `isatty` queries an open fd without touching memory.
    if unsafe { libc::isatty(fd) } != 1 {
        return false;
    }
    #[cfg(target_os = "linux")]
    if is_ptmx_rdev(rdev as u64) {
        return false;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = rdev;
    // A real terminal or PTY slave has a tty device name (`/dev/pts/N`,
    // `/dev/ttysNNN`, etc.), whereas a cloning PTY master has none.
    let mut name = [0 as libc::c_char; 256];
    // Sound: `name` is valid writable storage of length `name.len()`.
    unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) == 0 }
}

/// Refuse record-oriented sockets (non-`SOCK_STREAM` sockets such as
/// `SOCK_SEQPACKET` / `SOCK_DGRAM`) whose short reads silently discard record
/// tails instead of behaving like byte streams (#515). Fails closed if
/// `getsockopt(SO_TYPE)` fails or returns an unexpected length.
pub(crate) fn ensure_byte_stream_fd(fd: RawFd, mode_type: libc::mode_t) -> crate::err::Result<()> {
    if mode_type == libc::S_IFSOCK {
        let mut sock_type: libc::c_int = 0;
        let want_len = libc::socklen_t::try_from(core::mem::size_of::<libc::c_int>()).expect("c_int size fits in socklen_t");
        let mut len = want_len;
        // Sound: `sock_type` and `len` are valid writable stack variables.
        let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&mut sock_type as *mut libc::c_int).cast(), &mut len) };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if len != want_len {
            crate::bail!("could not determine socket type for descriptor");
        }
        if sock_type != libc::SOCK_STREAM {
            crate::bail!("record-oriented socket input is not supported; use a byte-stream socket or pipe");
        }
    }
    Ok(())
}

/// Verify that `fd` is open for reading (rejecting `O_WRONLY` and Linux
/// `O_PATH` descriptors with `EBADF`). Standard library `io::stdin()` silently
/// turns `EBADF` into EOF (`Ok(0)`), which would otherwise hash an unreadable
/// descriptor as the empty input.
pub(crate) fn ensure_readable_fd(fd: RawFd) -> io::Result<()> {
    // Sound: `fcntl(F_GETFL)` queries open-file flags without touching memory.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl < 0 {
        return Err(io::Error::last_os_error());
    }
    if (fl & libc::O_ACCMODE) == libc::O_WRONLY {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    #[cfg(target_os = "linux")]
    if (fl & libc::O_PATH) != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(())
}

/// Stat `fd` and verify it is readable and safe to read as a byte stream,
/// failing closed on `fcntl`, `fstat`, or `getsockopt(SO_TYPE)` errors.
pub(crate) fn validate_byte_stream_fd(fd: RawFd) -> crate::err::Result<FdMeta> {
    ensure_readable_fd(fd)?;
    let meta = fstat_fd(fd)?;
    ensure_byte_stream_fd(fd, meta.mode_type)?;
    Ok(meta)
}

/// Raw fd-0 reader calling `libc::read(0, ...)` directly so kernel read errors
/// (including `EBADF` on a write-only stdin descriptor) are propagated rather
/// than turned into EOF by `std::io::stdin()`.
pub(crate) struct RawStdin(io::Stdin);

impl RawStdin {
    pub(crate) fn new() -> Self {
        Self(io::stdin())
    }
}

impl AsFd for RawStdin {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ask = buf.len().min(isize::MAX as usize);
        // Sound: `buf` is exclusively writable for `ask` bytes on fd 0.
        let rc = unsafe { libc::read(0, buf.as_mut_ptr().cast(), ask) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc as usize) }
    }
}

/// Best-effort write of a short fatal diagnostic (`<= 512` bytes) to fd 2
/// without locking `std::io::stderr()`, allocating, or mutating fd 2's
/// open-file flags. Async-signal-safe: uses only `fcntl`, `fstat`, `open`,
/// `write`, `send`, and `close`.
///
/// Checks that fd 2 is actually open for writing (`F_GETFL` access mode is not
/// `O_RDONLY`), then classifies fd 2 with `fstat(2)`:
/// - `S_IFREG`: writes directly to fd 2 (preserves the caller's file offset and
///   `O_APPEND` mode, and never waits on a pipe reader; on local storage this
///   completes promptly, though a stalled FUSE or network mount can still wait
///   on regular-file `write(2)` — an intentional best-effort trade-off so
///   stderr redirected to a log file still captures the fatal message before
///   `_exit`/`abort`).
/// - `S_IFSOCK`: uses per-call `send(2, ..., MSG_DONTWAIT)` (atomic non-blocking
///   without mutating fd flags).
/// - `S_IFIFO` (pipes/FIFOs have no seek offset and no `TOSTOP`/`SIGTTOU`): on
///   Linux, reopens `/proc/self/fd/2` with `O_WRONLY | O_NONBLOCK | O_CLOEXEC`
///   for an independent non-blocking open file description that never blocks or
///   races peer writers; if unavailable (or on non-Linux), omits the diagnostic.
/// - `S_IFCHR` (terminals/character devices): on Linux, temporarily blocks
///   `SIGTTOU` with `sigprocmask` (async-signal-safe) around reopening
///   `/proc/self/fd/2` with `O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC` and
///   writing, so interactive terminal users still see the fatal explanation
///   without stopping on `SIGTTOU` or blocking on flow-stopped terminals.
/// - Everything else: omits the diagnostic so fatal termination
///   (`_exit`/`abort`) is never delayed or stopped by stderr.
pub(crate) fn write_fatal_best_effort(msg: &[u8]) {
    if msg.is_empty() {
        return;
    }
    let msg = &msg[..msg.len().min(512)];
    // Sound: `fcntl(F_GETFL)` is async-signal-safe; refuse to write or reopen
    // a read-only fd 2 (e.g. read end of a pipe passed as stderr).
    let fl = unsafe { libc::fcntl(2, libc::F_GETFL) };
    if fl < 0 || (fl & libc::O_ACCMODE) == libc::O_RDONLY {
        return;
    }
    let mut st = core::mem::MaybeUninit::<libc::stat>::zeroed();
    // Sound: `st` is valid writable storage for `libc::stat`; `fstat` is async-signal-safe.
    if unsafe { libc::fstat(2, st.as_mut_ptr()) } < 0 {
        return;
    }
    // Sound: `fstat` returned 0 and initialized `st`.
    let mode_type = unsafe { st.assume_init() }.st_mode & libc::S_IFMT;
    match mode_type {
        libc::S_IFREG => {
            // Sound: `msg` is valid readable memory; writing directly to fd 2
            // preserves its offset and `O_APPEND`, and regular files do not
            // wait on a reader. `write` is async-signal-safe.
            let _ = unsafe { libc::write(2, msg.as_ptr().cast(), msg.len()) };
        }
        libc::S_IFSOCK => {
            #[cfg(target_os = "linux")]
            {
                let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
                // Sound: `msg` is valid readable memory; `send` with `MSG_DONTWAIT | MSG_NOSIGNAL`
                // never blocks or raises SIGPIPE and is async-signal-safe.
                let _ = unsafe { libc::send(2, msg.as_ptr().cast(), msg.len(), flags) };
            }
            #[cfg(not(target_os = "linux"))]
            {
                // Sound: `sigemptyset`, `sigaddset`, `sigprocmask`, and `send`
                // are async-signal-safe; blocking `SIGPIPE` prevents a closed
                // stderr socket peer on macOS from terminating the fatal path
                // before `_exit(1)`.
                unsafe {
                    let mut mask = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
                    let mut prev = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
                    let masked = libc::sigemptyset(mask.as_mut_ptr()) == 0
                        && libc::sigaddset(mask.as_mut_ptr(), libc::SIGPIPE) == 0
                        && libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), prev.as_mut_ptr()) == 0;
                    if masked {
                        let _ = libc::send(2, msg.as_ptr().cast(), msg.len(), libc::MSG_DONTWAIT);
                        let _ = libc::sigprocmask(libc::SIG_SETMASK, prev.as_ptr(), core::ptr::null_mut());
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        libc::S_IFIFO | libc::S_IFCHR => {
            let write_via_proc_stderr = |extra_flags: libc::c_int| {
                // Sound: NUL-terminated static path on a verified-writable
                // pipe/FIFO or terminal; `open`, `write`, `close` are
                // async-signal-safe and `O_NONBLOCK` lives on the new open
                // file description without mutating fd 2 flags.
                unsafe {
                    let nb_fd = libc::open(c"/proc/self/fd/2".as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | extra_flags);
                    if nb_fd >= 0 {
                        let _ = libc::write(nb_fd, msg.as_ptr().cast(), msg.len());
                        let _ = libc::close(nb_fd);
                    }
                }
            };
            if mode_type == libc::S_IFIFO {
                write_via_proc_stderr(0);
            } else {
                // Sound: `sigemptyset`, `sigaddset`, and `sigprocmask` are
                // async-signal-safe; blocking `SIGTTOU` prevents background
                // jobs with `TOSTOP` from stopping during teardown, and
                // `O_NONBLOCK` prevents blocking on a flow-stopped terminal.
                unsafe {
                    let mut mask = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
                    let mut prev = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
                    let masked = libc::sigemptyset(mask.as_mut_ptr()) == 0
                        && libc::sigaddset(mask.as_mut_ptr(), libc::SIGTTOU) == 0
                        && libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), prev.as_mut_ptr()) == 0;
                    if masked {
                        write_via_proc_stderr(libc::O_NOCTTY);
                        let _ = libc::sigprocmask(libc::SIG_SETMASK, prev.as_ptr(), core::ptr::null_mut());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Format a short fatal diagnostic into a fixed stack buffer (no heap
/// allocation, no `stderr` mutex) and emit it via [`write_fatal_best_effort`].
#[cfg(target_os = "linux")]
pub(crate) fn write_fatal_fmt(args: core::fmt::Arguments<'_>) {
    let mut buf = [0u8; 256];
    let mut rem = &mut buf[..];
    let _ = io::Write::write_fmt(&mut rem, args);
    let rem_len = rem.len();
    write_fatal_best_effort(&buf[..buf.len() - rem_len]);
}

#[cfg(test)]
thread_local! {
    pub(crate) static FSTAT_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Resolve a Linux terminal descriptor to its underlying tty device number via
/// `TIOCGDEV` (falling back to `rdev`), so `/dev/tty` and `/dev/pts/N` map to
/// the same [`StreamId::Tty`].
#[cfg(target_os = "linux")]
fn linux_tty_dev(fd: RawFd, rdev: libc::dev_t) -> u64 {
    let mut dev: libc::c_uint = 0;
    // Sound: `TIOCGDEV` writes one `c_uint` into `dev` when `fd` is a tty.
    if unsafe { libc::ioctl(fd, libc::TIOCGDEV, &mut dev) } == 0 { u64::from(dev) } else { rdev as u64 }
}

/// Query `(dev, ino, kind, len)` directly on `fd` using `fstat`, without
/// duplicating the descriptor.
pub(crate) fn fstat_fd(fd: RawFd) -> io::Result<FdMeta> {
    #[cfg(test)]
    FSTAT_CALLS.with(|c| c.set(c.get() + 1));
    let mut st = core::mem::MaybeUninit::<libc::stat>::zeroed();
    // Sound: `st` is valid writable storage for `libc::stat`.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // Sound: `fstat` returned 0 and initialized `st`.
    let st = unsafe { st.assume_init() };
    let mode_type = st.st_mode & libc::S_IFMT;
    let is_tty = mode_type == libc::S_IFCHR && is_reopenable_tty_fd(fd, st.st_rdev);
    let kind = match mode_type {
        libc::S_IFREG => FileKind::Regular,
        libc::S_IFIFO | libc::S_IFSOCK => FileKind::Stream,
        libc::S_IFCHR if is_tty => FileKind::Stream,
        _ => FileKind::Other,
    };
    #[cfg(target_os = "linux")]
    let id = if is_tty { StreamId::Tty(linux_tty_dev(fd, st.st_rdev)) } else { StreamId::Inode { dev: st.st_dev as u64, ino: st.st_ino as u64 } };
    #[cfg(not(target_os = "linux"))]
    let id = StreamId::Inode { dev: st.st_dev as u64, ino: st.st_ino as u64 };
    Ok(FdMeta { id, kind, mode_type, len: st.st_size.max(0) as u64 })
}

/// Snapshot of process standard input and working directory used to classify
/// operands and checkfile entries identically without repeated `getcwd` calls.
#[derive(Clone, Debug)]
pub(crate) struct StdinContext {
    pub(crate) stdin: Option<FdMeta>,
    cwd: Option<PathBuf>,
}

/// How an operand or checkfile entry relates to standard input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputRole {
    /// Literal `-`.
    StdinDash,
    /// Another pathname under `/dev` or `/proc` (absolute or relative) whose
    /// OS `stat` confirms it names the same consumable stdin stream (pipe,
    /// FIFO, Unix socket, or terminal). Must read from fd 0 directly rather
    /// than reopening the pathname.
    StdinStreamAlias,
    /// Ordinary pathname opened normally.
    Path,
}

impl StdinContext {
    pub(crate) fn current() -> Self {
        let stdin = fstat_fd(0).ok();
        let cwd = std::env::current_dir().ok();
        Self { stdin, cwd }
    }

    /// The `(dev, ino)` of stdin if and only if stdin is a consumable stream.
    pub(crate) fn stdin_stream_id(&self) -> Option<StreamId> {
        self.stdin.filter(|m| m.kind == FileKind::Stream).map(|m| m.id)
    }

    /// Whether `path` could resolve to standard input via `/dev` or `/proc`,
    /// or via an arbitrary symlink when `check_any_symlink` is enabled.
    fn should_stat_for_stdin_alias(&self, path: &Path, check_any_symlink: bool) -> bool {
        if self.might_be_dev_or_proc(path) {
            return true;
        }
        check_any_symlink && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    }

    /// Fast lexical nomination: whether walking `path` from `cwd` either lands
    /// under `/dev` or `/proc` or crosses a `..` from inside a subdirectory of
    /// `/dev` or `/proc` (such as `/dev/fd/../../self/fd/0`, where `/dev/fd`
    /// symlinks to `/proc/self/fd`). Ordinary paths with a local directory
    /// named `dev` or `proc` (e.g. `dev/../fifo` under `/tmp/work`) are never
    /// nominated. This ONLY filters which operands get an OS `stat` check.
    fn might_be_dev_or_proc(&self, path: &Path) -> bool {
        let mut cur = if path.is_absolute() {
            PathBuf::from("/")
        } else {
            let Some(cwd) = self.cwd.as_deref() else {
                return false;
            };
            cwd.to_path_buf()
        };
        let is_under = |p: &Path| p.starts_with("/dev") || p.starts_with("/proc");
        let is_inside_subdir = |p: &Path| is_under(p) && p != Path::new("/dev") && p != Path::new("/proc");
        for comp in path.components() {
            match comp {
                Component::Prefix(_) => {}
                Component::RootDir => {
                    cur.clear();
                    cur.push("/");
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    if is_inside_subdir(&cur) {
                        return true;
                    }
                    if cur.parent().is_some() {
                        cur.pop();
                    }
                }
                Component::Normal(part) => cur.push(part),
            }
        }
        is_under(&cur)
    }

    /// Whether `path` names standard input regardless of whether stdin is a
    /// consumable stream or a regular file (used by `--keyed` so `b3sum --keyed
    /// /dev/stdin < keyfile` and symlink aliases like `alias -> /proc/self/fd/0`
    /// reject stdin just like `b3sum --keyed - < keyfile`).
    pub(crate) fn is_stdin_alias_any_kind(&self, path: &Path) -> bool {
        if crate::is_stdin(path) {
            return true;
        }
        if self.should_stat_for_stdin_alias(path, true)
            && let Some(stdin) = self.stdin
        {
            if path_matches_fd_meta(path, stdin) {
                return true;
            }
            #[cfg(target_os = "macos")]
            if darwin_dev_fd_number(path) == Some(0) {
                return true;
            }
        }
        false
    }

    /// Classify `path` consistently across hashing operands, `--outboard`,
    /// XOF mode, and `--check` entries. Every alias decision is verified by
    /// the OS against the original operand (never by lexical text alone).
    /// When stdin is a non-TTY consumable stream (pipe/FIFO/socket), arbitrary
    /// symlinks outside `/dev` and `/proc` (e.g. `alias -> /proc/self/fd/0`)
    /// are also checked so duplicate-stdin serialization cannot be bypassed.
    pub(crate) fn classify(&self, path: &Path) -> InputRole {
        if crate::is_stdin(path) {
            return InputRole::StdinDash;
        }
        let non_tty_stream = self.stdin.is_some_and(|m| m.kind == FileKind::Stream && m.mode_type != libc::S_IFCHR);
        if self.should_stat_for_stdin_alias(path, non_tty_stream) {
            if let Some(stdin) = self.stdin
                && stdin.kind == FileKind::Stream
                && (path_matches_fd_meta(path, stdin) || {
                    #[cfg(target_os = "macos")]
                    {
                        // Darwin `stat("/dev/fd/N")` can describe the fdescfs
                        // node instead of the underlying descriptor (e.g. a
                        // Unix stream socket); check `fstat(N)` identity for
                        // any verified `/dev/fd/N` alias, not just `N == 0`.
                        darwin_dev_fd_number(path).is_some_and(|fd| fd == 0 || fstat_fd(fd).is_ok_and(|meta| meta.kind == stdin.kind && meta.id == stdin.id))
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        false
                    }
                })
            {
                return InputRole::StdinStreamAlias;
            }
        }
        InputRole::Path
    }
}

/// Verify via OS resolution that `path` resolves to a Darwin `fd(4)` entry
/// (`/dev/fd/<N>` or any symlink chain targeting `/dev/fd/<N>`, including
/// `/dev/stdin` and symlinks outside `/dev`), preserving trailing-slash errors,
/// directory-symlink `..` semantics, and OS lookup errors, and return `N`.
#[cfg(target_os = "macos")]
fn darwin_dev_fd_number(path: &Path) -> Option<i32> {
    use std::os::unix::ffi::OsStrExt;
    fn parse_fd_number(name: &std::ffi::OsStr) -> Option<i32> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(bytes).ok()?.parse::<i32>().ok()
    }
    if path.as_os_str().as_bytes().ends_with(b"/") {
        return None;
    }
    // Verify the OS itself can stat `path` (preserving ENOTDIR/ENOENT for
    // invalid traversals like `/dev/fd/0/../../stdin`).
    let _ = std::fs::metadata(path).ok()?;
    let mut cur = path.to_path_buf();
    for _ in 0..40 {
        let file_name = cur.file_name()?.to_os_string();
        let parent = match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let real_parent = std::fs::canonicalize(parent).ok()?;
        if real_parent == Path::new("/dev/fd") {
            return parse_fd_number(&file_name);
        }
        let entry = real_parent.join(&file_name);
        match std::fs::read_link(&entry) {
            Ok(target) => {
                cur = if target.is_absolute() { target } else { real_parent.join(target) };
            }
            Err(_) => return None,
        }
    }
    None
}

/// Shared OS `stat` helper for pathname-to-identity checks: rejects
/// trailing slashes and Linux cloning PTY master devices (`/dev/ptmx`),
/// returning `(S_IFMT file-type bits, StreamId, st_rdev)` on match.
fn stat_path_identity(path: &Path) -> Option<(u32, StreamId, u64)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    if path.as_os_str().as_bytes().ends_with(b"/") {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    let mode_type = meta.mode() & u32::from(libc::S_IFMT);
    #[cfg(target_os = "linux")]
    if mode_type == u32::from(libc::S_IFCHR) && is_ptmx_rdev(meta.rdev()) {
        return None;
    }
    Some((mode_type, StreamId::Inode { dev: meta.dev(), ino: meta.ino() }, meta.rdev()))
}

#[cfg(target_os = "linux")]
fn linux_path_tty_matches(path: &Path, rdev: u64, target_rdev: u64) -> bool {
    if rdev == target_rdev {
        return true;
    }
    // `/dev/tty` (major 5, minor 0) aliases the process's controlling terminal
    // under a distinct device node; open non-blockingly with `O_NOCTTY` to
    // resolve its underlying tty device via `TIOCGDEV`.
    if rdev == libc::makedev(5, 0) {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC).open(path) {
            return linux_tty_dev(file.as_raw_fd(), rdev as libc::dev_t) == target_rdev;
        }
    }
    false
}

/// Whether `path` currently resolves via OS `stat` to the exact same `(dev, ino)`
/// (or underlying tty device on Linux) AND file type (`S_IFMT`) as `target`
/// (preserving symlinks, `..`, and trailing directory requirements), excluding
/// cloning PTY master devices.
pub(crate) fn path_matches_fd_meta(path: &Path, target: FdMeta) -> bool {
    stat_path_identity(path).is_some_and(|(mode_type, id, _rdev)| {
        if mode_type != u32::from(target.mode_type) {
            return false;
        }
        match target.id {
            StreamId::Inode { .. } => id == target.id,
            #[cfg(target_os = "linux")]
            StreamId::Tty(target_rdev) => linux_path_tty_matches(path, _rdev, target_rdev),
        }
    })
}

/// Whether `path` currently resolves via OS `stat` to a stream matching `stream`
/// (excluding cloning PTY master devices).
pub(crate) fn path_matches_stream(path: &Path, stream: StreamId) -> bool {
    stat_path_identity(path).is_some_and(|(mode_type, id, _rdev)| {
        if !(mode_type == u32::from(libc::S_IFIFO) || mode_type == u32::from(libc::S_IFSOCK) || mode_type == u32::from(libc::S_IFCHR)) {
            return false;
        }
        match stream {
            StreamId::Inode { .. } => id == stream,
            #[cfg(target_os = "linux")]
            StreamId::Tty(target_rdev) => mode_type == u32::from(libc::S_IFCHR) && linux_path_tty_matches(path, _rdev, target_rdev),
        }
    })
}

/// Raise soft `RLIMIT_NOFILE` toward `rlim_max` up to `want` (clamped on macOS
/// to `10_240`), returning the resulting effective soft limit (`None` if
/// `getrlimit` itself fails).
pub(crate) fn raise_nofile_limit(want: usize) -> Option<usize> {
    let mut rlim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // Sound: `rlim` is a valid stack `libc::rlimit` pointer.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    let want_limit = (want as libc::rlim_t).min(10_240);
    #[cfg(not(target_os = "macos"))]
    let want_limit = want as libc::rlim_t;
    if rlim.rlim_cur < want_limit && rlim.rlim_max > rlim.rlim_cur {
        let raised = want_limit.min(rlim.rlim_max);
        let try_rlim = libc::rlimit { rlim_cur: raised, rlim_max: rlim.rlim_max };
        // Sound: `try_rlim` is a valid stack `libc::rlimit` pointer.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &try_rlim) } == 0 {
            rlim.rlim_cur = raised;
        }
    }
    Some(usize::try_from(rlim.rlim_cur).unwrap_or(usize::MAX))
}

/// Count numeric file descriptors currently open below `nofile_cap` via
/// `/proc/self/fd` (Linux) or `/dev/fd` (macOS), excluding the directory FD
/// held by `read_dir` itself. Returns `None` if the directory is unavailable
/// or yields an incomplete census.
pub(crate) fn count_open_fds_below(nofile_cap: usize) -> Option<usize> {
    #[cfg(target_os = "linux")]
    let fd_dir = "/proc/self/fd";
    #[cfg(target_os = "macos")]
    let fd_dir = "/dev/fd";
    let entries = std::fs::read_dir(fd_dir).ok()?;
    let mut below = 0usize;
    for entry in entries {
        let entry = entry.ok()?;
        if let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<usize>().ok())
            && fd < nofile_cap
        {
            below += 1;
        }
    }
    // `read_dir` itself opened one FD below `nofile_cap` to enumerate the directory.
    Some(below.saturating_sub(1))
}

/// Raise soft `RLIMIT_NOFILE` toward `rlim_max` when needed, count live open
/// file descriptors below the resulting cap, and bound multi-file worker
/// concurrency so concurrent opens never trip `EMFILE` on valid inputs.
pub(crate) fn cap_file_workers(desired: usize, fds_per_worker: usize, reserve_fds: usize) -> usize {
    if desired <= 1 {
        return desired;
    }
    let fds_per_worker = fds_per_worker.max(1);
    let need = desired.saturating_mul(fds_per_worker).saturating_add(reserve_fds).saturating_add(16);
    let Some(cap) = raise_nofile_limit(need) else {
        return 1;
    };
    let Some(open_fds) = count_open_fds_below(cap) else {
        return 1;
    };
    let usable = cap.saturating_sub(open_fds.saturating_add(reserve_fds));
    desired.min((usable / fds_per_worker).max(1))
}

/// Open a file using `open`, and on Linux if the open fails with `EMFILE` or
/// `ENFILE`, drop any thread-local idle `io_uring` descriptor and retry once.
pub(crate) fn open_with_ring_eviction(mut open: impl FnMut() -> io::Result<File>) -> io::Result<File> {
    match open() {
        Ok(file) => Ok(file),
        #[cfg(target_os = "linux")]
        Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) && crate::uring::drop_idle_ring() => open(),
        Err(err) => Err(err),
    }
}

/// On Linux, when rejecting a forbidden consumable stream (e.g. a FIFO
/// checkfile), pin the pathname first with `O_PATH | O_CLOEXEC` (which never
/// blocks waiting for a FIFO writer), validate its `fstat` identity against
/// `forbid`, and then open `/proc/self/fd/<path_fd>` so a pathname swap
/// between pre-check and `File::open` cannot hang on the forbidden FIFO.
/// If `RLIMIT_NOFILE` cannot hold both `path_fd` and the opened file, drops
/// `path_fd` and falls back to `File::open(path)` (still verified post-open).
#[cfg(target_os = "linux")]
fn open_linux_nonblocking_guarded(path: &Path, forbid: StreamId) -> crate::err::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Ok(open_with_ring_eviction(|| File::open(path))?);
    };
    let open_path_fd = || -> io::Result<OwnedFd> {
        // Sound: `cpath` is a valid NUL-terminated path; `O_PATH | O_CLOEXEC`
        // pins the resolved inode without blocking on a FIFO.
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // Sound: `fd` was just returned by `open`.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    };
    let path_fd = match open_path_fd() {
        Ok(fd) => Some(fd),
        Err(err) if matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) && crate::uring::drop_idle_ring() => open_path_fd().ok(),
        Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)) => None,
        Err(err) => return Err(err.into()),
    };
    if let Some(path_fd) = path_fd {
        let mut st = core::mem::MaybeUninit::<libc::stat>::zeroed();
        // Sound: `st` is valid writable storage for `libc::stat`.
        if unsafe { libc::fstat(path_fd.as_raw_fd(), st.as_mut_ptr()) } == 0 {
            // Sound: `fstat` succeeded and initialized `st`.
            let st = unsafe { st.assume_init() };
            let mode_type = st.st_mode & libc::S_IFMT;
            let matches_forbid = match forbid {
                StreamId::Inode { dev, ino } => {
                    (mode_type == libc::S_IFIFO || mode_type == libc::S_IFSOCK || mode_type == libc::S_IFCHR)
                        && st.st_dev as u64 == dev
                        && st.st_ino as u64 == ino
                }
                StreamId::Tty(target_rdev) => mode_type == libc::S_IFCHR && linux_path_tty_matches(path, st.st_rdev as u64, target_rdev),
            };
            if matches_forbid {
                crate::bail!("this checkfile is a stream, and cannot also be a file to check");
            }
        }
        let proc_path = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
        match open_with_ring_eviction(|| File::open(&proc_path)) {
            Ok(file) => return Ok(file),
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::EPERM | libc::EMFILE | libc::ENFILE)) => {
                drop(path_fd);
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(open_with_ring_eviction(|| File::open(path))?)
}

/// Open `path` and immediately check its `fstat` identity against an optional
/// forbidden consumable stream (e.g., the checkfile's own pipe/FIFO). On Linux
/// uses `O_PATH` pinning when a stream is forbidden so even a pathname-swap
/// race onto the checkfile's FIFO cannot block waiting for a writer, then
/// re-verifies `fstat(fd)` after open.
pub(crate) fn open_checked(path: &Path, forbidden: Option<StreamId>) -> crate::err::Result<(File, FdMeta)> {
    open_checked_with(path, forbidden, |p| {
        #[cfg(target_os = "linux")]
        if let Some(forbid) = forbidden {
            return open_linux_nonblocking_guarded(p, forbid);
        }
        Ok(open_with_ring_eviction(|| File::open(p))?)
    })
}

/// Inner implementation of [`open_checked`] parameterized on the open call so
/// tests can inject a post-open descriptor swap after the pre-open path check
/// passes, proving the post-open `fstat` guard fails closed on its own.
/// Also validates the opened descriptor with [`ensure_byte_stream_fd`] so
/// record-oriented sockets (e.g. non-stdin Darwin `/dev/fd/<N>` `SOCK_DGRAM`)
/// are refused uniformly across digest, XOF, and `--outboard` modes.
pub(crate) fn open_checked_with(
    path: &Path,
    forbidden: Option<StreamId>,
    open: impl FnOnce(&Path) -> crate::err::Result<File>,
) -> crate::err::Result<(File, FdMeta)> {
    if let Some(forbid) = forbidden
        && path_matches_stream(path, forbid)
    {
        crate::bail!("this checkfile is a stream, and cannot also be a file to check");
    }
    let file = open(path)?;
    let meta = fstat_fd(file.as_raw_fd())?;
    if let Some(forbid) = forbidden
        && meta.kind == FileKind::Stream
        && meta.id == forbid
    {
        crate::bail!("this checkfile is a stream, and cannot also be a file to check");
    }
    ensure_byte_stream_fd(file.as_raw_fd(), meta.mode_type)?;
    Ok((file, meta))
}

/// Outcome of hashing an open descriptor, carrying exact byte count and
/// whether a cursor-consuming read path ran.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HashRead {
    pub(crate) hash: blake3::Hash,
    pub(crate) bytes_hashed: u64,
    pub(crate) cursor_moved: bool,
}

/// Result of a Linux page-cache probe followed by waiting positional reads.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheRead {
    /// Waiting read returned 0: EOF reached with `usize` bytes total in buffer.
    Eof(usize),
    /// Optional non-blocking probe unavailable (`EAGAIN`/`EPERM`/`EOPNOTSUPP`/...)
    /// or buffer full before EOF: fall back to waiting reads on the open fd.
    NeedMore(usize),
    /// Descriptor does not support positional reads (`ESPIPE`); fall back to sequential `read`.
    NonSeekable(usize),
}

/// Run the single rule for cached positional reads:
/// 1. The first read asks the page cache alone (`RWF_NOWAIT`).
/// 2. A non-blocking 0-byte reply does NOT mean EOF (Linux 5.9/5.10 bug): it
///    switches to waiting reads (`flags == 0`).
/// 3. Any non-`EINTR`, non-`ESPIPE` failure of the optional `RWF_NOWAIT` probe
///    (including `EAGAIN`, `EOPNOTSUPP`, `ENOSYS`, or sandbox `EPERM`) returns
///    `NeedMore` so the caller performs the real waiting read on the open fd.
/// 4. On waiting reads (`flags == 0`), `ESPIPE` returns `NonSeekable`, while
///    **any real blocking error (`EIO`, etc.) is returned as `Err`, never
///    swallowed as a cache miss.**
/// 5. Only a waiting read (`flags == 0`) returning `0` returns `CacheRead::Eof`.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn cached_then_plain(dst_cap: usize, mut at: usize, mut read: impl FnMut(usize, libc::c_int) -> isize) -> io::Result<CacheRead> {
    let mut flags = libc::RWF_NOWAIT;
    loop {
        if at == dst_cap {
            return Ok(CacheRead::NeedMore(at));
        }
        let rc = read(at, flags);
        if rc < 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if raw == Some(libc::ESPIPE) {
                return Ok(CacheRead::NonSeekable(at));
            }
            if flags != 0 {
                return Ok(CacheRead::NeedMore(at));
            }
            return Err(err);
        }
        if rc == 0 && flags == 0 {
            return Ok(CacheRead::Eof(at));
        }
        at += rc as usize;
        flags = 0;
    }
}

#[derive(Clone, Copy)]
enum CapReadKind {
    Sequential,
    Positioned,
}

/// Shared capped growth loop for raw `read`/`pread` syscalls without exposing
/// uninitialized memory to safe `Read` implementations.
fn read_capped_with(fd: RawFd, kind: CapReadKind, buf: &mut Vec<u8>, cap: usize) -> io::Result<bool> {
    loop {
        if buf.len() >= cap {
            return Ok(false);
        }
        if buf.len() == buf.capacity() {
            let grow = buf.len().max(4096).min(cap - buf.len());
            buf.try_reserve(grow).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        }
        let avail = (buf.capacity() - buf.len()).min(cap - buf.len());
        let len = buf.len();
        let rc = match kind {
            CapReadKind::Sequential => {
                // Sound: `buf.as_mut_ptr().add(len)` points to `avail` valid writable
                // bytes inside `buf`'s allocation; `libc::read` writes at most `avail` bytes.
                unsafe { libc::read(fd, buf.as_mut_ptr().add(len).cast(), avail) }
            }
            CapReadKind::Positioned => {
                let off = libc::off_t::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow"))?;
                // Sound: `buf.as_mut_ptr().add(len)` points to `avail` valid writable
                // bytes inside `buf`'s allocation; `libc::pread` writes at most `avail` bytes.
                unsafe { libc::pread(fd, buf.as_mut_ptr().add(len).cast(), avail, off) }
            }
        };
        if rc == 0 {
            return Ok(true);
        }
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let n = rc as usize;
        assert!(n <= avail, "kernel read did not exceed requested length");
        // Sound: the kernel `read`/`pread` syscall initialized `n` bytes starting at `len`.
        unsafe { buf.set_len(len + n) };
    }
}

/// Read into `buf` (preserving `buf[..buf.len()]` as the initialized prefix)
/// sequentially up to `cap`. Returns `Ok(true)` if EOF was reached within
/// `cap`, or `Ok(false)` when `buf.len() >= cap` and the caller must promote
/// to incremental streaming hashing.
pub(crate) fn read_sequential_capped(file: &mut File, buf: &mut Vec<u8>, cap: usize) -> io::Result<bool> {
    read_capped_with(file.as_raw_fd(), CapReadKind::Sequential, buf, cap)
}

/// Clear `buf`, fallibly reserve capacity seeded from `says + 1` (bounded by
/// `cap`), and read sequentially up to `cap` via [`read_capped_with`].
/// At `cap == 0`, returns `Ok(false)` with `buf` empty and `file` untouched.
pub(crate) fn read_sequential_capped_seeded(file: &mut File, says: usize, cap: usize, buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.clear();
    if cap == 0 {
        return Ok(false);
    }
    let initial = says.saturating_add(1).min(cap);
    if buf.capacity() < initial {
        buf.try_reserve(initial - buf.len()).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    }
    read_capped_with(file.as_raw_fd(), CapReadKind::Sequential, buf, cap)
}

/// Read the rest of `file` starting at `buf.len()` using `pread` up to `cap`,
/// falling back to sequential `read` on `ESPIPE` when `buf.is_empty()`.
/// Returns `Ok((reached_eof, used_sequential))`.
pub(crate) fn pread_rest_capped(file: &mut File, buf: &mut Vec<u8>, cap: usize) -> io::Result<(bool, bool)> {
    match read_capped_with(file.as_raw_fd(), CapReadKind::Positioned, buf, cap) {
        Ok(eof) => Ok((eof, false)),
        Err(e) if e.raw_os_error() == Some(libc::ESPIPE) && buf.is_empty() => Ok((read_sequential_capped(file, buf, cap)?, true)),
        Err(e) => Err(e),
    }
}

/// Query the current byte offset of a seekable descriptor, propagating OS
/// errors (`ESPIPE`, `EBADF`, etc.) instead of substituting zero.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn current_fd_offset(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // Sound: `lseek(SEEK_CUR)` queries the open file description's current
    // offset without reading or writing caller memory.
    let rc = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_CUR) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(rc).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative file offset"))
}

/// Set the byte offset of a seekable descriptor to `offset`, rejecting
/// `off_t` overflow and propagating OS errors.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn set_fd_offset(fd: BorrowedFd<'_>, offset: u64) -> io::Result<()> {
    let off = libc::off_t::try_from(offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file offset exceeds off_t"))?;
    // Sound: `lseek(SEEK_SET)` updates the open file description's offset
    // without touching caller memory.
    let rc = unsafe { libc::lseek(fd.as_raw_fd(), off, libc::SEEK_SET) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Single-syscall `pread` retrying `EINTR`, checking `off_t` bounds and kernel
/// return length. Callers supply the buffer-validity invariant.
///
/// # Safety
/// `dst` must point to `len` exclusively writable bytes for the duration of the call.
#[inline]
pub(crate) unsafe fn pread_retry(fd: RawFd, dst: *mut u8, len: usize, offset: u64) -> io::Result<usize> {
    let off = libc::off_t::try_from(offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pread offset exceeds off_t"))?;
    loop {
        // Sound: caller guarantees `dst..dst+len` is exclusively writable for this call.
        let rc = unsafe { libc::pread(fd, dst.cast(), len, off) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let n = rc as usize;
        assert!(n <= len, "kernel pread did not exceed requested length");
        return Ok(n);
    }
}

/// Read from a borrowed Unix descriptor at `*offset` via `pread`, advancing
/// `*offset` without modifying the open file description's shared cursor.
pub(crate) fn pread_at(fd: BorrowedFd<'_>, offset: &mut u64, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    // Sound: `fd` is borrowed live and `buf` is a live exclusive mutable slice.
    let n = unsafe { pread_retry(fd.as_raw_fd(), buf.as_mut_ptr(), buf.len(), *offset) }?;
    *offset = offset.checked_add(n as u64).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "pread offset overflow"))?;
    Ok(n)
}

/// A lifetime-bound `Read` adapter that reads sequentially from a fixed
/// starting offset on a borrowed Unix descriptor using `pread`, never
/// modifying the underlying open file description's cursor.
pub(crate) struct PreadReader<'a> {
    fd: BorrowedFd<'a>,
    offset: u64,
}

impl<'a> PreadReader<'a> {
    pub(crate) fn new(fd: BorrowedFd<'a>, offset: u64) -> Self {
        Self { fd, offset }
    }
}

impl Read for PreadReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        pread_at(self.fd, &mut self.offset, buf)
    }
}

/// Hash `prefix` followed by the remainder of `file` starting at `prefix.len()`
/// via positioned `pread` (or sequentially if `sequential` is true), keeping
/// memory bounded regardless of reported size.
pub(crate) fn finish_hash_streaming_from_prefix(mode: blake3::Mode<'_>, prefix: &[u8], file: &mut File, sequential: bool) -> io::Result<HashRead> {
    let mut hasher = blake3::convenience::Hasher::new(mode, None);
    crate::update(&mut hasher, prefix);
    let extra = if sequential {
        crate::update_from_counted(&mut hasher, file)?
    } else {
        let mut reader = PreadReader::new(file.as_fd(), prefix.len() as u64);
        crate::update_from_counted(&mut hasher, &mut reader)?
    };
    Ok(HashRead { hash: hasher.finalize(), bytes_hashed: prefix.len() as u64 + extra, cursor_moved: sequential })
}

/// Shared post-read finish for small capped reads: hash in-memory at EOF, or
/// promote to incremental streaming from the prefix when capped.
fn finish_capped(mode: blake3::Mode<'_>, file: &mut File, buf: &[u8], reached_eof: bool, sequential: bool) -> io::Result<HashRead> {
    if reached_eof {
        Ok(HashRead { hash: crate::hash_slice_32(mode, buf), bytes_hashed: buf.len() as u64, cursor_moved: sequential })
    } else {
        finish_hash_streaming_from_prefix(mode, buf, file, sequential)
    }
}

/// Read `file` sequentially up to `SMALL_MEM_CAP` (seeded with `initial_cap`)
/// and hash either in memory or by promoting to streaming.
#[cfg(not(target_os = "macos"))]
pub(crate) fn hash_small_sequential(mode: blake3::Mode<'_>, file: &mut File, initial_cap: usize) -> io::Result<HashRead> {
    let mut buf = Vec::with_capacity(initial_cap);
    let reached_eof = read_sequential_capped(file, &mut buf, crate::SMALL_MEM_CAP)?;
    finish_capped(mode, file, &buf, reached_eof, true)
}

/// Finish reading and hashing `file` from the initialized prefix already in
/// `buf` via `pread` (falling back to sequential `read` on `ESPIPE` when
/// `buf` is empty), promoting to streaming past `SMALL_MEM_CAP`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn finish_positioned_hash(mode: blake3::Mode<'_>, file: &mut File, buf: &mut Vec<u8>) -> io::Result<HashRead> {
    let (reached_eof, sequential) = pread_rest_capped(file, buf, crate::SMALL_MEM_CAP)?;
    finish_capped(mode, file, buf, reached_eof, sequential)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn root_cwd_nominates_relative_dev_and_proc_candidates() {
        {
            let ctx = StdinContext { stdin: None, cwd: Some(PathBuf::from("/")) };
            assert!(ctx.might_be_dev_or_proc(Path::new("dev/stdin")));
            assert!(ctx.might_be_dev_or_proc(Path::new("proc/self/fd/0")));
            assert!(ctx.might_be_dev_or_proc(Path::new("/dev/fd/../../self/fd/0")));
            assert!(ctx.might_be_dev_or_proc(Path::new("/tmp/../dev/fd/../../self/fd/0")));
            assert!(!ctx.might_be_dev_or_proc(Path::new("tmp/file")));

            // Ordinary directory containing a subdirectory named `dev` or `proc`:
            // `dev/../fifo` must NEVER be nominated as a `/dev` or `/proc` alias (#515).
            let work = StdinContext { stdin: None, cwd: Some(PathBuf::from("/tmp/work")) };
            assert!(!work.might_be_dev_or_proc(Path::new("dev/../fifo")));
            assert!(!work.might_be_dev_or_proc(Path::new("proc/../fifo")));
            assert!(!work.might_be_dev_or_proc(Path::new("/tmp/work/dev/../fifo")));
            assert!(work.might_be_dev_or_proc(Path::new("../../dev/fd/0")));

            // Escaping `/dev` via `..` lands outside `/dev` and must not nominate.
            let in_dev = StdinContext { stdin: None, cwd: Some(PathBuf::from("/dev")) };
            assert!(!in_dev.might_be_dev_or_proc(Path::new("../tmp/work/fifo")));
            assert!(in_dev.might_be_dev_or_proc(Path::new("stdin")));

            // Traversing `..` from inside `/dev/fd` can cross the `/proc/self/fd` symlink.
            let in_dev_fd = StdinContext { stdin: None, cwd: Some(PathBuf::from("/dev/fd")) };
            assert!(in_dev_fd.might_be_dev_or_proc(Path::new("../../self/fd/0")));
        }
    }

    #[test]
    fn small_read_capped_promotes_above_cap_without_oom() {
        let dir = crate::tempfile::tempdir().unwrap();
        let path = dir.path().join("big-virtual");
        let data: Vec<u8> = (0..100_000usize).map(|i| (i * 17) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let mut file = File::open(&path).unwrap();
        let mut buf = Vec::with_capacity(64);
        let reached_eof = read_sequential_capped(&mut file, &mut buf, 4096).unwrap();
        assert!(!reached_eof, "must stop at cap and promote");
        assert_eq!(buf.len(), 4096);
        assert_eq!(&buf[..], &data[..4096]);
        let mut rest = Vec::new();
        file.read_to_end(&mut rest).unwrap();
        assert_eq!(&rest[..], &data[4096..]);
    }
}
