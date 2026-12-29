//! b3sum: BLAKE3's command-line hasher.
//!
//! On Linux, multi-file runs and uncached large files stream through
//! `io_uring` and `blake3::throughput::Pipeline` (`linux_pipe`):
//! - Warm small files (`<= 16 KiB`) read via `preadv2(RWF_NOWAIT)` into a
//!   core-local 16-slot `Block` arena and hash locally via `hash_each`.
//! - Cold small/medium files (`< 4 MiB`) stream asynchronously through
//!   `io_uring` into recycled buffers (promoting to streaming hashing if a
//!   small-hinted file grows past 4 MiB).
//! - In the multi-file warm mapped path (when `--no-mmap` is off, `mmap`
//!   succeeds, and sub-4 MiB files are not already claimed by an active cold
//!   `io_uring` ring), cached files (`>= 512 KiB`, first page resident via
//!   `mincore`) are mapped without copying into rooms: `512 KiB..4 MiB` hash
//!   directly via `hash_slice_32`, while `>= 4 MiB` transfer `Mmap` ownership
//!   through `WarmLargePipe` (`Pipeline::owned`); completed maps are held up
//!   to `HOLD_PAGES` until exit to avoid `munmap` TLB shootdowns.
//! - Cold large files (`>= 4 MiB`, not resident in page cache) stream
//!   directly from storage into 64 KiB `Pipeline::room()`s via batched
//!   `IORING_OP_READ`s, overlapping NVMe DMA with all-core subtree hashing.
//! - One cold file of 4 MiB or more, with more than one thread, is read
//!   past the page cache (`O_DIRECT`), 2 MiB a read on up to 16 threads
//!   (`direct`); the cache does not hold the file afterwards.
//!
//! Single small files read into a bounded `Vec` (promoting to incremental
//! streaming above 4 MiB) with zero `mmap` or ring setup, and standard
//! 32-byte digests format on the stack into a 32 KiB buffered writer without
//! cloning a 26 KiB `Hasher` per file. Unified file-end rules and descriptor
//! identity checks live in `file_end`.

mod args;
#[cfg(test)]
#[path = "test_bao_ref.rs"]
mod bao_ref;
mod check;
mod err;
mod mmap;
mod output;
#[cfg(test)]
#[path = "test_temp.rs"]
mod tempfile;
use args::{Command, KeyMode, ParseOutcome};
use check::check_one_checkfile;
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use check::{BatchFile, CheckRecord, ParsedCheckLine, collect_check_batch, parse_check_line, read_check_line_bounded};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use output::{FilepathString, filepath_to_string, write_all_with};
use output::{OutBuf, print_hash_output, print_output, sanitize_diag_path, write_all_stdout};
use std::fs::File;
use std::io;
use std::io::prelude::*;
use std::path::{Path, PathBuf};

#[cfg(all(test, unix))]
mod unit_tests;

const NAME: &str = "b3sum";

#[cfg(target_os = "linux")]
mod direct;
#[cfg(unix)]
mod file_end;
#[cfg(windows)]
#[path = "win_io.rs"]
mod file_end;
#[cfg(target_os = "linux")]
mod linux_pipe;
#[cfg(target_os = "linux")]
mod numa;
mod outboard;
#[cfg(target_os = "linux")]
mod uring;
mod win_glob;

use file_end::StreamId;
use file_end::{HashRead, InputRole, SMALL_MEM_CAP, StdinContext};

/// Best-effort diagnostic line on stderr: never panics on write errors such as
/// `ENOSPC` or `EBADF`, so normal status-1 failures keep their exit status
/// instead of aborting (a closed pipe on stderr still follows default `SIGPIPE`).
pub(crate) fn eprint_line(args: std::fmt::Arguments<'_>) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_fmt(args);
    let _ = stderr.write_all(b"\n");
}

macro_rules! eprintln_safe {
    ($($arg:tt)*) => { eprint_line(format_args!($($arg)*)) };
}

struct Args {
    file_args: Vec<PathBuf>,
    command: Command,
    num_threads: Option<std::num::NonZeroUsize>,
    no_mmap: bool,
    mode: blake3::Mode<'static>,
    base_hasher: blake3::convenience::Hasher,
}

#[cfg(unix)]
fn print_and_exit(bytes: &[u8]) -> ! {
    let (_, res) = write_all_stdout(bytes);
    if let Err(e) = res {
        eprintln_safe!("{NAME}: {e}");
        let _ = io::stderr().flush();
        // Sound: ends the process immediately after reporting the stdout write error.
        unsafe { libc::_exit(1) };
    }
    // Sound: stdout was written and no further writes to fd 1 occur before `_exit`.
    if unsafe { libc::close(1) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            eprintln_safe!("{NAME}: {e}");
            let _ = io::stderr().flush();
            // Sound: ends the process after reporting the delayed stdout close error.
            unsafe { libc::_exit(1) };
        }
    }
    // Sound: ends the process cleanly after flushing stdout.
    unsafe { libc::_exit(0) }
}

#[cfg(windows)]
fn print_and_exit(bytes: &[u8]) -> ! {
    let (_, res) = write_all_stdout(bytes);
    if let Err(e) = res {
        eprintln_safe!("{NAME}: {e}");
        let _ = io::stderr().flush();
        std::process::exit(1);
    }
    std::process::exit(0);
}

impl Args {
    fn parse() -> err::Result<Self> {
        #[cfg(unix)]
        let parsed = args::parse_from(std::env::args_os());
        #[cfg(windows)]
        let parsed = args::parse_from_with_globs(win_glob::tagged_args_os());
        let parsed = match parsed {
            Ok(ParseOutcome::Parsed(parsed)) => parsed,
            Ok(ParseOutcome::Help) => print_and_exit(args::HELP_TEXT.as_bytes()),
            Ok(ParseOutcome::Version) => print_and_exit(concat!("b3sums ", env!("B3SUM_BUILD_VERSION"), "\n").as_bytes()),
            Err(msg) => {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "error: {msg}\n\nUsage: b3sum [OPTIONS] [FILE]...\n\nFor more information, try '--help'.");
                let _ = stderr.flush();
                std::process::exit(2);
            }
        };
        let file_args = parsed.files;
        if let Command::Hash { format, seek, length } = parsed.command {
            if format == args::OutputFormat::Raw && file_args.len() > 1 {
                bail!("Only one filename can be provided when using --raw");
            }
            // BLAKE3's output is 2^64 - 1 bytes long. A request past its end
            // was a panic for text, and for --raw fewer bytes than asked for,
            // with success.
            if seek.checked_add(length).is_none() {
                bail!("--seek {} and --length {} ask for output past its end, at 2^64 - 1 bytes", seek, length);
            }
        }
        // Crash-only: leak the single key or context string once for `'static` Mode.
        let mode: blake3::Mode<'static> = match parsed.key_mode {
            KeyMode::Keyed => {
                let key: &'static [u8; blake3::KEY_LEN] = Box::leak(Box::new(read_key_from_stdin()?));
                blake3::Mode::Keyed(key)
            }
            KeyMode::DeriveKey(context) => {
                let ctx: &'static str = Box::leak(context.into_boxed_str());
                blake3::Mode::DeriveKey(ctx)
            }
            KeyMode::Plain => blake3::Mode::Plain,
        };
        let base_hasher = blake3::convenience::Hasher::new(mode, None);
        Ok(Self { file_args, command: parsed.command, num_threads: parsed.num_threads, no_mmap: parsed.no_mmap, mode, base_hasher })
    }

    #[cfg(test)]
    pub(crate) fn for_test_plain(file_args: Vec<PathBuf>) -> Self {
        Self {
            file_args,
            command: Command::Hash { length: blake3::OUT_LEN as u64, seek: 0, format: args::OutputFormat::Text(args::TextFormat::Gnu) },
            num_threads: None,
            no_mmap: false,
            mode: blake3::Mode::Plain,
            base_hasher: blake3::convenience::Hasher::new(blake3::Mode::Plain, None),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_plain_threads(file_args: Vec<PathBuf>, num_threads: usize) -> Self {
        let mut args = Self::for_test_plain(file_args);
        args.num_threads = std::num::NonZeroUsize::new(num_threads);
        args
    }

    #[inline(always)]
    fn is_standard_32(&self) -> bool {
        match self.command {
            Command::Hash { seek, length, .. } => seek == 0 && length <= blake3::OUT_LEN as u64,
            Command::Check { .. } | Command::Outboard { .. } => true,
        }
    }

    fn check(&self) -> bool {
        matches!(self.command, Command::Check { .. })
    }

    fn outboard(&self) -> Option<&Path> {
        match &self.command {
            Command::Outboard { dir, .. } => Some(dir.as_path()),
            _ => None,
        }
    }

    pub(crate) fn output_format(&self) -> args::OutputFormat {
        match self.command {
            Command::Hash { format, .. } => format,
            Command::Outboard { format, .. } => args::OutputFormat::Text(format),
            Command::Check { .. } => unreachable!("output_format called in --check mode"),
        }
    }

    pub(crate) fn len(&self) -> u64 {
        match self.command {
            Command::Hash { length, .. } => length,
            Command::Check { .. } | Command::Outboard { .. } => blake3::OUT_LEN as u64,
        }
    }

    fn seek(&self) -> u64 {
        match self.command {
            Command::Hash { seek, .. } => seek,
            Command::Check { .. } | Command::Outboard { .. } => 0,
        }
    }

    /// The map of `file`, unless `--no-mmap` asked for none or the file
    /// cannot be mapped: the one place b3sum maps a file to hash it. A
    /// mapped file must not be modified in place while being hashed (see
    /// `README.md`; pass `--no-mmap` for live files). A shortened file stops
    /// the process with a user-facing diagnostic when its lost pages are read
    /// (`explain_sigbus`). (BLAKE3 #432: the option was accepted and did
    /// nothing.)
    #[cfg(unix)]
    pub(crate) fn map(&self, file: &impl std::os::fd::AsRawFd, len: u64) -> Option<mmap::Mmap> {
        if self.no_mmap {
            return None;
        }
        #[cfg(test)]
        MAPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Sound: the mapping is read-only and the CLI documents that files
        // must not be modified concurrently while hashed (pass `--no-mmap`
        // for mutable inputs; truncation outside the final page triggers
        // `explain_sigbus`).
        unsafe { mmap::Mmap::map(file, len) }.ok()
    }

    #[cfg(not(unix))]
    pub(crate) fn map(&self, _file: &File, _len: u64) -> Option<mmap::Mmap> {
        let _ = self.no_mmap;
        None
    }

    fn keyed(&self) -> bool {
        matches!(self.mode, blake3::Mode::Keyed(_))
    }

    pub(crate) fn quiet(&self) -> bool {
        matches!(self.command, Command::Check { quiet: true })
    }
}

#[inline]
pub(crate) fn hash_slice_32(mode: blake3::Mode<'_>, bytes: &[u8]) -> blake3::Hash {
    if use_pool_for(bytes.len()) {
        let mut hasher = blake3::convenience::Hasher::new(mode, Some(bytes.len() as u64));
        blake3::throughput::update_multithreaded(&mut hasher, bytes);
        hasher.finalize()
    } else {
        blake3::convenience::hash_with(mode, bytes)
    }
}

/// Whether `path` is the operand that stands for standard input: `-`
/// itself. (Paths compare by their parts, so `-/` and `-/.` were taken
/// for it too, and a file of that name was never opened.)
#[cfg(unix)]
pub(crate) fn is_stdin(path: &Path) -> bool {
    path.as_os_str() == "-"
}

/// Whether standard input is named more than once (either literally `-` or
/// by a stream alias under `/dev` or `/proc`, including relative spellings
/// resolved against the working directory). A stream is read once in operand
/// order rather than split across file worker threads.
pub(crate) fn stdin_named_twice(paths: &[PathBuf], stdin_ctx: &StdinContext) -> bool {
    let mut stream_refs = 0usize;
    #[cfg(target_os = "macos")]
    let mut dash_refs = 0usize;
    for path in paths {
        match stdin_ctx.classify(path) {
            InputRole::StdinDash => {
                #[cfg(target_os = "macos")]
                {
                    dash_refs += 1;
                }
                stream_refs += 1;
            }
            #[cfg(unix)]
            InputRole::StdinStreamAlias => {
                stream_refs += 1;
            }
            InputRole::Path => {}
        }
    }
    #[cfg(target_os = "macos")]
    if dash_refs > 0 && paths.len() > 1 {
        return true;
    }
    stream_refs > 1
}

/// Unified opened input descriptor produced once by [`open_input`] for standard
/// hashing, extended output, and `--outboard`: keyed-stdin refusal, forbidden
/// checkfile-stream checks, and byte-stream validation happen in one place.
enum OpenedInput {
    /// Standard input as a stream (or non-zero-offset regular file), validated.
    StdinStream,
    /// Standard input as a regular file at offset 0 (`b3sum < file`).
    StdinFile(File, file_end::FdMeta),
    /// Ordinary opened path with `fstat` metadata, validated.
    File(File, file_end::FdMeta),
}

fn open_input(args: &Args, path: &Path, stdin_ctx: &StdinContext, forbidden: Option<StreamId>, allow_stdin_file_fast_path: bool) -> err::Result<OpenedInput> {
    if args.keyed() && stdin_ctx.is_stdin_alias_any_kind(path) {
        bail!("Cannot open `-` in keyed mode");
    }
    let role = stdin_ctx.classify(path);
    #[cfg(unix)]
    let is_stdin_input = matches!(role, InputRole::StdinDash | InputRole::StdinStreamAlias);
    #[cfg(windows)]
    let is_stdin_input = matches!(role, InputRole::StdinDash);
    if is_stdin_input {
        if args.keyed() {
            bail!("Cannot open `-` in keyed mode");
        }
        if let Some(forbid) = forbidden
            && stdin_ctx.stdin_stream_id() == Some(forbid)
        {
            bail!("standard input is the checkfile; it cannot also be a file to check");
        }
        if allow_stdin_file_fast_path
            && role == InputRole::StdinDash
            && let Some((file, meta)) = stdin_file()
        {
            return Ok(OpenedInput::StdinFile(file, meta));
        }
        #[cfg(unix)]
        file_end::validate_byte_stream_fd(0)?;
        #[cfg(windows)]
        file_end::validate_stdin_handle()?;
        Ok(OpenedInput::StdinStream)
    } else {
        let (file, meta) = file_end::open_checked(path, forbidden)?;
        Ok(OpenedInput::File(file, meta))
    }
}

/// Fast standard-mode (`seek == 0 && len <= 32`) single-path hasher.
pub(crate) fn hash_path_hash(args: &Args, path: &Path, stdin_ctx: &StdinContext, forbidden: Option<StreamId>) -> err::Result<blake3::Hash> {
    match open_input(args, path, stdin_ctx, forbidden, true)? {
        OpenedInput::StdinStream => {
            let mut hasher = args.base_hasher.clone();
            update_from(&mut hasher, file_end::RawStdin::new())?;
            Ok(hasher.finalize())
        }
        OpenedInput::StdinFile(file, meta) => {
            // `b3sum < file`: advance fd 0 to the exact byte count hashed if the
            // fast path (mmap/pread/direct/ring/win-overlapped) left its cursor at 0.
            let hr = hash_open_file_with_meta(args, file, meta)?;
            if !hr.cursor_moved && hr.bytes_hashed > 0 {
                #[cfg(unix)]
                {
                    // Sound: `lseek` on open descriptor 0 touches no memory.
                    let rc = unsafe { libc::lseek(0, hr.bytes_hashed as libc::off_t, libc::SEEK_SET) };
                    if rc < 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                }
                #[cfg(windows)]
                file_end::advance_stdin_cursor(hr.bytes_hashed)?;
            }
            Ok(hr.hash)
        }
        OpenedInput::File(file, meta) => Ok(hash_open_file_with_meta(args, file, meta)?.hash),
    }
}

/// Standard input as a file, where it is a regular file read from its
/// start (`b3sum < file`): the same file, its position shared (the
/// caller moves it past the consumed bytes once hashed). Uses `fstat(0)`
/// and `lseek(0, 0, SEEK_CUR)` first so no spare descriptor is touched
/// unless needed, returning the already-queried [`file_end::FdMeta`].
#[cfg(unix)]
fn stdin_file() -> Option<(File, file_end::FdMeta)> {
    use std::os::fd::AsFd;
    file_end::ensure_readable_fd(0).ok()?;
    let meta = file_end::fstat_fd(0).ok()?;
    if !meta.is_file() {
        return None;
    }
    // Sound: querying current offset of open descriptor 0 touches no memory.
    let pos = unsafe { libc::lseek(0, 0, libc::SEEK_CUR) };
    if pos != 0 {
        return None;
    }
    Some((File::from(io::stdin().as_fd().try_clone_to_owned().ok()?), meta))
}

#[cfg(windows)]
fn stdin_file() -> Option<(File, file_end::FdMeta)> {
    file_end::stdin_file()
}

/// Stream an already-opened `file` sequentially to actual EOF without creating
/// a memory mapping (used after an `O_DIRECT` read observes that the file's
/// length changed, so a stale mapping is never hashed), using the already-
/// queried `fd_meta` to avoid a redundant `fstat`.
#[cfg(target_os = "linux")]
pub(crate) fn hash_open_file_streaming_with_meta(args: &Args, file: File, fd_meta: file_end::FdMeta) -> err::Result<blake3::Hash> {
    use std::os::fd::AsRawFd;
    file_end::ensure_byte_stream_fd(file.as_raw_fd(), fd_meta.mode_type)?;
    let mut hasher = args.base_hasher.clone();
    update_from(&mut hasher, file)?;
    Ok(hasher.finalize())
}

/// Test convenience wrapper for hashing an open file without pre-queried metadata.
#[cfg(all(test, unix))]
pub(crate) fn hash_open_file(args: &Args, file: File) -> err::Result<blake3::Hash> {
    Ok(hash_open_file_ex(args, file)?.hash)
}

/// Hash an already-opened `file`, querying `fstat` once and forwarding to
/// [`hash_open_file_with_meta`].
#[cfg(all(test, unix))]
pub(crate) fn hash_open_file_ex(args: &Args, file: File) -> err::Result<HashRead> {
    use std::os::fd::AsRawFd;
    let meta = file_end::fstat_fd(file.as_raw_fd())?;
    hash_open_file_with_meta(args, file, meta)
}

/// Hash an already-opened `file` using its already-queried `fd_meta`,
/// returning the digest along with exact byte count and whether the file
/// descriptor's cursor was advanced.
pub(crate) fn hash_open_file_with_meta(args: &Args, mut file: File, fd_meta: file_end::FdMeta) -> err::Result<HashRead> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        file_end::ensure_byte_stream_fd(file.as_raw_fd(), fd_meta.mode_type)?;
    }
    #[cfg(windows)]
    if fd_meta.is_file() {
        let size = fd_meta.len;
        if size <= (2 * file_end::PARALLEL_PIECE) as u64 {
            let cap = (usize::try_from(size).expect("size <= 2 MiB") + 1).max(4096).min(SMALL_MEM_CAP + 1);
            return Ok(file_end::hash_small_sequential(args.mode, &mut file, cap)?);
        }
        let pieces = usize::try_from(size).map_or(usize::MAX, |n| n.div_ceil(file_end::PARALLEL_PIECE));
        let budget = if args.num_threads.is_some() { pool_threads().get() } else { threads().get() };
        let want_workers = file_end::optimal_parallel_threads(budget, args.num_threads.is_some(), pieces);
        let permits = DirectPermits::acquire(want_workers.saturating_sub(1));
        let workers = 1 + permits.extra;
        let par_res = file_end::hash_large_file_parallel(args.mode, &file, size, workers);
        drop(permits);
        match par_res {
            Ok(h) => return Ok(HashRead { hash: h, bytes_hashed: size, cursor_moved: false }),
            Err(file_end::ParallelFailure::Err(e)) => return Err(e.into()),
            Err(file_end::ParallelFailure::Changed | file_end::ParallelFailure::Unavailable) => {
                // Concurrently grown/shrunk file or non-overlappable handle: stream
                // the already-open handle sequentially to real EOF.
                let mut hasher = args.base_hasher.clone();
                let bytes_hashed = update_from_counted(&mut hasher, file)?;
                return Ok(HashRead { hash: hasher.finalize(), bytes_hashed, cursor_moved: true });
            }
        }
    }
    #[cfg(unix)]
    if fd_meta.is_file() {
        let size = fd_meta.len;
        if size < MAP_LEN as u64 {
            let cap = (usize::try_from(size).expect("size < MAP_LEN") + 1).max(4096).min(SMALL_MEM_CAP + 1);
            // On macOS, ANY named regular file (including a local symlink to
            // `/dev/fd/N`, whose `open` shares the inherited open-file offset
            // via `fd(4)`) must read from byte 0 via positioned `pread` so it
            // neither hashes a suffix nor moves a parent's cursor.
            #[cfg(target_os = "macos")]
            {
                let mut buf = Vec::with_capacity(cap);
                return Ok(file_end::finish_positioned_hash(args.mode, &mut file, &mut buf)?);
            }
            #[cfg(not(target_os = "macos"))]
            return Ok(file_end::hash_small_sequential(args.mode, &mut file, cap)?);
        }

        if let Ok(len) = usize::try_from(size)
            && len >= MAP_LEN
        {
            let map = args.map(&file, size);
            if let Some(ref map_ref) = map {
                let warm = resident(map_ref);
                // The tests' seam: a file just written is in the cache.
                #[cfg(all(test, target_os = "linux"))]
                let warm = warm && !linux_pipe::force_miss();
                if warm {
                    // Release the open file descriptor once the mapping is known
                    // warm so tight FD limits (e.g. RLIMIT_NOFILE=4) still have a
                    // spare FD if `hash_slice_32` triggers lazy NUMA sysfs reads.
                    drop(file);
                    let map = map.unwrap();
                    let h = hash_slice_32(args.mode, &map);
                    let map_len = map.len() as u64;
                    hold(map);
                    return Ok(HashRead { hash: h, bytes_hashed: map_len, cursor_moved: false });
                }
            }
            #[cfg(target_os = "linux")]
            if map.is_none() && size < POOL_START_LEN as u64 {
                // Single unmapped (`--no-mmap`) file in `512 KiB..4 MiB`: read
                // directly into a size-fitted buffer instead of touching
                // `threads()` / NUMA discovery and the `4 MiB` TLS streaming buffer.
                return Ok(file_end::hash_small_sequential(args.mode, &mut file, (len + 1).min(SMALL_MEM_CAP + 1))?);
            }
            #[cfg(target_os = "linux")]
            if threads().get() == 1 {
                drop(map);
                if size < POOL_START_LEN as u64 {
                    return Ok(file_end::hash_small_sequential(args.mode, &mut file, (len + 1).min(SMALL_MEM_CAP + 1))?);
                }
                if direct::is_for(&file, size) {
                    match direct::hash_uring_1t(args.mode, &file, len) {
                        Ok(h) => return Ok(HashRead { hash: h, bytes_hashed: len as u64, cursor_moved: false }),
                        Err(f) => {
                            if f.changed()? {
                                let mut hasher = args.base_hasher.clone();
                                let bytes_hashed = update_from_counted(&mut hasher, file)?;
                                return Ok(HashRead { hash: hasher.finalize(), bytes_hashed, cursor_moved: true });
                            }
                        }
                    }
                }
                if let Some(res) = linux_pipe::hash_single_cold_large_file_1t(args, &file, size) {
                    let (hash, bytes_hashed) = res?;
                    return Ok(HashRead { hash, bytes_hashed, cursor_moved: false });
                }
                // No ring to read it through (a sandbox that refuses
                // io_uring, a kernel without IORING_OP_READ): stream below.
            } else {
                // A file of 4 MiB or more: cold files read past the page cache
                // (`O_DIRECT`), while warm unmapped (`--no-mmap`) files read
                // in parallel through the page cache via `pread`, avoiding both
                // `mmap` and the single-thread `read()` copy bottleneck. Under
                // `--num-threads`, concurrent file workers lease extra helper
                // threads from one shared spare permit pool so total active
                // threads stay within `--num-threads`.
                let want_total = if args.num_threads.is_some() { pool_threads().get() } else { threads().get() }.min(DIRECT_THREADS);
                let permits = DirectPermits::acquire(want_total.saturating_sub(1));
                let direct_threads = 1 + permits.extra;
                let mut parallel_res =
                    if direct::is_for(&file, size) { Some(direct::hash(args.mode, &file, len, direct_threads, &mut direct::Piece::new())) } else { None };
                if map.is_none() && size >= direct::DIRECT_MIN && matches!(parallel_res, None | Some(Err(direct::Failure::Unavailable))) {
                    parallel_res = Some(direct::hash_buffered(args.mode, &file, len, direct_threads));
                }
                drop(permits);
                if let Some(parallel_res) = parallel_res {
                    match parallel_res {
                        Ok(h) => {
                            drop(map);
                            return Ok(HashRead { hash: h, bytes_hashed: len as u64, cursor_moved: false });
                        }
                        Err(f) => {
                            if f.changed()? {
                                // The direct reader observed the file grew or shrank: discard
                                // the stale mapping and stream the open descriptor to actual EOF.
                                drop(map);
                                let mut hasher = args.base_hasher.clone();
                                let bytes_hashed = update_from_counted(&mut hasher, file)?;
                                return Ok(HashRead { hash: hasher.finalize(), bytes_hashed, cursor_moved: true });
                            }
                        }
                    }
                }
                if let Some(map) = map {
                    // Multi-threaded single cold file (`>= 512 KiB`): start the pool
                    // only if the budget allows `> 1` threads so a temporary width of 1
                    // does not freeze the global singleton at 1.
                    let _ = try_init_parallel_pool();
                    let h = hash_slice_32(args.mode, &map);
                    let map_len = map.len() as u64;
                    hold(map);
                    return Ok(HashRead { hash: h, bytes_hashed: map_len, cursor_moved: false });
                }
            }
            #[cfg(not(target_os = "linux"))]
            drop(map);
        }
    }

    let mut hasher = args.base_hasher.clone();
    #[cfg(target_os = "macos")]
    if fd_meta.is_file() {
        use std::os::fd::AsFd;
        let bytes_hashed = update_from_counted(&mut hasher, file_end::PreadReader::new(file.as_fd(), 0))?;
        return Ok(HashRead { hash: hasher.finalize(), bytes_hashed, cursor_moved: false });
    }
    let bytes_hashed = update_from_counted(&mut hasher, file)?;
    Ok(HashRead { hash: hasher.finalize(), bytes_hashed, cursor_moved: true })
}

fn hash_path(args: &Args, path: &Path, stdin_ctx: &StdinContext) -> err::Result<blake3::OutputReader> {
    let mut hasher = args.base_hasher.clone();
    match open_input(args, path, stdin_ctx, None, false)? {
        OpenedInput::StdinStream | OpenedInput::StdinFile(..) => {
            update_from(&mut hasher, file_end::RawStdin::new())?;
        }
        #[allow(unused_mut)]
        OpenedInput::File(mut file, fd_meta) => {
            #[cfg(target_os = "macos")]
            if fd_meta.is_file() {
                use std::os::fd::AsFd;
                if fd_meta.len >= MAP_LEN as u64
                    && let Some(map) = mapped(args, &file, fd_meta.len)
                {
                    drop(file);
                    update(&mut hasher, &map);
                    hold(map);
                } else {
                    update_from(&mut hasher, file_end::PreadReader::new(file.as_fd(), 0))?;
                }
            } else {
                update_from(&mut hasher, file)?;
            }
            #[cfg(not(target_os = "macos"))]
            if fd_meta.is_file() && fd_meta.len < MAP_LEN as u64 {
                let mut buf = Vec::new();
                let reached_eof =
                    file_end::read_sequential_capped_seeded(&mut file, usize::try_from(fd_meta.len).expect("len < MAP_LEN"), SMALL_MEM_CAP, &mut buf)?;
                update(&mut hasher, &buf);
                if !reached_eof {
                    update_from(&mut hasher, file)?;
                }
            } else if fd_meta.is_file()
                && let Some(map) = mapped(args, &file, fd_meta.len)
            {
                drop(file);
                update(&mut hasher, &map);
                hold(map);
            } else {
                update_from(&mut hasher, file)?;
            }
        }
    }
    let mut output_reader = hasher.finalize_xof();
    output_reader.set_position(args.seek());
    Ok(output_reader)
}

#[cfg(unix)]
const HOLD_BYTES: u64 = 1 << 30;
#[cfg(unix)]
const HOLD_MAPS: usize = 2048;
#[cfg(unix)]
static HELD_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(unix)]
static HELD_MAPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Cached OS virtual memory page size, validated positive once.
#[cfg(unix)]
pub(crate) fn page_size() -> usize {
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // Sound: `sysconf(_SC_PAGESIZE)` queries an immutable OS constant.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(ps).ok().filter(|&n| n > 0).expect("OS page size must be positive")
    })
}

#[cfg(unix)]
pub(crate) fn hold(map: mmap::Mmap) {
    use std::sync::atomic::Ordering;
    let page = page_size() as u64;
    let bytes = (map.len() as u64).div_ceil(page).saturating_mul(page);
    if HELD_MAPS.fetch_add(1, Ordering::Relaxed) + 1 <= HOLD_MAPS {
        if HELD_BYTES.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes) <= HOLD_BYTES {
            std::mem::forget(map);
            return;
        }
        HELD_BYTES.fetch_sub(bytes, Ordering::Relaxed);
    }
    HELD_MAPS.fetch_sub(1, Ordering::Relaxed);
}

#[cfg(not(unix))]
pub(crate) fn hold(_map: mmap::Mmap) {}

/// Reserve all but `remaining_pages` of the hold budget in tests without mapping
/// a multi-GiB sparse filler (`RLIMIT_AS`-safe on 4 KiB and 64 KiB kernels; #568).
#[cfg(all(test, unix))]
pub(crate) fn set_hold_budget_remaining_for_test(remaining_pages: u64) {
    let remain_bytes = remaining_pages.saturating_mul(page_size() as u64);
    assert!(remain_bytes <= HOLD_BYTES);
    HELD_BYTES.store(HOLD_BYTES - remain_bytes, std::sync::atomic::Ordering::Relaxed);
    HELD_MAPS.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// The files this process has mapped (`Args::map`). Atomic so multi-threaded
/// `linux_pipe::hash_paths` counts maps across all worker threads (#504).
#[cfg(test)]
pub(crate) static MAPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn mapped(args: &Args, file: &File, len: u64) -> Option<mmap::Mmap> {
    if len < MAP_LEN as u64 {
        return None;
    }
    let map = args.map(file, len)?;
    if cfg!(target_os = "linux") {
        return Some(map);
    }
    resident(&map).then_some(map)
}

#[cfg(unix)]
pub(crate) fn resident(map: &mmap::Mmap) -> bool {
    if map.is_empty() {
        return false;
    }
    let mut vec = 0u8;
    // Sound: `map` is non-empty (at least one mapped page) and `vec` is a valid
    // 1-byte output buffer; `mincore` queries residency without dereferencing.
    let rc = unsafe { libc::mincore(map.as_ptr() as *mut libc::c_void, 1, (&mut vec as *mut u8).cast()) };
    rc == 0 && vec & 1 == 1
}

#[cfg(not(unix))]
pub(crate) fn resident(_map: &mmap::Mmap) -> bool {
    false
}

pub(crate) const MAP_LEN: usize = POOL_LEN;

const POOL_LEN: usize = 512 << 10;
/// Starting the thread pool in a one-shot CLI process costs ~15-25 us per worker
/// thread (~0.3-2 ms), which exceeds the whole hash time below ~4 MiB; once
/// started, inputs from `POOL_LEN` up use it.
const POOL_START_LEN: usize = 4 << 20;

/// The threads that read one cold file directly, each a read at a time:
/// a drive's answer grows little past this many reads at once (a Ryzen
/// 9700X's: 5.7 GB/s at 2, 8.8 at 4, 10.3 at 8, 10.7 at 16).
#[cfg(target_os = "linux")]
pub(crate) const DIRECT_THREADS: usize = 16;

/// Hard ceiling on effective `--num-threads` so absurd values (e.g. `usize::MAX`)
/// are bounded cleanly as an upper limit instead of aborting in pool allocation.
const MAX_THREADS: usize = 1024;

static POOL_ONCE: std::sync::Once = std::sync::Once::new();
/// Actual width of the initialized global pool (0 before initialization),
/// distinct from prospective [`pool_threads()`] budget.
static ACTUAL_POOL_THREADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct ThreadBudget {
    file_threads: usize,
    pool_threads: usize,
    leased_direct: usize,
    strict: bool,
}

static THREAD_BUDGET: std::sync::Mutex<ThreadBudget> =
    std::sync::Mutex::new(ThreadBudget { file_threads: 1, pool_threads: 0, leased_direct: 0, strict: false });

fn lock_budget() -> std::sync::MutexGuard<'static, ThreadBudget> {
    THREAD_BUDGET.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn init_pool_once(n: usize) {
    let _ = init_pool_inner(n, true);
}

/// Start the global thread pool only when the budget currently allows more than
/// one thread, reserving the width atomically under `THREAD_BUDGET` so a
/// temporary width of 1 (during a strict file batch or direct-I/O lease) leaves
/// the singleton uninitialized for later parallel work.
fn try_init_parallel_pool() -> bool {
    init_pool_inner(MAX_THREADS, false) > 1
}

fn init_pool_inner(n: usize, allow_single: bool) -> usize {
    let actual = actual_pool_threads();
    if actual != 0 {
        return actual;
    }
    {
        let mut b = lock_budget();
        if b.pool_threads == 0 {
            let leased = if b.strict { b.leased_direct } else { 0 };
            let limit =
                if b.strict || !allow_single { threads().get().saturating_sub(b.file_threads.saturating_add(leased)).saturating_add(1) } else { MAX_THREADS };
            let chosen = n.min(limit).clamp(1, MAX_THREADS);
            if !allow_single && chosen <= 1 {
                return 0;
            }
            b.pool_threads = chosen;
        }
    }
    POOL_ONCE.call_once(|| {
        let chosen = lock_budget().pool_threads;
        blake3::initialize_multithreaded(std::num::NonZeroUsize::new(chosen));
        ACTUAL_POOL_THREADS.store(chosen, std::sync::atomic::Ordering::Release);
    });
    actual_pool_threads()
}

/// Actual initialized width of the global thread pool (0 if not yet started).
pub(crate) fn actual_pool_threads() -> usize {
    ACTUAL_POOL_THREADS.load(std::sync::atomic::Ordering::Acquire)
}

/// Cap on file-worker threads for a batch, respecting any background worker
/// threads already started in the global pool so total simultaneous hashing
/// threads stay within `--num-threads` across multiple batches/checkfiles.
pub(crate) fn max_file_threads(total: usize) -> usize {
    let bg_workers = lock_budget().pool_threads.saturating_sub(1);
    total.saturating_sub(bg_workers).max(1)
}

#[inline]
fn use_pool_for(len: usize) -> bool {
    let actual = actual_pool_threads();
    if actual != 0 {
        len >= POOL_LEN && actual > 1
    } else if len >= POOL_START_LEN {
        try_init_parallel_pool()
    } else {
        false
    }
}

fn cap_requested_threads(requested: std::num::NonZeroUsize) -> std::num::NonZeroUsize {
    let avail = std::thread::available_parallelism().map_or(64, |n| n.get());
    let cap = avail.saturating_mul(4).clamp(64, MAX_THREADS);
    std::num::NonZeroUsize::new(requested.get().min(cap).max(1)).expect("capped thread count is nonzero")
}

#[cfg(test)]
thread_local! {
    /// For the tests: the inputs this thread read in pieces ([`update_from`]).
    pub(crate) static STREAMED: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

static THREADS: std::sync::OnceLock<std::num::NonZeroUsize> = std::sync::OnceLock::new();

#[cfg(all(test, target_os = "linux"))]
pub(crate) static CONFINEMENT_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(target_os = "linux")]
fn confine_cli_once() {
    static CONFINED: std::sync::Once = std::sync::Once::new();
    CONFINED.call_once(|| {
        #[cfg(test)]
        CONFINEMENT_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        numa::confine_cli_to_one_node();
    });
}

/// Apply `--num-threads` before hashing begins. Runs with `--num-threads > 1`
/// confine to one Linux memory node eagerly before `available_parallelism()`
/// caps the request; `--num-threads 1` and default runs defer confinement to
/// the first `threads()` demand (so single-threaded paths that never ask for
/// workers skip `/sys/devices/system` NUMA discovery: BLAKE3 #469).
pub(crate) fn configure_threads(args: &Args) {
    if let Some(requested) = args.num_threads {
        #[cfg(target_os = "linux")]
        if requested.get() > 1 {
            confine_cli_once();
        }
        THREADS.set(cap_requested_threads(requested)).expect("main sets the threads first");
        lock_budget().strict = true;
    }
}

pub(crate) fn threads() -> std::num::NonZeroUsize {
    *THREADS.get_or_init(|| {
        // Confine lazily on the first default `threads()` demand so single-
        // threaded paths that never query worker count skip per-process
        // `/sys/devices/system` NUMA discovery on multi-socket Linux hosts (#469).
        #[cfg(target_os = "linux")]
        confine_cli_once();
        std::thread::available_parallelism().unwrap_or(std::num::NonZeroUsize::MIN)
    })
}

/// Scoped accounting for active file-worker threads under `--num-threads`.
/// Shares one mutex-serialized hashing thread budget across file workers,
/// global pool background workers, and `direct::hash` helper threads (#515).
pub(crate) struct FileThreadsGuard {
    prev_file: usize,
    prev_strict: bool,
}

impl FileThreadsGuard {
    pub(crate) fn enter(file_threads: usize) -> Self {
        let capped = file_threads.clamp(1, threads().get());
        let mut b = lock_budget();
        let prev_file = core::mem::replace(&mut b.file_threads, capped);
        let prev_strict = core::mem::replace(&mut b.strict, true);
        Self { prev_file, prev_strict }
    }
}

impl Drop for FileThreadsGuard {
    fn drop(&mut self) {
        let mut b = lock_budget();
        b.strict = self.prev_strict;
        b.file_threads = self.prev_file;
    }
}

/// Shared lease of extra helper threads for `direct::hash` and streaming
/// overlap readers under strict `--num-threads` budgeting, serialized
/// atomically with pool initialization.
pub(crate) struct DirectPermits {
    pub(crate) extra: usize,
    leased: bool,
}

impl DirectPermits {
    pub(crate) fn acquire(want_extra: usize) -> Self {
        if want_extra == 0 {
            return Self { extra: 0, leased: false };
        }
        let mut b = lock_budget();
        if !b.strict {
            return Self { extra: want_extra, leased: false };
        }
        let used = b.file_threads.saturating_add(b.pool_threads.saturating_sub(1)).saturating_add(b.leased_direct);
        let take = threads().get().saturating_sub(used).min(want_extra);
        if take == 0 {
            return Self { extra: 0, leased: false };
        }
        b.leased_direct += take;
        Self { extra: take, leased: true }
    }
}

impl Drop for DirectPermits {
    fn drop(&mut self) {
        if self.leased && self.extra > 0 {
            let mut b = lock_budget();
            b.leased_direct = b.leased_direct.saturating_sub(self.extra);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(crate) fn pool_threads() -> std::num::NonZeroUsize {
    let b = lock_budget();
    let leased_direct = if b.strict { b.leased_direct } else { 0 };
    std::num::NonZeroUsize::new(threads().get().saturating_sub(b.file_threads.saturating_add(leased_direct)).saturating_add(1)).expect("at least one thread")
}

pub(crate) fn update(hasher: &mut blake3::convenience::Hasher, input: &[u8]) {
    if use_pool_for(input.len()) {
        blake3::throughput::update_multithreaded(hasher, input);
    } else {
        hasher.update(input);
    }
}

const STREAM_PIECE: usize = 4 << 20;

const _: () = {
    assert!(STREAM_PIECE == file_end::SMALL_MEM_CAP);
    assert!(POOL_START_LEN == STREAM_PIECE);
    #[cfg(target_os = "linux")]
    assert!(direct::DIRECT_MIN >= STREAM_PIECE as u64);
};

struct StreamBuffers {
    first: Vec<u8>,
    /// Allocated lazily only on the multi-threaded overlap branch, so
    /// single-threaded runs and streams that finish within the first 4 MiB
    /// piece never allocate a second 4 MiB buffer.
    second: Option<Vec<u8>>,
}

thread_local! {
    static BUFFERS: std::cell::RefCell<StreamBuffers> = std::cell::RefCell::new(StreamBuffers { first: vec![0; STREAM_PIECE], second: None });
}

/// Minimum read request length so Linux `pipe2(O_DIRECT)` packet-mode pipes
/// (which buffer up to one kernel `PAGE_SIZE` per packet in `fs/pipe.c` and
/// discard any unread tail on a short `read`) never silently truncate a packet
/// on 4 KiB, 16 KiB, or 64 KiB page kernels (#515).
pub(crate) fn min_packet_read_len() -> usize {
    #[cfg(target_os = "linux")]
    {
        page_size().max(4096)
    }
    #[cfg(not(target_os = "linux"))]
    {
        4096
    }
}

/// Fill `buffer` from `reader`, returning `(bytes_read, reached_eof)`.
/// Keeps every read request `>= min_packet_read_len()` (at least one kernel
/// page on Linux) when filling a piece buffer so `pipe2(O_DIRECT)` packet-mode
/// pipes never discard a packet tail on a short trailing read (#515);
/// `reached_eof` is true only when `reader.read` actually returns `Ok(0)`.
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<(usize, bool)> {
    let min_read = min_packet_read_len();
    let mut filled = 0;
    while filled < buffer.len() {
        if filled > 0 && buffer.len() >= min_read && buffer.len() - filled < min_read {
            return Ok((filled, false));
        }
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => return Ok((filled, true)),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((filled, false))
}

fn update_from(hasher: &mut blake3::convenience::Hasher, reader: impl Read + Send) -> io::Result<()> {
    update_from_counted(hasher, reader).map(|_| ())
}

pub(crate) fn update_from_counted(hasher: &mut blake3::convenience::Hasher, mut reader: impl Read + Send) -> io::Result<u64> {
    #[cfg(test)]
    STREAMED.with(|streamed| streamed.set(streamed.get() + 1));
    BUFFERS.with_borrow_mut(|bufs| {
        let first = &mut bufs.first;
        let (mut len, eof) = fill(&mut reader, first)?;
        let mut total = len as u64;
        if eof {
            update(hasher, &first[..len]);
            return Ok(total);
        }
        // Only spawn an overlapped reader thread when the global thread budget
        // grants an extra thread permit; otherwise stay single-threaded without
        // allocating a second 4 MiB TLS buffer.
        let permit = DirectPermits::acquire(usize::from(threads().get() > 1));
        if permit.extra == 1 {
            let second = bufs.second.get_or_insert_with(|| vec![0; STREAM_PIECE]);
            let spawned = std::thread::scope(|scope| {
                let (free_tx, free_rx) = std::sync::mpsc::sync_channel::<&mut [u8]>(1);
                let (full_tx, full_rx) = std::sync::mpsc::sync_channel::<(&mut [u8], io::Result<(usize, bool)>)>(1);
                let reader_ref = &mut reader;
                if std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        for buffer in free_rx {
                            let read = fill(reader_ref, buffer);
                            let last = !matches!(read, Ok((_, false)));
                            if full_tx.send((buffer, read)).is_err() || last {
                                break;
                            }
                        }
                    })
                    .is_err()
                {
                    return None;
                }
                free_tx.send(&mut second[..]).expect("the reader waits for a buffer");
                let mut current: &mut [u8] = &mut first[..];
                let mut cur_len = len;
                loop {
                    update(hasher, &current[..cur_len]);
                    let (next, read) = full_rx.recv().expect("the reader sends every piece");
                    let (next_len, next_eof) = match read {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    total += next_len as u64;
                    if next_eof {
                        update(hasher, &next[..next_len]);
                        return Some(Ok(total));
                    }
                    free_tx.send(current).expect("the reader waits for a buffer");
                    current = next;
                    cur_len = next_len;
                }
            });
            if let Some(res) = spawned {
                return res;
            }
        }
        drop(permit);
        loop {
            update(hasher, &first[..len]);
            let (next_len, next_eof) = fill(&mut reader, first)?;
            total += next_len as u64;
            if next_eof {
                update(hasher, &first[..next_len]);
                return Ok(total);
            }
            len = next_len;
        }
    })
}

fn read_key_from_stdin() -> err::Result<[u8; blake3::KEY_LEN]> {
    #[cfg(unix)]
    file_end::validate_byte_stream_fd(0)?;
    #[cfg(windows)]
    file_end::validate_stdin_handle()?;
    let mut bytes = Vec::with_capacity(blake3::KEY_LEN + 1);
    let n = file_end::RawStdin::new().take(blake3::KEY_LEN as u64 + 1).read_to_end(&mut bytes)?;
    if n < blake3::KEY_LEN {
        bail!("expected {} key bytes from stdin, found {}", blake3::KEY_LEN, n,)
    } else if n > blake3::KEY_LEN {
        bail!("read more than {} key bytes from stdin", blake3::KEY_LEN)
    } else {
        Ok(bytes[..blake3::KEY_LEN].try_into().unwrap())
    }
}

pub(crate) fn file_worker_cap(args: &Args, total: usize) -> usize {
    if args.num_threads.is_some() { max_file_threads(total) } else { total }
}

/// Hash `paths` in standard 32-byte mode (`seek == 0 && len <= 32`) across
/// cores (using `linux_pipe` on Linux and worker threads elsewhere), invoking
/// `on_ordered(idx, result)` in exact `0..paths.len()` order.
pub(crate) fn hash_paths_32(
    args: &Args,
    paths: &[PathBuf],
    stdin_ctx: &StdinContext,
    forbidden: Option<StreamId>,
    on_ordered: &mut dyn FnMut(usize, err::Result<blake3::Hash>) -> bool,
) {
    if paths.is_empty() {
        return;
    }
    if paths.len() == 1 {
        let _ = on_ordered(0, hash_path_hash(args, &paths[0], stdin_ctx, forbidden));
        return;
    }
    if stdin_named_twice(paths, stdin_ctx) {
        for (i, path) in paths.iter().enumerate() {
            if !on_ordered(i, hash_path_hash(args, path, stdin_ctx, forbidden)) {
                break;
            }
        }
        return;
    }

    #[cfg(target_os = "linux")]
    if linux_pipe::applies_to_paths(args, paths, stdin_ctx) {
        linux_pipe::hash_paths(args, paths, forbidden, on_ordered);
        return;
    }

    let total = threads().get();
    #[cfg(windows)]
    let desired = file_end::optimal_parallel_threads(file_worker_cap(args, total), args.num_threads.is_some(), paths.len());
    #[cfg(not(windows))]
    let desired = file_worker_cap(args, total).min(paths.len());
    let threads = file_end::cap_file_workers(desired, 2, 4);
    let _file_threads_guard = args.num_threads.map(|_| FileThreadsGuard::enter(threads));
    run_ordered_collector(paths.len(), threads, |i| hash_path_hash(args, &paths[i], stdin_ctx, forbidden), on_ordered);
}

/// Indexed out-of-order result buffer that drains a contiguous prefix in order
/// and stops immediately on a rejected emission.
pub(crate) struct OrderedCollector<T> {
    results: Vec<Option<T>>,
    emitted: usize,
    stopped: bool,
}

impl<T> OrderedCollector<T> {
    pub(crate) fn new(count: usize) -> Self {
        Self { results: (0..count).map(|_| None).collect(), emitted: 0, stopped: false }
    }

    /// Record `item` at `index` and emit every contiguous ready item in order.
    /// Returns `false` if `emit` declined an item (invoking `on_stop` once).
    pub(crate) fn insert_and_drain(&mut self, index: usize, item: T, emit: &mut (impl FnMut(usize, T) -> bool + ?Sized), on_stop: impl FnOnce()) -> bool {
        self.results[index] = Some(item);
        while self.emitted < self.results.len() {
            let Some(ready) = self.results[self.emitted].take() else { break };
            if !emit(self.emitted, ready) {
                self.stopped = true;
                on_stop();
                return false;
            }
            self.emitted += 1;
        }
        !self.stopped
    }

    pub(crate) fn finish(self, context: &str) {
        assert!(
            self.stopped || self.emitted == self.results.len(),
            "{context} returned after {}/{} items without cancellation",
            self.emitted,
            self.results.len()
        );
    }
}

/// Shared parallel ordered collector for generic plain, extended-output, and
/// Linux hybrid multi-file runs: up to `threads - 1` helper workers and the
/// main thread pull indices via `next` and emit through `emit`. When
/// `on_ordered` returns `false`, one close path publishes
/// `next.fetch_max(count, SeqCst)` and drops `done_rx` before joining helpers
/// so workers stop claiming new operands immediately.
pub(crate) fn run_ordered_workers<O: Send>(
    count: usize,
    threads: usize,
    worker: impl Fn(&std::sync::atomic::AtomicUsize, &mut dyn FnMut(usize, O) -> bool) + Sync,
    mut on_ordered: impl FnMut(usize, O) -> bool,
    mut after_cancel: impl FnMut(usize),
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    if threads <= 1 {
        let mut collector = OrderedCollector::new(count);
        worker(&next, &mut |i, output| {
            collector.insert_and_drain(i, output, &mut on_ordered, || {
                let claimed_before_close = next.fetch_max(count, Ordering::SeqCst).min(count);
                after_cancel(claimed_before_close);
            })
        });
        collector.finish("ordered collector");
        return;
    }
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 1..threads {
            if next.load(Ordering::Acquire) >= count {
                break;
            }
            let (next, done_tx, worker) = (&next, done_tx.clone(), &worker);
            if std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    worker(next, &mut |i, output| done_tx.send((i, output)).is_ok());
                })
                .is_err()
            {
                break;
            }
        }
        drop(done_tx);

        let mut collector = OrderedCollector::new(count);
        let mut take = |i: usize, output: O| -> bool {
            collector.insert_and_drain(i, output, &mut on_ordered, || {
                let claimed_before_close = next.fetch_max(count, Ordering::SeqCst).min(count);
                after_cancel(claimed_before_close);
            })
        };
        let mut keep_going = true;
        worker(&next, &mut |i, output| {
            if !take(i, output) {
                keep_going = false;
                return false;
            }
            while let Ok((wi, wout)) = done_rx.try_recv() {
                if !take(wi, wout) {
                    keep_going = false;
                    return false;
                }
            }
            true
        });
        if keep_going {
            while let Ok((i, output)) = done_rx.recv() {
                if !take(i, output) {
                    break;
                }
            }
        }
        drop(done_rx);
        collector.finish("ordered collector");
    });
}

pub(crate) fn run_ordered_collector<O: Send>(count: usize, threads: usize, work: impl Fn(usize) -> O + Sync, on_ordered: impl FnMut(usize, O) -> bool) {
    run_ordered_collector_inner(count, threads, work, on_ordered, |_| {});
}

pub(crate) fn run_ordered_collector_inner<O: Send>(
    count: usize,
    threads: usize,
    work: impl Fn(usize) -> O + Sync,
    on_ordered: impl FnMut(usize, O) -> bool,
    after_cancel: impl FnMut(usize),
) {
    use std::sync::atomic::Ordering;
    run_ordered_workers(
        count,
        threads,
        |next, emit| loop {
            let i = next.fetch_add(1, Ordering::AcqRel);
            if i >= count || !emit(i, work(i)) {
                break;
            }
        },
        on_ordered,
        after_cancel,
    );
}

/// The outboards' files are created by this many threads, apart from the
/// ones that hash: creating a file takes its directory's lock, so more
/// threads than a few only wait for one another, and the hashing threads
/// would wait with them.
const OUTBOARD_WRITERS: usize = 2;

/// Record one operand failure, flush buffered stdout before writing the
/// diagnostic to stderr, and return `false` if stdout is now poisoned (caller
/// must stop). Shared by every operand driver.
fn report_failure(path: &Path, err: impl core::fmt::Display, out: &mut OutBuf, failed: &mut u64) -> bool {
    *failed = failed.saturating_add(1);
    let _ = out.flush();
    let msg = err.to_string();
    eprintln_safe!("{}: {}: {}", NAME, sanitize_diag_path(path), output::sanitize_diag_str(&msg));
    !out.is_poisoned()
}

fn run_sequential(paths: &[PathBuf], out: &mut OutBuf, mut op: impl FnMut(&Path, &mut OutBuf) -> err::Result<()>) -> u64 {
    let mut failed = 0u64;
    for path in paths {
        if let Err(e) = op(path, out)
            && !report_failure(path, e, out, &mut failed)
        {
            break;
        }
    }
    failed
}

fn emit_ordered<'a, T>(
    args: &'a Args,
    out: &'a mut OutBuf,
    failed: &'a mut u64,
    print: impl Fn(T, &Path, &Args, &mut OutBuf) -> err::Result<()> + 'a,
) -> impl FnMut(usize, err::Result<T>) -> bool + 'a {
    move |idx, res| {
        let path = &args.file_args[idx];
        match res.and_then(|val| print(val, path, args, out)) {
            Ok(()) => true,
            Err(e) => report_failure(path, e, out, failed),
        }
    }
}

fn run_outboard_sequential(args: &Args, dir: &Path, stdin_ctx: &StdinContext, in_a_file: Option<usize>, out: &mut OutBuf) -> u64 {
    let mut rooms = outboard::Rooms::new();
    let mut nodes = Vec::new();
    run_sequential(&args.file_args, out, |path, out| {
        nodes.clear();
        let hash = outboard_of(args, path, stdin_ctx, in_a_file, &mut rooms, &mut nodes)?;
        if !nodes.is_empty() {
            outboard::write_in(dir, &hash, &nodes)?;
        }
        print_hash_output(hash, path, args, out)
    })
}

/// `--outboard DIR`: each file's hash, printed as ever, and its outboard
/// written to DIR/<hash>.obao4 (outboard.rs).
///
/// The files are shared out among threads started once for the run, each
/// with rooms of its own for a file's bytes and chaining values; where
/// there are fewer files than threads, each file takes several. A thread
/// hands each non-empty outboard to the writers and takes the next file.
/// Completed results are emitted immediately in operand order via
/// [`OrderedCollector`] (no all-operands output barrier), and one file is
/// hashed and written directly by the caller's thread without eager thread
/// discovery.
fn outboard_inputs(args: &Args, dir: &Path, stdin_ctx: &StdinContext, out: &mut OutBuf) -> u64 {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    };
    let paths = &args.file_args;
    // Before any file is hashed: a run of short files alone would write
    // nothing, and say nothing of a directory that is not there.
    if !dir.is_dir() {
        eprintln_safe!("{}: {}: not a directory", NAME, sanitize_diag_path(dir));
        return paths.len().max(1) as u64;
    }
    // Single operand, interactive terminal, or repeated stdin aliases: run
    // operands sequentially and emit each line immediately without eager
    // thread discovery (only large files query `threads()` inside `outboard_of`).
    if paths.len() <= 1 || out.is_line_flushed() || stdin_named_twice(paths, stdin_ctx) {
        return run_outboard_sequential(args, dir, stdin_ctx, None, out);
    }
    let total = threads().get();
    let workers = file_end::cap_file_workers(file_worker_cap(args, total).min(paths.len()), 2, OUTBOARD_WRITERS + 4);
    if workers <= 1 {
        return run_outboard_sequential(args, dir, stdin_ctx, Some(1), out);
    }
    let in_a_file = (total / workers).max(1);
    let next = AtomicUsize::new(0);
    let canceled = AtomicBool::new(false);
    // To the writers: a file's index, its hash, its outboard; no more
    // waiting than a few a writer, so that outboards are not made faster
    // than they are written. Back from them: the outboards' buffers, for
    // the next files; and each completed `(index, result)` flows straight to
    // the main thread's ordered emitter.
    type Made = (usize, blake3::Hash, Vec<u8>);
    let (to_writers, made) = mpsc::sync_channel::<Made>(8 * OUTBOARD_WRITERS);
    let (to_workers, spare) = mpsc::channel::<Vec<u8>>();
    let (done_tx, done_rx) = mpsc::channel::<(usize, err::Result<blake3::Hash>)>();
    let (made, spare) = (Mutex::new(made), Mutex::new(spare));
    let mut failed = 0u64;
    let mut fallback_sequential = false;
    {
        let _file_guard = args.num_threads.map(|_| FileThreadsGuard::enter(workers));
        std::thread::scope(|scope| {
            let mut spawned_writers = 0usize;
            for _ in 0..OUTBOARD_WRITERS {
                let done_tx = done_tx.clone();
                let to_workers = to_workers.clone();
                let made = &made;
                let canceled = &canceled;
                if std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        loop {
                            let next_item = made.lock().unwrap().recv();
                            let Ok((i, hash, nodes)) = next_item else { break };
                            if canceled.load(Ordering::Relaxed) {
                                let _ = to_workers.send(nodes);
                                continue;
                            }
                            let res = outboard::write_in(dir, &hash, &nodes).map(|()| hash).map_err(Into::into);
                            let _ = to_workers.send(nodes);
                            let _ = done_tx.send((i, res));
                        }
                    })
                    .is_ok()
                {
                    spawned_writers += 1;
                } else {
                    break;
                }
            }
            let mut spawned_workers = 0usize;
            if spawned_writers > 0 {
                for _ in 0..workers {
                    let to_writers = to_writers.clone();
                    let done_tx = done_tx.clone();
                    let next = &next;
                    let spare = &spare;
                    let canceled = &canceled;
                    if std::thread::Builder::new()
                        .spawn_scoped(scope, move || {
                            let mut rooms = outboard::Rooms::new();
                            let mut nodes = Vec::new();
                            loop {
                                if canceled.load(Ordering::Relaxed) {
                                    break;
                                }
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                let Some(path) = paths.get(i) else { break };
                                nodes.clear();
                                let hashed = outboard_of(args, path, stdin_ctx, Some(in_a_file), &mut rooms, &mut nodes);
                                if canceled.load(Ordering::Relaxed) {
                                    break;
                                }
                                // An empty outboard (a file of one chunk group or less) is no
                                // file: there is nothing in it to read, and creating a file
                                // costs more than hashing a short one.
                                if let Ok(hash) = &hashed
                                    && !nodes.is_empty()
                                {
                                    let _ = to_writers.send((i, *hash, core::mem::take(&mut nodes)));
                                    nodes = spare.lock().unwrap().try_recv().unwrap_or_default();
                                } else if done_tx.send((i, hashed)).is_err() {
                                    break;
                                }
                            }
                        })
                        .is_ok()
                    {
                        spawned_workers += 1;
                    } else {
                        break;
                    }
                }
            }
            drop(to_writers);
            drop(done_tx);

            if spawned_writers == 0 || spawned_workers == 0 {
                fallback_sequential = true;
                return;
            }

            let mut collector = OrderedCollector::new(paths.len());
            let mut on_ordered = emit_ordered(args, out, &mut failed, print_hash_output);
            while let Ok((i, res)) = done_rx.recv() {
                if !collector.insert_and_drain(i, res, &mut on_ordered, || {
                    canceled.store(true, Ordering::Relaxed);
                    next.fetch_max(paths.len(), Ordering::SeqCst);
                }) {
                    break;
                }
            }
            drop(done_rx);
            collector.finish("outboard collector");
        });
    }
    if fallback_sequential {
        return run_outboard_sequential(args, dir, stdin_ctx, Some(1), out);
    }
    failed
}

/// The hash of the input at `path` (`-`: standard input), and its
/// outboard appended to `nodes`. A regular file under MAP_LEN is read into the
/// bounded thread room (promoting to streaming if it grows past MAP_LEN); a
/// longer cold file is read directly on Linux; any other regular file is mapped
/// where it can be (`hold`); stdin, pipes, and non-mapped fallbacks stream in
/// 16 KiB chunk groups without buffering the entire input in memory.
fn outboard_of(
    args: &Args,
    path: &Path,
    stdin_ctx: &StdinContext,
    in_a_file: Option<usize>,
    rooms: &mut outboard::Rooms,
    nodes: &mut Vec<u8>,
) -> err::Result<blake3::Hash> {
    let mode = args.mode;
    let bytes = &mut rooms.bytes;
    bytes.clear();
    let resolve_threads = || in_a_file.unwrap_or_else(|| threads().get());
    let (mut file, fd_meta) = match open_input(args, path, stdin_ctx, None, false)? {
        OpenedInput::StdinStream | OpenedInput::StdinFile(..) => {
            return Ok(outboard::outboard_from_reader(mode, &mut file_end::RawStdin::new(), &mut rooms.cvs, nodes)?);
        }
        OpenedInput::File(file, meta) => (file, meta),
    };
    #[cfg(target_os = "macos")]
    if fd_meta.is_file() {
        use std::os::fd::AsFd;
        if fd_meta.len >= MAP_LEN as u64
            && let Some(map) = args.map(&file, fd_meta.len)
        {
            drop(file);
            let hash = outboard::outboard(mode, &map, resolve_threads(), &mut rooms.cvs, nodes)?;
            hold(map);
            return Ok(hash);
        }
        return Ok(outboard::outboard_from_reader(mode, &mut file_end::PreadReader::new(file.as_fd(), 0), &mut rooms.cvs, nodes)?);
    }
    if fd_meta.is_file() && fd_meta.len < MAP_LEN as u64 {
        if file_end::read_sequential_capped_seeded(&mut file, usize::try_from(fd_meta.len).expect("len < MAP_LEN"), MAP_LEN, bytes)? {
            let t = if bytes.len() <= outboard::GROUP { 1 } else { resolve_threads() };
            return Ok(outboard::outboard(mode, bytes, t, &mut rooms.cvs, nodes)?);
        }
        let mut combined = io::Cursor::new(&bytes[..]).chain(&mut file);
        return Ok(outboard::outboard_from_reader(mode, &mut combined, &mut rooms.cvs, nodes)?);
    }
    if fd_meta.is_file() {
        #[cfg(target_os = "linux")]
        match outboard::outboard_direct(mode, &file, fd_meta.len, resolve_threads(), &mut rooms.piece, &mut rooms.cvs, nodes) {
            Ok(hash) => return Ok(hash),
            Err(f) => {
                if f.changed()? {
                    return Ok(outboard::outboard_from_reader(mode, &mut file, &mut rooms.cvs, nodes)?);
                }
            }
        }
        if fd_meta.len > 0
            && let Some(map) = args.map(&file, fd_meta.len)
        {
            drop(file);
            let hash = outboard::outboard(mode, &map, resolve_threads(), &mut rooms.cvs, nodes)?;
            hold(map);
            return Ok(hash);
        }
    }
    Ok(outboard::outboard_from_reader(mode, &mut file, &mut rooms.cvs, nodes)?)
}

fn run_xof_sequential(args: &Args, stdin_ctx: &StdinContext, out: &mut OutBuf) -> u64 {
    run_sequential(&args.file_args, out, |path, out| hash_path(args, path, stdin_ctx).and_then(|o| print_output(o, path, args, out)))
}

fn hash_inputs(args: &Args, stdin_ctx: &StdinContext, out: &mut OutBuf) -> u64 {
    if let Some(dir) = args.outboard() {
        return outboard_inputs(args, dir, stdin_ctx, out);
    }
    if out.is_line_flushed() {
        // Interactive terminal output: hash and flush each operand in order
        // before opening the next so a later blocking FIFO/stream never holds
        // back earlier ready hashes (while each large file still uses all
        // hashing threads). Redirected runs stay on the batched pipelines (BLAKE3 #465).
        return if args.is_standard_32() {
            run_sequential(&args.file_args, out, |path, out| hash_path_hash(args, path, stdin_ctx, None).and_then(|h| print_hash_output(h, path, args, out)))
        } else {
            run_xof_sequential(args, stdin_ctx, out)
        };
    }
    if args.is_standard_32() {
        let mut failed = 0u64;
        hash_paths_32(args, &args.file_args, stdin_ctx, None, &mut emit_ordered(args, out, &mut failed, print_hash_output));
        return failed;
    }

    // Single operand or repeated stdin aliases: stream directly without
    // triggering thread discovery or NUMA confinement for small files.
    if args.file_args.len() <= 1 || stdin_named_twice(&args.file_args, stdin_ctx) {
        return run_xof_sequential(args, stdin_ctx, out);
    }

    let total = threads().get();
    let worker_threads = file_end::cap_file_workers(file_worker_cap(args, total).min(args.file_args.len()), 1, 4);
    let _file_threads_guard = args.num_threads.map(|_| FileThreadsGuard::enter(worker_threads));
    if worker_threads <= 1 {
        return run_xof_sequential(args, stdin_ctx, out);
    }
    let mut failed = 0u64;
    run_ordered_collector(
        args.file_args.len(),
        worker_threads,
        |i| hash_path(args, &args.file_args[i], stdin_ctx),
        emit_ordered(args, out, &mut failed, print_output),
    );
    failed
}

/// Print a short user-facing diagnostic when `SIGBUS` arrives from reading a
/// truncated or unreadable memory-mapped file (`BUS_ADRERR` / `BUS_OBJERR` —
/// part of the kernel's `mmap` contract) without blocking on an undrained
/// stderr pipe, while failing stop with zero application I/O (default OS
/// `SIGBUS`) for non-contract faults such as alignment bugs (`BUS_ADRALN`) or
/// hardware memory errors (`BUS_MCEERR_*`). Fails closed via
/// `std::process::abort()` if the OS refuses to install the handler or unblock
/// `SIGBUS` at startup.
#[cfg(unix)]
fn explain_sigbus() {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    extern "C" fn on_sigbus(_sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
        // On Linux, truncated/unreadable mapped pages deliver `BUS_ADRERR`/`BUS_OBJERR`
        // (excluding `BUS_ADRALN`, `BUS_MCEERR_*`, and software `SI_USER`/`SI_TKILL`).
        // On macOS ARM64 XNU (`bsd/dev/arm64/unix_signal.c`), `sendsig` hardcodes
        // `si_code = BUS_ADRALN` (1) even for truncated-`mmap` `SIGBUS` while setting
        // `si_addr` to the faulting address (`FAR_EL1`), whereas non-mapping hardware
        // faults also set a non-null `si_addr` outside our mappings and software
        // `raise`/`kill` sets `si_addr == null`. Checking that `si_addr` lies inside
        // a currently live `Mmap` registered in `src/mmap.rs` isolates mapped-file
        // faults on macOS and fails stop via `SIG_DFL` for everything else.
        let is_mapped_file_fault = !info.is_null() && {
            // Sound: `info` is kernel-supplied under `SA_SIGINFO` and verified non-null above.
            let si = unsafe { &*info };
            #[cfg(target_os = "macos")]
            {
                !si.si_addr.is_null() && mmap::contains_active_addr(si.si_addr as usize)
            }
            #[cfg(not(target_os = "macos"))]
            {
                matches!(si.si_code, libc::BUS_ADRERR | libc::BUS_OBJERR)
            }
        };
        if !is_mapped_file_fault {
            // Non-contract fault (internal alignment bug, hardware MCE, etc.):
            // restore `SIG_DFL`, unblock `SIGBUS`, and re-raise with zero I/O.
            // Sound: `sigaction`, `sigemptyset`, `sigaddset`, `pthread_sigmask`,
            // `raise`, and `_exit` are async-signal-safe.
            unsafe {
                let mut dfl: libc::sigaction = core::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                let _ = libc::sigemptyset(&mut dfl.sa_mask);
                let _ = libc::sigaction(libc::SIGBUS, &dfl, core::ptr::null_mut());
                let mut unblock = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
                if libc::sigemptyset(unblock.as_mut_ptr()) == 0 && libc::sigaddset(unblock.as_mut_ptr(), libc::SIGBUS) == 0 {
                    let _ = libc::pthread_sigmask(libc::SIG_UNBLOCK, unblock.as_ptr(), core::ptr::null_mut());
                }
                let _ = libc::raise(libc::SIGBUS);
                libc::_exit(128 + libc::SIGBUS);
            }
        }
        if !SAID.swap(true, std::sync::atomic::Ordering::SeqCst) {
            const MESSAGE: &[u8] = b"b3sum: bus error while reading a mapped file (likely truncated while hashing; pass --no-mmap for live files)\n";
            const _: () = assert!(MESSAGE.len() <= 512);
            // Non-blocking best-effort stderr write: `poll(POLLOUT, 0)` is
            // POSIX async-signal-safe on Linux and macOS and guarantees at
            // least `PIPE_BUF` (4096 B Linux / 512 B macOS) free on pipes
            // without mutating shared fd flags via `O_NONBLOCK`.
            let mut pfd = libc::pollfd { fd: 2, events: libc::POLLOUT, revents: 0 };
            // Sound: `poll` and `write` are async-signal-safe; `MESSAGE` is static.
            if unsafe { libc::poll(&raw mut pfd, 1, 0) } == 1
                && (pfd.revents & libc::POLLOUT) != 0
                && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) == 0
            {
                let _ = unsafe { libc::write(2, MESSAGE.as_ptr().cast(), MESSAGE.len()) };
            }
            DONE.store(true, std::sync::atomic::Ordering::Release);
        } else {
            for _ in 0..1_000_000u32 {
                if DONE.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        // Sound: `_exit` is async-signal-safe.
        unsafe { libc::_exit(1) };
    }

    // Sound: called before spawning worker threads; installs `on_sigbus` with
    // `SA_SIGINFO`, masking `SIGPIPE`/`SIGTTOU` during the handler, and
    // unblocks `SIGBUS` via `pthread_sigmask`.
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_flags = libc::SA_SIGINFO;
        sa.sa_sigaction = (on_sigbus as extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)) as usize;
        if libc::sigemptyset(&mut sa.sa_mask) != 0
            || libc::sigaddset(&mut sa.sa_mask, libc::SIGPIPE) != 0
            || libc::sigaddset(&mut sa.sa_mask, libc::SIGTTOU) != 0
            || libc::sigaction(libc::SIGBUS, &sa, core::ptr::null_mut()) != 0
        {
            std::process::abort();
        }
        let mut unblock = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(unblock.as_mut_ptr()) != 0
            || libc::sigaddset(unblock.as_mut_ptr(), libc::SIGBUS) != 0
            || libc::pthread_sigmask(libc::SIG_UNBLOCK, unblock.as_ptr(), core::ptr::null_mut()) != 0
        {
            std::process::abort();
        }
    }
}

#[cfg(not(unix))]
fn explain_sigbus() {}

fn main() -> err::Result<()> {
    #[cfg(unix)]
    // Sound: before any thread starts; a broken pipe then ends b3sum, as it
    // does other tools.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    explain_sigbus();
    blake3::initialize();
    let args = Args::parse()?;
    configure_threads(&args);
    let stdin_ctx = StdinContext::current();
    let mut out = OutBuf::new();
    let mut files_failed = 0u64;
    let mut checkfiles_failed = 0u64;
    if args.check() {
        for path in &args.file_args {
            if let Err(e) = check_one_checkfile(path, &args, &stdin_ctx, &mut files_failed, &mut out) {
                let _ = out.flush();
                if out.is_poisoned() {
                    return Err(e);
                }
                if !report_failure(path, e, &mut out, &mut checkfiles_failed) {
                    return Err(format_err!("stdout write failed"));
                }
            }
        }
    } else {
        files_failed = hash_inputs(&args, &stdin_ctx, &mut out);
    }
    if !out.is_poisoned() {
        out.flush()?;
    }
    if args.check() && files_failed > 0 {
        eprintln_safe!("{}: WARNING: {} computed checksum{} did NOT match", NAME, files_failed, if files_failed == 1 { "" } else { "s" },);
    }
    #[cfg(unix)]
    let mut status = if files_failed > 0 || checkfiles_failed > 0 { 1 } else { 0 };
    #[cfg(not(unix))]
    let status = if files_failed > 0 || checkfiles_failed > 0 { 1 } else { 0 };
    #[cfg(unix)]
    if status == 0 && out.wrote_any() {
        // Sound: stdout has been flushed and no further writes to fd 1 occur
        // before `_exit`; checking `close(1)` surfaces delayed regular-file or
        // network-filesystem writeback/quota errors.
        if unsafe { libc::close(1) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                eprintln_safe!("{NAME}: {err}");
                status = 1;
            }
        }
    }
    use std::io::Write;
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    // Sound: ends the process; standard output and error were flushed above.
    unsafe {
        libc::_exit(status)
    }
    #[cfg(windows)]
    std::process::exit(status)
}

#[cfg(test)]
mod test {
    include!("../tools/require_nextest.rs");
    use crate::args::{Command, ParseOutcome, parse_from};

    #[test]
    fn test_args_basics_and_conflicts() {
        blake3::initialize();
        assert_eq!(parse_from(["b3sum", "--help"]).unwrap(), ParseOutcome::Help);
        assert_eq!(parse_from(["b3sum", "-h"]).unwrap(), ParseOutcome::Help);
        assert_eq!(parse_from(["b3sum", "--version"]).unwrap(), ParseOutcome::Version);
        assert_eq!(parse_from(["b3sum", "-V"]).unwrap(), ParseOutcome::Version);

        let Ok(ParseOutcome::Parsed(p)) = parse_from(["b3sum", "-l64", "--seek=8", "--num-threads", "2", "--", "-weird"]) else {
            panic!("expected parsed");
        };
        assert_eq!(p.command, Command::Hash { length: 64, seek: 8, format: crate::args::OutputFormat::Text(crate::args::TextFormat::Gnu) });
        assert_eq!(p.num_threads.unwrap().get(), 2);
        assert_eq!(p.files, vec![std::path::PathBuf::from("-weird")]);

        // Conflicts & requirements
        assert!(parse_from(["b3sum", "--keyed"]).is_err());
        assert!(parse_from(["b3sum", "--keyed", "--derive-key", "ctx", "f"]).is_err());
        assert!(parse_from(["b3sum", "--quiet"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--seek", "0"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--length", "32"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--raw"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--tag"]).is_err());
        assert!(parse_from(["b3sum", "--raw", "--tag"]).is_err());
        assert!(parse_from(["b3sum", "--tag", "--raw"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--no-names"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--keyed", "f"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--derive-key", "x"]).is_err());
        assert!(parse_from(["b3sum", "--check", "--outboard", "d"]).is_err());
        assert!(parse_from(["b3sum", "--outboard", "d", "--length", "32"]).is_err());
        assert!(parse_from(["b3sum", "--outboard", "d", "--seek", "0"]).is_err());
        assert!(parse_from(["b3sum", "--outboard", "d", "--raw"]).is_err());
        assert!(parse_from(["b3sum", "--outboard", "d", "--derive-key", "x"]).is_err());
        // Check + quiet IS allowed; outboard + keyed + file IS allowed
        assert!(matches!(parse_from(["b3sum", "-c", "--quiet"]), Ok(ParseOutcome::Parsed(_))));
        assert!(matches!(parse_from(["b3sum", "--outboard", "d", "--keyed", "f"]), Ok(ParseOutcome::Parsed(_))));
        // Duplicate flags rejected
        assert!(parse_from(["b3sum", "--raw", "--raw"]).is_err());
        assert!(parse_from(["b3sum", "-l", "16", "--length", "32"]).is_err());
        // Missing / invalid values
        assert!(parse_from(["b3sum", "--length"]).is_err());
        assert!(parse_from(["b3sum", "--num-threads", "0"]).is_err());
        assert!(parse_from(["b3sum", "--unknown"]).is_err());
    }

    #[test]
    fn test_outbuf_buffers_when_not_line_flushed() {
        // Under cargo-nextest stdout is redirected to a pipe (not a terminal):
        // OutBuf must keep line bytes buffered across finish_line() until
        // OUT_BUF_CAP or explicit flush(), preserving piped batching (#465).
        let mut out = crate::OutBuf::new_buffered_for_test();
        assert!(!out.is_line_flushed());
        out.write_bytes(b"abc  file\n").unwrap();
        out.finish_line().unwrap();
        assert_eq!(out.buffered_bytes(), b"abc  file\n", "redirected OutBuf must retain bytes across finish_line");
        // With line flushing enabled, finish_line drains the buffer immediately.
        out.set_line_flushed_for_test(true);
        out.finish_line().unwrap();
        assert!(out.buffered_bytes().is_empty(), "terminal OutBuf must drain on finish_line");
    }
}
