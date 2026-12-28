//! First-class Windows NTFS / Win32 I/O engine for `b3sum`.
//!
//! Zero third-party dependencies: binds directly to `kernel32.dll` (already
//! linked by Rust's standard library). Provides:
//! 1. **Handle identity & classification (`GetFileType` +
//!    `GetFileInformationByHandle`):** volume serial + 64-bit NTFS file index
//!    (`StreamId`), directory rejection (including mapping Win32's
//!    `ERROR_ACCESS_DENIED` on directory opens to `"Is a directory"`), and
//!    fail-closed validation on invalid/detached standard handles.
//! 2. **Binary `stdout` & `stdin` cursor discipline:** direct `WriteFile` to
//!    `STD_OUTPUT_HANDLE` (guaranteeing binary `--raw` output with zero CRT
//!    `\n` -> `\r\n` translation), `FlushFileBuffers` on exit to surface
//!    delayed write errors, and `SetFilePointerEx` offset-0 detection + cursor
//!    advancement for redirected `b3sum < file`.
//! 3. **Zero-allocation small-file sequential path (`< 2 MiB`):** opens with
//!    `FILE_FLAG_SEQUENTIAL_SCAN` and reads into a thread-local reusable buffer
//!    (promoting to incremental streaming above `SMALL_MEM_CAP` = 4 MiB).
//! 4. **Parallel positioned `ReadFile` (`OVERLAPPED`) large-file engine
//!    (`>= 2 MiB`):** reopens the *already-open* file object TOCTOU-free via
//!    `ReOpenFile(..., FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED)`,
//!    reads 1 MiB subtrees (`2^10` BLAKE3 chunks) in parallel across physical
//!    cores straight from the Windows Cache Manager into per-worker buffers,
//!    reduces via `blake3::tree::TreeHasher`, stops immediately on any error,
//!    and probes 1 byte at offset `len` so a concurrently growing file falls
//!    back cleanly to streaming to real EOF — with zero `CreateFileMapping`
//!    VAD/TLB contention and zero `ERROR_USER_MAPPED_FILE` locking.

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::Path;
use std::sync::Mutex;

use blake3::throughput::{Cv, TreeHasher, level_of};

/// Ceiling for reading a small-hinted file into a single contiguous `Vec<u8>`.
/// Files whose reads pass this bound promote to incremental streaming hashing.
pub(crate) const SMALL_MEM_CAP: usize = 4 << 20;

/// Piece size for parallel positioned Win32 `ReadFile` hashing: 1 MiB
/// (`1024` BLAKE3 chunks = exact subtree level 10). Empirically tuned on
/// native Windows 11 (`zeus`, Ryzen 9 3900X): 11.5 GB/s warm (3x faster than
/// `MapViewOfFile`) and 1.6 GB/s cold NVMe (1.7x faster than `MapViewOfFile`).
pub(crate) const PARALLEL_PIECE: usize = 1 << 20;
const PARALLEL_LEVEL: u32 = level_of(PARALLEL_PIECE as u64);

type HANDLE = *mut c_void;
type DWORD = u32;
type BOOL = i32;

const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
const STD_INPUT_HANDLE: DWORD = (-10i32) as DWORD;
const STD_OUTPUT_HANDLE: DWORD = (-11i32) as DWORD;
const STD_ERROR_HANDLE: DWORD = (-12i32) as DWORD;

const GENERIC_READ: DWORD = 0x8000_0000;
const FILE_SHARE_ALL: DWORD = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
const FILE_FLAG_SEQUENTIAL_SCAN: DWORD = 0x0800_0000;
const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x0000_0010;

const FILE_TYPE_UNKNOWN: DWORD = 0x0000;
const FILE_TYPE_DISK: DWORD = 0x0001;
const FILE_TYPE_CHAR: DWORD = 0x0002;
const FILE_TYPE_PIPE: DWORD = 0x0003;

const FILE_BEGIN: DWORD = 0;
const FILE_CURRENT: DWORD = 1;
const DUPLICATE_SAME_ACCESS: DWORD = 0x0000_0002;

const ERROR_INVALID_FUNCTION: i32 = 1;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_HANDLE_EOF: i32 = 38;
const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_NO_DATA: i32 = 232;
const ERROR_IO_PENDING: i32 = 997;

#[repr(C)]
struct FILETIME {
    dw_low_date_time: DWORD,
    dw_high_date_time: DWORD,
}

#[repr(C)]
struct BY_HANDLE_FILE_INFORMATION {
    dw_file_attributes: DWORD,
    ft_creation_time: FILETIME,
    ft_last_access_time: FILETIME,
    ft_last_write_time: FILETIME,
    dw_volume_serial_number: DWORD,
    n_file_size_high: DWORD,
    n_file_size_low: DWORD,
    n_number_of_links: DWORD,
    n_file_index_high: DWORD,
    n_file_index_low: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OverlappedOffset {
    offset: DWORD,
    offset_high: DWORD,
}

#[repr(C)]
union OverlappedUnion {
    offset: OverlappedOffset,
    pointer: *mut c_void,
}

/// Exact Win32 `OVERLAPPED` ABI layout (matching `minwinbase.h`).
#[repr(C)]
struct OVERLAPPED {
    internal: usize,
    internal_high: usize,
    u: OverlappedUnion,
    h_event: HANDLE,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(n_std_handle: DWORD) -> HANDLE;
    fn GetFileType(h_file: HANDLE) -> DWORD;
    fn GetLastError() -> DWORD;
    fn GetFileInformationByHandle(h_file: HANDLE, lp_info: *mut BY_HANDLE_FILE_INFORMATION) -> BOOL;
    fn SetFilePointerEx(h_file: HANDLE, li_distance: i64, lp_new_pos: *mut i64, move_method: DWORD) -> BOOL;
    fn ReOpenFile(h_original_file: HANDLE, dw_desired_access: DWORD, dw_share_mode: DWORD, dw_flags_and_attributes: DWORD) -> HANDLE;
    fn DuplicateHandle(
        h_source_process: HANDLE,
        h_source_handle: HANDLE,
        h_target_process: HANDLE,
        lp_target_handle: *mut HANDLE,
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_options: DWORD,
    ) -> BOOL;
    fn GetCurrentProcess() -> HANDLE;
    fn ReadFile(h_file: HANDLE, lp_buffer: *mut u8, n_bytes_to_read: DWORD, lp_bytes_read: *mut DWORD, lp_overlapped: *mut OVERLAPPED) -> BOOL;
    fn WriteFile(h_file: HANDLE, lp_buffer: *const u8, n_bytes_to_write: DWORD, lp_bytes_written: *mut DWORD, lp_overlapped: *mut OVERLAPPED) -> BOOL;
    fn FlushFileBuffers(h_file: HANDLE) -> BOOL;
    fn GetOverlappedResult(h_file: HANDLE, lp_overlapped: *mut OVERLAPPED, lp_transferred: *mut DWORD, b_wait: BOOL) -> BOOL;
    fn CreateEventW(lp_event_attributes: *mut c_void, b_manual_reset: BOOL, b_initial_state: BOOL, lp_name: *const u16) -> HANDLE;
    fn ResetEvent(h_event: HANDLE) -> BOOL;
    fn CloseHandle(h_object: HANDLE) -> BOOL;
}

/// RAII wrapper for a Win32 `HANDLE` owned by this module.
struct WinHandle(HANDLE);

// Sound: Win32 `OVERLAPPED` file handles may be passed to concurrent `ReadFile`
// calls across threads with distinct `OVERLAPPED` structures and event objects.
unsafe impl Send for WinHandle {}
// Sound: shared immutable `&WinHandle` only exposes the raw handle for
// thread-safe `ReadFile` calls using independent per-call `OVERLAPPED` state.
unsafe impl Sync for WinHandle {}

impl WinHandle {
    #[inline]
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // Sound: `self.0` is a live owned Win32 handle not closed elsewhere.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Identity of an open Windows file or stream object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamId {
    FileIndex { volume: u32, index: u64 },
    StdIn,
    UnknownStream,
}

/// File semantics relevant to handle aliasing and offset ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileKind {
    Regular,
    Stream,
}

/// Metadata queried directly from an open Win32 handle.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FdMeta {
    pub(crate) id: StreamId,
    pub(crate) kind: FileKind,
    pub(crate) len: u64,
}

impl FdMeta {
    #[inline]
    pub(crate) fn is_file(self) -> bool {
        self.kind == FileKind::Regular
    }
}

/// How an operand path relates to standard input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputRole {
    StdinDash,
    Path,
}

/// Result of hashing an open file, recording exact byte count and whether the
/// handle's file pointer was advanced.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HashRead {
    pub(crate) hash: blake3::Hash,
    pub(crate) bytes_hashed: u64,
    pub(crate) cursor_moved: bool,
}

/// Direct handle-backed standard input reader.
pub(crate) struct RawStdin {
    handle: HANDLE,
}

// Sound: `RawStdin` holds a borrowed process-wide Win32 `HANDLE`; kernel object
// operations on it are thread-safe and no Rust memory-aliasing invariant is
// tied to the handle value.
unsafe impl Send for RawStdin {}

impl RawStdin {
    pub(crate) fn new() -> Self {
        // Sound: `GetStdHandle` queries the process's standard input handle.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        Self { handle }
    }
}

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.handle.is_null() || self.handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "standard input handle is not valid"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let max_chunk = buf.len().min(u32::MAX as usize);
        let to_read = u32::try_from(max_chunk).expect("clamped to u32::MAX");
        let mut got: DWORD = 0;
        // Sound: `buf.as_mut_ptr()` has `to_read` writable bytes and `self.handle`
        // was validated non-null / non-INVALID_HANDLE_VALUE above.
        let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), to_read, &mut got, ptr::null_mut()) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF)) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(usize::try_from(got).expect("u32 fits in usize on 64-bit Windows"))
    }
}

/// Captured identity of standard input at startup.
#[derive(Clone, Debug)]
pub(crate) struct StdinContext {
    stdin_stream: Option<StreamId>,
}

impl StdinContext {
    pub(crate) fn current() -> Self {
        let stdin_stream = validate_stdin_handle().ok().filter(|m| m.kind == FileKind::Stream).map(|m| m.id);
        Self { stdin_stream }
    }

    pub(crate) fn stdin_stream_id(&self) -> Option<StreamId> {
        self.stdin_stream
    }

    pub(crate) fn is_stdin_alias_any_kind(&self, path: &Path) -> bool {
        path.as_os_str() == "-"
    }

    pub(crate) fn classify(&self, path: &Path) -> InputRole {
        if path.as_os_str() == "-" { InputRole::StdinDash } else { InputRole::Path }
    }
}

fn is_valid_handle(h: HANDLE) -> bool {
    !h.is_null() && h != INVALID_HANDLE_VALUE
}

/// Inspect an open Win32 handle, rejecting directories and invalid/unknown
/// handle types fail-closed.
pub(crate) fn validate_handle(h: HANDLE, is_stdin: bool) -> crate::err::Result<FdMeta> {
    if !is_valid_handle(h) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows file handle").into());
    }
    // Sound: `GetFileType` queries handle metadata without touching user memory.
    let ftype = unsafe { GetFileType(h) };
    match ftype {
        FILE_TYPE_DISK => {
            let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
            // Sound: `info` points to properly aligned writable storage for
            // `BY_HANDLE_FILE_INFORMATION`.
            let ok = unsafe { GetFileInformationByHandle(h, info.as_mut_ptr()) };
            if ok == 0 {
                return Err(io::Error::last_os_error().into());
            }
            // Sound: `GetFileInformationByHandle` succeeded and initialized `info`.
            let info = unsafe { info.assume_init() };
            if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(io::Error::new(io::ErrorKind::IsADirectory, "Is a directory").into());
            }
            let len = (u64::from(info.n_file_size_high) << 32) | u64::from(info.n_file_size_low);
            let index = (u64::from(info.n_file_index_high) << 32) | u64::from(info.n_file_index_low);
            let id = StreamId::FileIndex { volume: info.dw_volume_serial_number, index };
            Ok(FdMeta { id, kind: FileKind::Regular, len })
        }
        FILE_TYPE_PIPE | FILE_TYPE_CHAR => {
            let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
            // Sound: `info` points to writable `BY_HANDLE_FILE_INFORMATION` storage.
            let ok = unsafe { GetFileInformationByHandle(h, info.as_mut_ptr()) };
            let id = if ok != 0 {
                // Sound: `GetFileInformationByHandle` succeeded and initialized `info`.
                let info = unsafe { info.assume_init() };
                let index = (u64::from(info.n_file_index_high) << 32) | u64::from(info.n_file_index_low);
                if index != 0 || info.dw_volume_serial_number != 0 {
                    StreamId::FileIndex { volume: info.dw_volume_serial_number, index }
                } else if is_stdin {
                    StreamId::StdIn
                } else {
                    StreamId::UnknownStream
                }
            } else if is_stdin {
                StreamId::StdIn
            } else {
                StreamId::UnknownStream
            };
            Ok(FdMeta { id, kind: FileKind::Stream, len: 0 })
        }
        FILE_TYPE_UNKNOWN => {
            // Sound: `GetLastError` reads thread-local Win32 error code.
            let gle = unsafe { GetLastError() };
            if gle != 0 {
                Err(io::Error::from_raw_os_error(i32::try_from(gle).unwrap_or(1)).into())
            } else {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported file handle type").into())
            }
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported file handle type").into()),
    }
}

pub(crate) fn validate_stdin_handle() -> crate::err::Result<FdMeta> {
    // Sound: queries the process's standard input handle.
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    validate_handle(h, true)
}

pub(crate) fn validate_file_handle(file: &File) -> crate::err::Result<FdMeta> {
    validate_handle(file.as_raw_handle().cast(), false)
}

/// Open `path` for read-only sequential scanning on Windows with full sharing
/// (`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`), leveraging
/// Rust stdlib's verbatim long-path handling and mapping Win32's
/// `ERROR_ACCESS_DENIED` on directories to `"Is a directory"`.
pub(crate) fn open_win_read(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).share_mode(FILE_SHARE_ALL).custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
    match opts.open(path) {
        Ok(file) => Ok(file),
        Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
            if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                return Err(io::Error::new(io::ErrorKind::IsADirectory, "Is a directory"));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn open_with_ring_eviction(mut open: impl FnMut() -> io::Result<File>) -> io::Result<File> {
    open()
}

/// Open `path` and validate its handle metadata, refusing directories and any
/// stream matching `forbidden`.
pub(crate) fn open_checked(path: &Path, forbidden: Option<StreamId>) -> crate::err::Result<(File, FdMeta)> {
    let file = open_win_read(path)?;
    let meta = validate_file_handle(&file)?;
    if let Some(forbid) = forbidden
        && meta.kind == FileKind::Stream
        && meta.id != StreamId::UnknownStream
        && meta.id == forbid
    {
        crate::bail!("this checkfile is a stream, and cannot also be a file to check");
    }
    Ok((file, meta))
}

/// Return standard input as a duplicated `File` when redirected from a regular
/// disk file at offset 0 (`b3sum < file`), so it can take the fast parallel
/// Win32 hashing path.
pub(crate) fn stdin_file() -> Option<(File, FdMeta)> {
    // Sound: queries the process's standard input handle.
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let meta = validate_handle(h, true).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut pos: i64 = 0;
    // Sound: `SetFilePointerEx` with `0` and `FILE_CURRENT` reads the current
    // offset without mutating it.
    let ok = unsafe { SetFilePointerEx(h, 0, &mut pos, FILE_CURRENT) };
    if ok == 0 || pos != 0 {
        return None;
    }
    let mut dup: HANDLE = ptr::null_mut();
    // Sound: `GetCurrentProcess` returns a pseudo-handle; `DuplicateHandle`
    // creates an independent owned handle to the same open file description.
    let proc = unsafe { GetCurrentProcess() };
    // Sound: `dup` is a valid writable `HANDLE` slot; `h` is valid.
    let ok2 = unsafe { DuplicateHandle(proc, h, proc, &mut dup, 0, 0, DUPLICATE_SAME_ACCESS) };
    if ok2 == 0 || !is_valid_handle(dup) {
        return None;
    }
    // Sound: `dup` is a newly created owned Win32 handle transferred to `File`.
    Some((unsafe { File::from_raw_handle(dup as RawHandle) }, meta))
}

/// Advance `STD_INPUT_HANDLE` to `offset` bytes from start of file after the
/// parallel positioned path hashed redirected `b3sum < file`.
pub(crate) fn advance_stdin_cursor(offset: u64) -> io::Result<()> {
    let off_i64 = i64::try_from(offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file offset overflows i64"))?;
    // Sound: queries the process's standard input handle.
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if !is_valid_handle(h) {
        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "standard input handle is not valid"));
    }
    // Sound: moves the file pointer of valid handle `h` to `off_i64`.
    let ok = unsafe { SetFilePointerEx(h, off_i64, ptr::null_mut(), FILE_BEGIN) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Write `chunk` directly to `STD_OUTPUT_HANDLE` via Win32 `WriteFile`
/// (strictly binary mode — zero CRT `\n` -> `\r\n` corruption for `--raw`).
pub(crate) fn write_stdout_once(chunk: &[u8]) -> io::Result<usize> {
    // Sound: queries the process's standard output handle.
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if !is_valid_handle(h) {
        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "standard output handle is not valid"));
    }
    let to_write = u32::try_from(chunk.len().min(u32::MAX as usize)).expect("clamped to u32::MAX");
    let mut written: DWORD = 0;
    // Sound: `chunk.as_ptr()` has `to_write` readable bytes; `h` is valid.
    let ok = unsafe { WriteFile(h, chunk.as_ptr(), to_write, &mut written, ptr::null_mut()) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA)) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        return Err(err);
    }
    Ok(usize::try_from(written).expect("u32 fits in usize on 64-bit Windows"))
}

/// Flush `STD_OUTPUT_HANDLE` before exiting when stdout received output,
/// surfacing delayed disk/network write errors while ignoring
/// `ERROR_INVALID_FUNCTION` on consoles/pipes where flush is inapplicable.
pub(crate) fn flush_stdout_on_exit() -> io::Result<()> {
    // Sound: queries the process's standard output handle.
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if !is_valid_handle(h) {
        return Ok(());
    }
    // Sound: queries handle type of valid handle `h`.
    if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
        return Ok(());
    }
    // Sound: flushes OS buffers for valid disk handle `h`.
    let ok = unsafe { FlushFileBuffers(h) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INVALID_FUNCTION) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Check whether `path` refers to the same Windows stream identity as `stream`.
pub(crate) fn path_matches_stream(path: &Path, stream: StreamId) -> bool {
    if stream == StreamId::UnknownStream {
        return false;
    }
    let Ok(f) = open_win_read(path) else {
        return false;
    };
    validate_file_handle(&f).is_ok_and(|m| m.kind == FileKind::Stream && m.id == stream)
}

/// Windows processes have a 16M handle ceiling (no tight 1024 `RLIMIT_NOFILE`),
/// so cap workers cleanly at `desired.max(1)`.
pub(crate) fn cap_file_workers(desired: usize, _fds_per_worker: usize, _reserve_fds: usize) -> usize {
    desired.max(1)
}

/// Seed `buf` for a file claiming `says` bytes, then read sequentially up to
/// `cap` bytes without redundant zero-filling on already-allocated capacity.
pub(crate) fn read_sequential_capped_seeded(file: &mut File, says: usize, cap: usize, buf: &mut Vec<u8>) -> io::Result<bool> {
    if cap == 0 {
        buf.clear();
        return Ok(false);
    }
    let (filled, eof) = read_sequential_into_reused(file, buf, says.saturating_add(1), cap)?;
    buf.truncate(filled);
    Ok(eof)
}

thread_local! {
    /// Per-worker reusable scratch buffer for small files (`<= SMALL_MEM_CAP`),
    /// eliminating per-file 1 MiB heap allocation/free overhead across
    /// many-file runs (24.7 GB/s on 1,000 x 1 MiB files on Windows 11).
    static SMALL_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Read sequentially from `file` into an already-initialized `buf` slice (no
/// redundant zero-fill on reused thread-local buffers), growing `buf` on demand
/// up to `cap` bytes. Returns `Ok((len, reached_eof))`.
fn read_sequential_into_reused(file: &mut File, buf: &mut Vec<u8>, initial_want: usize, cap: usize) -> io::Result<(usize, bool)> {
    let want = initial_want.max(4096).min(cap);
    if buf.len() < want {
        buf.try_reserve(want - buf.len()).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        buf.resize(want, 0);
    }
    let mut filled = 0usize;
    loop {
        if filled == cap {
            return Ok((filled, false));
        }
        if filled == buf.len() {
            let grow = buf.len().max(4096).min(cap - buf.len());
            buf.try_reserve(grow).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
            buf.resize(buf.len() + grow, 0);
        }
        let target = buf.len().min(cap);
        match file.read(&mut buf[filled..target]) {
            Ok(0) => return Ok((filled, true)),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Hash a small-hinted regular file sequentially using the thread-local
/// reusable scratch buffer (zero per-file allocation or zero-fill after
/// warmup), promoting cleanly to incremental streaming if the file grows past
/// `SMALL_MEM_CAP`.
pub(crate) fn hash_small_sequential(mode: blake3::Mode<'_>, file: &mut File, initial_cap: usize) -> io::Result<HashRead> {
    SMALL_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        let (filled, reached_eof) = read_sequential_into_reused(file, &mut buf, initial_cap, SMALL_MEM_CAP)?;
        if reached_eof {
            let hash = crate::hash_slice_32(mode, &buf[..filled]);
            return Ok(HashRead { hash, bytes_hashed: filled as u64, cursor_moved: true });
        }
        let mut hasher = blake3::convenience::Hasher::new(mode, None);
        let mut total = filled as u64;
        crate::update(&mut hasher, &buf[..filled]);
        let chunk_len = buf.len().min(1 << 20);
        loop {
            match file.read(&mut buf[..chunk_len]) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    crate::update(&mut hasher, &buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(HashRead { hash: hasher.finalize(), bytes_hashed: total, cursor_moved: true })
    })
}

/// Outcome of the parallel positioned Win32 `ReadFile` engine.
pub(crate) enum ParallelFailure {
    /// `ReOpenFile` / overlapped I/O unavailable for this handle (fall back).
    Unavailable,
    /// File length changed concurrently during hashing (discard and stream).
    Changed,
    /// Real I/O error.
    Err(io::Error),
}

/// Positioned `ReadFile` on an `OVERLAPPED` handle using `ev`, handling
/// `ERROR_IO_PENDING` and short reads up to `buf.len()` bytes or true EOF.
fn pread_overlapped(h: HANDLE, ev: HANDLE, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        let pos = offset.checked_add(got as u64).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let req = u32::try_from((buf.len() - got).min(u32::MAX as usize)).expect("clamped to u32::MAX");
        // Ensure manual-reset event `ev` is nonsignaled before issuing each
        // overlapped read so `GetOverlappedResult(..., TRUE)` can never observe
        // a stale signal from a prior operation.
        // Sound: `ev` is a live Win32 event handle owned by this thread.
        if unsafe { ResetEvent(ev) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ov = OVERLAPPED {
            internal: 0,
            internal_high: 0,
            u: OverlappedUnion {
                offset: OverlappedOffset {
                    offset: u32::try_from(pos & 0xFFFF_FFFF).expect("masked to u32"),
                    offset_high: u32::try_from(pos >> 32).expect("shifted high 32 bits fit in u32"),
                },
            },
            h_event: ev,
        };
        let mut tr: DWORD = 0;
        // Sound: `buf[got..]` has `req` exclusively writable bytes; `h` and `ev`
        // are valid Win32 handles owned for the duration of this call.
        let ok = unsafe { ReadFile(h, buf.as_mut_ptr().add(got), req, &mut tr, &mut ov) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_IO_PENDING) => {
                    // Sound: `ov` and `buf` stay alive until `GetOverlappedResult`
                    // returns with `b_wait = 1` (synchronous completion).
                    let ok2 = unsafe { GetOverlappedResult(h, &mut ov, &mut tr, 1) };
                    if ok2 == 0 {
                        let err2 = io::Error::last_os_error();
                        if err2.raw_os_error() == Some(ERROR_HANDLE_EOF) {
                            break;
                        }
                        return Err(err2);
                    }
                }
                Some(ERROR_HANDLE_EOF) => break,
                _ => return Err(err),
            }
        }
        if tr == 0 {
            break;
        }
        got += usize::try_from(tr).expect("u32 fits in usize");
    }
    Ok(got)
}

/// Choose optimal parallel Win32 Cache Manager reader thread count:
/// honor `--num-threads` strictly when explicit; otherwise target physical
/// core count (`threads / 2` on SMT machines with `>= 8` logical CPUs, capped
/// at 16), avoiding SMT cache-manager lock contention.
pub(crate) fn optimal_parallel_threads(total: usize, explicit: bool, pieces: usize) -> usize {
    let base = if explicit {
        total
    } else if total >= 8 {
        (total / 2).min(16)
    } else {
        total
    };
    base.clamp(1, pieces.max(1))
}

/// Hash an already-opened large regular disk file (`len > PARALLEL_PIECE`) in
/// parallel across `worker_threads` using TOCTOU-free `ReOpenFile` +
/// `FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED` + `TreeHasher`, with
/// stop-on-first-error and a 1-byte EOF probe at offset `len`.
pub(crate) fn hash_large_file_parallel(mode: blake3::Mode<'_>, file: &File, len: u64, worker_threads: usize) -> Result<blake3::Hash, ParallelFailure> {
    let Ok(len_usize) = usize::try_from(len) else {
        return Err(ParallelFailure::Unavailable);
    };
    if len_usize <= PARALLEL_PIECE {
        return Err(ParallelFailure::Unavailable);
    }
    // Reopen the EXACT open file object TOCTOU-free with `FILE_FLAG_OVERLAPPED`.
    // Sound: `file.as_raw_handle()` is a live Win32 file handle; `ReOpenFile`
    // creates an independent handle to the exact same kernel file object.
    let raw_h = unsafe { ReOpenFile(file.as_raw_handle().cast(), GENERIC_READ, FILE_SHARE_ALL, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED) };
    if !is_valid_handle(raw_h) {
        return Err(ParallelFailure::Unavailable);
    }
    let ov_handle = WinHandle(raw_h);

    let pieces = len_usize.div_ceil(PARALLEL_PIECE);
    let mut cvs = Vec::new();
    if cvs.try_reserve_exact(pieces).is_err() {
        return Err(ParallelFailure::Unavailable);
    }
    cvs.resize(pieces, Cv::unset());

    let tree = TreeHasher::new(mode);
    let last = std::sync::OnceLock::new();

    struct Shared<'a> {
        pieces: core::iter::Enumerate<core::slice::ChunksMut<'a, Cv>>,
        failure: Option<ParallelFailure>,
    }
    let shared = Mutex::new(Shared { pieces: cvs.chunks_mut(1).enumerate(), failure: None });
    let record_failure = |fail: ParallelFailure| {
        let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
        if s.failure.is_none() {
            s.failure = Some(fail);
        }
    };

    let ov_ref = &ov_handle;
    let work = || {
        // Sound: creates a private manual-reset Win32 event owned by this thread.
        let ev_raw = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if !is_valid_handle(ev_raw) {
            record_failure(ParallelFailure::Err(io::Error::last_os_error()));
            return;
        }
        let ev = WinHandle(ev_raw);
        let mut buf = Vec::new();
        if buf.try_reserve_exact(PARALLEL_PIECE).is_err() {
            record_failure(ParallelFailure::Unavailable);
            return;
        }
        buf.resize(PARALLEL_PIECE, 0);
        let local_tree = tree.clone().on_this_core();
        loop {
            let next_piece = {
                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                if s.failure.is_some() {
                    return;
                }
                s.pieces.next()
            };
            let Some((i, slot)) = next_piece else { return };
            let off = (i as u64) * (PARALLEL_PIECE as u64);
            let want = PARALLEL_PIECE.min(len_usize - i * PARALLEL_PIECE);
            let got = match pread_overlapped(ov_ref.raw(), ev.raw(), &mut buf[..want], off) {
                Ok(n) => n,
                Err(e) => {
                    record_failure(ParallelFailure::Err(e));
                    return;
                }
            };
            if got != want {
                record_failure(ParallelFailure::Changed);
                return;
            }
            if i + 1 == pieces {
                let _ = last.set(local_tree.last_cv((i as u64) << PARALLEL_LEVEL, &buf[..want]));
            } else {
                slot[0] = local_tree.subtree_cv(PARALLEL_LEVEL, i as u64, &buf[..want]);
            }
        }
    };

    let workers = worker_threads.clamp(1, pieces);
    if workers == 1 {
        work();
    } else {
        std::thread::scope(|scope| {
            for _ in 1..workers {
                if std::thread::Builder::new().spawn_scoped(scope, work).is_err() {
                    break;
                }
            }
            work();
        });
    }

    if let Some(fail) = shared.into_inner().unwrap_or_else(|e| e.into_inner()).failure {
        return Err(fail);
    }

    // EOF probe (BLAKE3 #424): verify no bytes exist past `len` (catches files
    // that grew concurrently past an exact multiple of `PARALLEL_PIECE`).
    // Sound: creates a temporary Win32 event for the 1-byte EOF probe.
    let probe_ev_raw = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
    if !is_valid_handle(probe_ev_raw) {
        return Err(ParallelFailure::Err(io::Error::last_os_error()));
    }
    let probe_ev = WinHandle(probe_ev_raw);
    let mut eof_byte = [0u8; 1];
    match pread_overlapped(ov_handle.0, probe_ev.0, &mut eof_byte, len) {
        Ok(0) => {}
        Ok(_) => return Err(ParallelFailure::Changed),
        Err(e) => return Err(ParallelFailure::Err(e)),
    }

    let mut last_cv = last.into_inner().expect("last piece was hashed");
    cvs.truncate(pieces - 1);
    let mut next = Vec::new();
    if next.try_reserve_exact(cvs.len() / 2).is_err() {
        return Err(ParallelFailure::Unavailable);
    }
    next.resize(cvs.len() / 2, Cv::unset());
    while cvs.len() > 1 {
        let pairs = cvs.len() / 2;
        tree.parent_cvs(&cvs[..2 * pairs], &mut next[..pairs]);
        if cvs.len() % 2 == 1 {
            last_cv = tree.last_parent_cv(&cvs[2 * pairs], &last_cv);
        }
        cvs.truncate(pairs);
        cvs.copy_from_slice(&next[..pairs]);
    }
    Ok(tree.root_hash(&cvs[0], &last_cv, len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parallel_win_hash_matches_reference_across_sizes_and_modes() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];
        for &size in &[PARALLEL_PIECE + 1, 2 * PARALLEL_PIECE, 3 * PARALLEL_PIECE + 12_345, 5 * PARALLEL_PIECE + 7] {
            let p = dir.path().join(format!("f_{size}.bin"));
            let data: Vec<u8> = (0..size).map(|i| u8::try_from((i * 131 + i / 997) & 0xff).unwrap()).collect();
            fs::write(&p, &data).unwrap();
            for mode in [blake3::Mode::Plain, blake3::Mode::Keyed(&key), blake3::Mode::DeriveKey("win-io test")] {
                let expected = blake3::convenience::hash_with(mode, &data);
                let f = open_win_read(&p).unwrap();
                let got_1 = hash_large_file_parallel(mode, &f, size as u64, 1).ok().expect("1t hash");
                let got_4 = hash_large_file_parallel(mode, &f, size as u64, 4).ok().expect("4t hash");
                assert_eq!(got_1, expected, "1t mismatch at size={size}");
                assert_eq!(got_4, expected, "4t mismatch at size={size}");
            }
        }
    }

    #[test]
    fn eof_probe_detects_grown_file_past_exact_piece_multiple() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let p = dir.path().join("grown.bin");
        let data = vec![0x5au8; 2 * PARALLEL_PIECE + 17];
        fs::write(&p, &data).unwrap();
        let f = open_win_read(&p).unwrap();
        let res = hash_large_file_parallel(blake3::Mode::Plain, &f, (2 * PARALLEL_PIECE) as u64, 2);
        assert!(matches!(res, Err(ParallelFailure::Changed)), "EOF probe must detect grown file");
    }

    #[test]
    fn open_win_read_reports_is_a_directory_and_never_locks_against_delete() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let err = open_win_read(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory, "directory open must report IsADirectory, got: {err}");

        let p = dir.path().join("deletable.bin");
        let data = vec![0x33u8; 2 * PARALLEL_PIECE + 5];
        fs::write(&p, &data).unwrap();
        let f = open_win_read(&p).unwrap();
        let _ = hash_large_file_parallel(blake3::Mode::Plain, &f, data.len() as u64, 2).ok().unwrap();
        drop(f);
        fs::remove_file(&p).expect("file must be freely deletable after parallel Win32 hash");
    }
}
