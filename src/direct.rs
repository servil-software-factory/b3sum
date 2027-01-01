//! A cold file read past the page cache (Linux, O_DIRECT), several reads
//! at once, each thread hashing the piece it has just read.
//!
//! A drive answers several reads at once faster than one after another,
//! and a direct read skips the page cache's copy: on a Ryzen 9700X's NVMe
//! drives a cold 1 GiB file is read at 10 GB/s this way (16 threads; a
//! ring at the same depth reads no faster), at 7.6 GB/s through the cache
//! by a ring, at 5 GB/s through a map. The page cache does not hold the
//! file afterwards: a large set of files hashed once is the common case,
//! and is too large to cache (Zooko, November 14, 2026).

use blake3::throughput::{Cv, LastCv, TreeHasher, level_of};

/// A cold file is read in pieces of this many bytes, each by one direct
/// read: 128 groups, so a piece starts on a group and its groups'
/// chaining values are a run of the file's.
pub(crate) const PIECE: usize = 2 << 20;

/// A file of at least this many bytes that the page cache does not hold
/// is read directly.
pub(crate) const DIRECT_MIN: u64 = 2 * PIECE as u64;

#[repr(align(4096))]
struct AlignedPiece {
    _bytes: [u8; PIECE],
}
const _: () = assert!(core::mem::size_of::<AlignedPiece>() == PIECE && core::mem::align_of::<AlignedPiece>() == 4096);

/// A buffer a direct read can fill: PIECE bytes, 4096-byte aligned.
pub(crate) struct Piece(Box<core::mem::MaybeUninit<AlignedPiece>>);

impl Piece {
    pub(crate) fn new() -> Piece {
        // Not zeroed: zeroing would touch every page (512 page faults, 0.7 ms
        // on a Ryzen 7700X), and only bytes that a read has filled are ever read.
        Piece(Box::new_uninit())
    }

    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }
}

use crate::uring::AbortIfInFlight;

/// Maximum 2 MiB aligned `O_DIRECT` buffers kept in flight by single-thread
/// `io_uring` direct reads (`<= 8` pieces use up to `URING_SLOTS_SMALL` to
/// avoid first-touch page faults on 4–16 MiB files; larger files grow lazily
/// up to `URING_SLOTS` to keep NVMe RAID queues saturated).
const URING_SLOTS_SMALL: usize = 4;
const URING_SLOTS: usize = 8;
const URING_ENTRIES: u32 = 32;

std::thread_local! {
    /// Reusable aligned direct-read buffers for single-thread `io_uring` direct
    /// reads, grown lazily up to `URING_SLOTS` (`16 MiB`) and reused across
    /// files in multi-file runs (`16 x 64 MiB`).
    static URING_PIECES: std::cell::RefCell<Vec<Piece>> = const { std::cell::RefCell::new(Vec::new()) };
    /// How many files this thread has set out to hash directly.
    #[cfg(test)]
    pub(crate) static HASHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// How many files this thread has set out to hash via parallel buffered `pread`.
    #[cfg(test)]
    pub(crate) static BUFFERED_HASHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// How many files this thread has hashed via single-thread `io_uring` + `O_DIRECT`.
    #[cfg(test)]
    pub(crate) static URING_DIRECT_HASHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Test seam: when true, `read_uring_1t` rewrites the first reaped CQE to
    /// `-EINVAL` (`Failure::Unavailable`) and the second to `-EIO` (`Failure::Err`)
    /// so tests deterministically verify priority escalation during CQE drain.
    #[cfg(test)]
    static INJECT_URING_ESCALATE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// The tests' seam: set, this thread takes every file for cold (a
    /// file just written is in the cache).
    #[cfg(test)]
    pub(crate) static TAKE_FOR_COLD: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Whether `file`, of `len` bytes, is one to read directly: DIRECT_MIN
/// bytes or more, and its first byte not in the page cache (a read that
/// may not wait says; a file system without such reads, as a tmpfs, says
/// something else: its files are in memory).
pub(crate) fn is_for(file: &std::fs::File, len: u64) -> bool {
    use std::os::fd::AsRawFd;
    if len < DIRECT_MIN {
        return false;
    }
    let mut byte = 0u8;
    let iov = libc::iovec { iov_base: (&raw mut byte).cast(), iov_len: 1 };
    // Sound: one iovec over one writable byte.
    let got = unsafe { libc::preadv2(file.as_raw_fd(), &iov, 1, 0, libc::RWF_NOWAIT) };
    let cold = got == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock;
    #[cfg(test)]
    let cold = cold || TAKE_FOR_COLD.with(|c| c.get()) || crate::linux_pipe::force_miss();
    cold
}

/// Why an `O_DIRECT` read or hash attempt did not complete directly.
///
/// Separating `Unavailable` (reopen failed or `EINVAL` alignment/filesystem
/// refusal) from `Changed` (the file shrank during reads or grew past `len`
/// at the EOF probe) and `Err` (real I/O error) ensures callers never fall back
/// to a stale `mmap` after observing that the file's extent changed, never
/// fail a readable file merely because `O_DIRECT` is unsupported, and never
/// swallow real read errors.
#[derive(Debug)]
pub(crate) enum Failure {
    Unavailable,
    Changed,
    Err(std::io::Error),
}

impl Failure {
    fn priority(&self) -> u8 {
        match self {
            Failure::Unavailable => 1,
            Failure::Changed => 2,
            Failure::Err(_) => 3,
        }
    }

    /// Classify a direct-read failure for callers: `Ok(false)` = `Unavailable`
    /// (may fall through to mmap), `Ok(true)` = `Changed` (must stream without
    /// mmap), `Err(e)` = real I/O error.
    pub(crate) fn changed(self) -> std::io::Result<bool> {
        match self {
            Failure::Unavailable => Ok(false),
            Failure::Changed => Ok(true),
            Failure::Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// Test-only hook invoked right before the final 1-byte EOF probe in
    /// `direct::read` so tests can deterministically grow the file after all
    /// `O_DIRECT` piece reads complete.
    pub(crate) static BEFORE_EOF_PROBE: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) static CLAIMED_PIECES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) static INJECT_EIO_PIECE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

#[cfg(test)]
pub(crate) static INJECT_EIO_RECORDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Open an independent `O_DIRECT` file description for `opened` via
/// `/proc/self/fd/<N>` and verify `fstat` inode identity before returning it.
fn open_direct_fd(opened: &std::fs::File) -> Result<std::fs::File, Failure> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(orig_meta) = crate::file_end::fstat_fd(opened.as_raw_fd()) else {
        return Err(Failure::Unavailable);
    };
    if !orig_meta.is_file() {
        return Err(Failure::Unavailable);
    }
    let direct = format!("/proc/self/fd/{}", opened.as_raw_fd());
    let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(direct) else {
        return Err(Failure::Unavailable);
    };
    let Ok(direct_meta) = crate::file_end::fstat_fd(file.as_raw_fd()) else {
        return Err(Failure::Unavailable);
    };
    if !direct_meta.is_file() || direct_meta.id != orig_meta.id {
        return Err(Failure::Unavailable);
    }
    Ok(file)
}

/// Confirm the file did not grow past `len` after all `O_DIRECT` pieces were read.
fn probe_eof(opened: &std::fs::File, len: usize) -> Result<(), Failure> {
    use std::os::fd::AsRawFd;
    #[cfg(test)]
    BEFORE_EOF_PROBE.with(|slot| {
        if let Some(mut f) = slot.borrow_mut().take() {
            f();
        }
    });
    let mut byte = 0u8;
    // Sound: `&raw mut byte` points to one exclusively writable byte.
    match unsafe { crate::file_end::pread_retry(opened.as_raw_fd(), &raw mut byte, 1, len as u64) } {
        Ok(0) => Ok(()),
        Ok(_) => Err(Failure::Changed),
        Err(e) => Err(Failure::Err(e)),
    }
}

/// Read `file` directly, PIECE bytes at a time, across `threads` threads
/// (this one using `mine`, the rest owning a piece each). For each piece
/// `i`, calls `each` with the piece's bytes and its `per` slots of `outs`.
/// Returns `Err(Failure::Unavailable)` if `O_DIRECT` cannot be opened or is
/// refused (`EINVAL`/`EOPNOTSUPP`), `Err(Failure::Changed)` if the file shrank
/// or grew past `len`, and `Err(Failure::Err)` on a real I/O error.
pub(crate) fn read<T: Send>(
    file: &std::fs::File,
    len: usize,
    threads: usize,
    mine: &mut Piece,
    outs: &mut [T],
    per: usize,
    each: impl Fn(usize, &[u8], &mut [T]) + Sync,
) -> Result<(), Failure> {
    use std::os::fd::AsRawFd;
    assert!(per > 0, "direct::read requires at least one output slot per piece");
    let expected_pieces = len.div_ceil(PIECE);
    assert!(expected_pieces > 0, "direct::read requires a non-empty length");
    assert_eq!(outs.chunks_mut(per).len(), expected_pieces, "direct::read output slice must cover every piece");
    let opened = file;
    let file = open_direct_fd(opened)?;
    let threads = threads.min(expected_pieces).max(1);
    struct Shared<'a, T> {
        pieces: core::iter::Enumerate<core::slice::ChunksMut<'a, T>>,
        failure: Option<Failure>,
    }
    let shared = std::sync::Mutex::new(Shared { pieces: outs.chunks_mut(per).enumerate(), failure: None });
    let record_failure = |fail: Failure| {
        let mut s = shared.lock().unwrap();
        if s.failure.as_ref().is_none_or(|cur| fail.priority() > cur.priority()) {
            s.failure = Some(fail);
        }
    };
    let work = |buffer: &mut Piece| {
        loop {
            let next_piece = {
                let mut s = shared.lock().unwrap();
                if s.failure.is_some() {
                    return;
                }
                s.pieces.next()
            };
            let Some((i, outs)) = next_piece else { return };
            #[cfg(test)]
            CLAIMED_PIECES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            #[cfg(test)]
            if i == INJECT_EIO_PIECE.load(std::sync::atomic::Ordering::Relaxed) {
                record_failure(Failure::Err(std::io::Error::from_raw_os_error(libc::EIO)));
                INJECT_EIO_RECORDED.store(true, std::sync::atomic::Ordering::Release);
                return;
            }
            let want = PIECE.min(len - i * PIECE);
            // Sound: the buffer holds PIECE exclusively writable bytes; a piece
            // starts on a multiple of PIECE, so of the drive's blocks.
            let got = match unsafe { crate::file_end::pread_retry(file.as_raw_fd(), buffer.as_mut_ptr(), PIECE, (i * PIECE) as u64) } {
                Ok(n) => n,
                Err(err) => {
                    if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
                        record_failure(Failure::Unavailable);
                    } else {
                        record_failure(Failure::Err(err));
                    }
                    return;
                }
            };
            if got != want {
                record_failure(Failure::Changed);
                return;
            }
            // Sound: `want` initialized bytes of the buffer.
            each(i, unsafe { core::slice::from_raw_parts(buffer.as_mut_ptr(), want) }, outs);
        }
    };
    if threads == 1 {
        work(mine);
    } else {
        std::thread::scope(|scope| {
            for _ in 1..threads {
                if std::thread::Builder::new().spawn_scoped(scope, || work(&mut Piece::new())).is_err() {
                    break;
                }
            }
            work(mine);
        });
    }
    if let Some(fail) = shared.into_inner().unwrap().failure {
        return Err(fail);
    }
    probe_eof(opened, len)
}

/// Read `file` directly on a single thread via `io_uring` + `O_DIRECT`, keeping
/// up to `URING_SLOTS_SMALL` (`4`, for files `<= 16 MiB`) or `URING_SLOTS` (`8`,
/// for larger files) aligned `2 MiB` reads in flight so NVMe DMA overlaps
/// single-core hashing with zero page-cache copy and zero extra threads.
/// Returns `Err(Failure::Unavailable)` if either `O_DIRECT` or `io_uring` is
/// unavailable, `Err(Failure::Changed)` on truncation/growth, and
/// `Err(Failure::Err)` on real I/O errors.
fn read_uring_1t<T>(opened: &std::fs::File, len: usize, outs: &mut [T], per: usize, mut each: impl FnMut(usize, &[u8], &mut [T])) -> Result<(), Failure> {
    use std::os::fd::AsRawFd;
    assert!(per > 0, "direct::read_uring_1t requires at least one output slot per piece");
    let expected_pieces = len.div_ceil(PIECE);
    assert!(expected_pieces > 0, "direct::read_uring_1t requires a non-empty length");
    assert_eq!(outs.chunks_mut(per).len(), expected_pieces, "direct::read_uring_1t output slice must cover every piece");

    let file = open_direct_fd(opened)?;
    let Ok(mut ring) = crate::uring::Uring::acquire(URING_ENTRIES) else {
        return Err(Failure::Unavailable);
    };
    let fd = file.as_raw_fd();
    let max_slots = if expected_pieces <= 8 { URING_SLOTS_SMALL } else { URING_SLOTS };
    let depth = max_slots.min(expected_pieces);
    let mut failure: Option<Failure> = None;
    let record_failure = |failure: &mut Option<Failure>, fail: Failure| {
        if failure.as_ref().is_none_or(|cur| fail.priority() > cur.priority()) {
            *failure = Some(fail);
        }
    };

    URING_PIECES.with(|cell| {
        let mut pieces = cell.borrow_mut();
        while pieces.len() < depth {
            pieces.push(Piece::new());
        }
        let in_flight = core::cell::Cell::new(0usize);
        // Declared after `pieces` borrow and `ring` so any unexpected unwind in
        // test builds aborts immediately before buffers with active DMA drop.
        let _unwind_guard = AbortIfInFlight(&in_flight);
        let mut slot_piece = [0usize; URING_SLOTS];
        let mut next_piece = 0usize;

        let submit_slot = |ring: &mut crate::uring::Uring,
                           pieces: &mut [Piece],
                           slot_piece: &mut [usize; URING_SLOTS],
                           in_flight: &core::cell::Cell<usize>,
                           slot: usize,
                           piece_idx: usize| {
            slot_piece[slot] = piece_idx;
            // Sound: `pieces[slot]` is 4096-byte aligned, exclusively owned for
            // `PIECE` bytes until its CQE is reaped, and `_unwind_guard` aborts
            // before `pieces` drops if anything unwinds while `in_flight > 0`.
            let ok = unsafe { ring.push_read(fd, pieces[slot].as_mut_ptr(), PIECE, (piece_idx * PIECE) as u64, slot as u64) };
            assert!(ok, "io_uring SQ has capacity for every URING_SLOTS read");
            in_flight.set(in_flight.get() + 1);
        };

        for slot in 0..depth {
            submit_slot(&mut ring, &mut pieces, &mut slot_piece, &in_flight, slot, next_piece);
            next_piece += 1;
        }

        #[cfg(test)]
        let mut reaped = 0usize;
        while in_flight.get() > 0 {
            ring.submit_and_wait(1);
            while let Some(cqe) = ring.pop_cqe() {
                let slot = usize::try_from(cqe.user_data).expect("slot fits usize");
                assert!(slot < depth, "CQE user_data must identify an active direct slot");
                in_flight.set(in_flight.get() - 1);
                let piece_idx = slot_piece[slot];

                #[cfg(test)]
                let res = {
                    reaped += 1;
                    if INJECT_URING_ESCALATE.with(|f| f.get()) {
                        match reaped {
                            1 => -libc::EINVAL,
                            2 => -libc::EIO,
                            _ => cqe.res,
                        }
                    } else {
                        cqe.res
                    }
                };
                #[cfg(not(test))]
                let res = cqe.res;

                if res == -libc::EINTR {
                    if failure.is_none() {
                        submit_slot(&mut ring, &mut pieces, &mut slot_piece, &in_flight, slot, piece_idx);
                    }
                    continue;
                }
                if res < 0 {
                    let errno = -res;
                    if matches!(errno, libc::EINVAL | libc::EOPNOTSUPP) {
                        record_failure(&mut failure, Failure::Unavailable);
                    } else {
                        record_failure(&mut failure, Failure::Err(std::io::Error::from_raw_os_error(errno)));
                    }
                    continue;
                }
                let got = usize::try_from(res).expect("non-negative CQE res fits usize");
                let want = PIECE.min(len - piece_idx * PIECE);
                if got != want {
                    record_failure(&mut failure, Failure::Changed);
                    continue;
                }
                if failure.is_some() {
                    continue;
                }
                // Sound: the kernel completed `want` bytes into `pieces[slot]`
                // and no read is currently in flight on `slot`.
                let bytes = unsafe { core::slice::from_raw_parts(pieces[slot].as_mut_ptr(), want) };
                each(piece_idx, bytes, &mut outs[piece_idx * per..(piece_idx + 1) * per]);
                if next_piece < expected_pieces {
                    submit_slot(&mut ring, &mut pieces, &mut slot_piece, &in_flight, slot, next_piece);
                    next_piece += 1;
                    // Kick the new DMA read immediately before hashing the next
                    // already-completed CQE so NVMe stays saturated.
                    ring.submit_and_wait(0);
                }
            }
        }
    });

    ring.release();
    if let Some(fail) = failure {
        return Err(fail);
    }
    probe_eof(opened, len)
}

fn reduce_piece_cvs(tree: &TreeHasher, mut cvs: Vec<core::mem::MaybeUninit<Cv>>, mut last: LastCv, len: usize) -> Result<blake3::Hash, Failure> {
    let mut n = cvs.len();
    let mut next = Vec::new();
    if next.try_reserve_exact(n / 2).is_err() {
        return Err(Failure::Unavailable);
    }
    next.resize_with(n / 2, core::mem::MaybeUninit::uninit);
    while n > 1 {
        let pairs = n / 2;
        // Sound: `cvs[..n]` is initialized (caller initialized all `pieces - 1`
        // slots, and each prior iteration initialized `pairs` slots).
        let src = unsafe { core::slice::from_raw_parts(cvs.as_ptr().cast::<Cv>(), n) };
        let written = tree.parent_cvs(&src[..2 * pairs], &mut next[..pairs]);
        if n % 2 == 1 {
            last = tree.last_parent_cv(&src[2 * pairs], &last);
        }
        for (dst, &cv) in cvs[..pairs].iter_mut().zip(written.iter()) {
            dst.write(cv);
        }
        n = pairs;
    }
    // Sound: `n == 1`, so `cvs[0]` is initialized.
    let first = unsafe { cvs[0].assume_init_ref() };
    Ok(tree.root_hash(first, &last, len as u64))
}

/// L2-resident read stride for parallel buffered `--no-mmap` reads:
/// 256 KiB (`16` groups = `1/8` of `PIECE`) fits inside every target CPU's
/// private L2 cache so `pread` writes hot into L2 and `TreeHasher` hashes
/// directly from L2 with `8x` fewer page faults (`4 MiB` total across 16 threads).
const BUFFERED_STRIDE: usize = 256 << 10;
const SUB_PER_PIECE: usize = PIECE / BUFFERED_STRIDE;
const _: () = assert!(PIECE == SUB_PER_PIECE * BUFFERED_STRIDE && SUB_PER_PIECE == 8);

/// Read `want` bytes (`<= buf.len()`) from `fd` at `offset` into `buf`
/// via `pread_retry`, returning `Failure::Changed` on early EOF.
fn pread_buffered_exact(fd: std::os::fd::RawFd, buf: &mut [core::mem::MaybeUninit<u8>], want: usize, offset: u64) -> Result<(), Failure> {
    assert!(want <= buf.len());
    let mut got = 0usize;
    while got < want {
        // Sound: `got < want <= buf.len()`, so `buf[got..want]` is
        // exclusively writable storage inside `buf`.
        let dst = unsafe { buf.as_mut_ptr().cast::<u8>().add(got) };
        // Sound: `dst..dst+(want-got)` lies within `buf` and is exclusively owned.
        match unsafe { crate::file_end::pread_retry(fd, dst, want - got, offset + got as u64) } {
            Ok(0) => return Err(Failure::Changed),
            Ok(n) => got += n,
            Err(err) => {
                if matches!(err.raw_os_error(), Some(libc::ESPIPE | libc::EINVAL | libc::EOPNOTSUPP)) {
                    return Err(Failure::Unavailable);
                }
                return Err(Failure::Err(err));
            }
        }
    }
    Ok(())
}

/// The hash of the open `file`, of `len` bytes (`len > PIECE`, two pieces or
/// more), read directly: each piece's subtree hashed by the thread that read
/// it, on its own core's kernels, then the pieces' parents a layer at a time.
/// Propagates [`Failure`] as [`read`] says.
pub(crate) fn hash(mode: blake3::Mode, file: &std::fs::File, len: usize, threads: usize, mine: &mut Piece) -> Result<blake3::Hash, Failure> {
    assert!(len > PIECE, "two pieces or more");
    #[cfg(test)]
    HASHED.with(|h| h.set(h.get() + 1));
    const LEVEL: u32 = level_of(PIECE as u64);
    let tree = TreeHasher::new(mode);
    let pieces = len.div_ceil(PIECE);
    let mut cvs = Vec::new();
    if cvs.try_reserve_exact(pieces).is_err() {
        return Err(Failure::Unavailable);
    }
    cvs.resize_with(pieces, core::mem::MaybeUninit::uninit);
    let last = std::sync::OnceLock::new();
    {
        let tree = tree.clone().on_this_core();
        read(file, len, threads, mine, &mut cvs, 1, |i, bytes, cv| {
            if i + 1 == pieces {
                last.set(tree.last_cv((i << LEVEL) as u64, bytes)).expect("one thread reads the last piece");
            } else {
                cv[0].write(tree.subtree_cv(LEVEL, i as u64, bytes));
            }
        })?;
    }
    let last = last.into_inner().expect("the last piece was read");
    cvs.truncate(pieces - 1);
    reduce_piece_cvs(&tree, cvs, last, len)
}

/// The hash of the open `file`, of `len` bytes (`len > PIECE`, two pieces or
/// more), read in parallel through the page cache via `pread` in L2-resident
/// `256 KiB` strides without `mmap` or `O_DIRECT`: scales copy-from-cache and
/// hashing across cores for `--no-mmap` runs at ~`4 MiB` total worker buffer
/// RSS while detecting truncation or growth as [`Failure::Changed`].
pub(crate) fn hash_buffered(mode: blake3::Mode, file: &std::fs::File, len: usize, threads: usize) -> Result<blake3::Hash, Failure> {
    use core::mem::MaybeUninit;
    use std::os::fd::AsRawFd;
    assert!(len > PIECE, "two pieces or more");
    #[cfg(test)]
    BUFFERED_HASHED.with(|h| h.set(h.get() + 1));
    const SUB_LEVEL: u32 = level_of(BUFFERED_STRIDE as u64);
    let tree = TreeHasher::new(mode);
    let pieces = len.div_ceil(PIECE);
    let mut cvs = Vec::new();
    if cvs.try_reserve_exact(pieces).is_err() {
        return Err(Failure::Unavailable);
    }
    cvs.resize_with(pieces, MaybeUninit::uninit);
    let last = std::sync::OnceLock::new();
    let threads = threads.min(pieces).max(1);
    let fd = file.as_raw_fd();
    struct Shared<'a> {
        pieces: core::iter::Enumerate<core::slice::ChunksMut<'a, MaybeUninit<Cv>>>,
        failure: Option<Failure>,
    }
    let shared = std::sync::Mutex::new(Shared { pieces: cvs.chunks_mut(1).enumerate(), failure: None });
    let record_failure = |fail: Failure| {
        let mut s = shared.lock().unwrap();
        if s.failure.as_ref().is_none_or(|cur| fail.priority() > cur.priority()) {
            s.failure = Some(fail);
        }
    };
    {
        let tree = tree.clone().on_this_core();
        let work = || {
            let mut buf = Box::<[u8]>::new_uninit_slice(BUFFERED_STRIDE);
            let mut sub_cvs = [MaybeUninit::<Cv>::uninit(); SUB_PER_PIECE];
            loop {
                let next_piece = {
                    let mut s = shared.lock().unwrap();
                    if s.failure.is_some() {
                        return;
                    }
                    s.pieces.next()
                };
                let Some((i, cv_slot)) = next_piece else { return };
                let base_off = i * PIECE;
                let want = PIECE.min(len - base_off);
                let sub_count = want.div_ceil(BUFFERED_STRIDE);
                for s in 0..sub_count {
                    let sub_off = base_off + s * BUFFERED_STRIDE;
                    let sub_want = BUFFERED_STRIDE.min(len - sub_off);
                    if let Err(fail) = pread_buffered_exact(fd, &mut buf, sub_want, sub_off as u64) {
                        record_failure(fail);
                        return;
                    }
                    // Sound: `pread_buffered_exact` initialized `buf[..sub_want]`.
                    let bytes = unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), sub_want) };
                    let sub_index = (i * SUB_PER_PIECE + s) as u64;
                    if i + 1 == pieces && s + 1 == sub_count {
                        let mut last_cv = tree.last_cv(sub_index << SUB_LEVEL, bytes);
                        let mut n = s;
                        let mut tmp = [MaybeUninit::<Cv>::uninit(); SUB_PER_PIECE / 2];
                        while n > 0 {
                            let pairs = n / 2;
                            // Sound: `sub_cvs[..n]` was initialized in iterations `0..s` (or prior `while` step).
                            let src = unsafe { core::slice::from_raw_parts(sub_cvs.as_ptr().cast::<Cv>(), n) };
                            if n % 2 == 1 {
                                last_cv = tree.last_parent_cv(&src[2 * pairs], &last_cv);
                            }
                            if pairs > 0 {
                                let written = tree.parent_cvs(&src[..2 * pairs], &mut tmp[..pairs]);
                                for (dst, &cv) in sub_cvs[..pairs].iter_mut().zip(written.iter()) {
                                    dst.write(cv);
                                }
                            }
                            n = pairs;
                        }
                        last.set(last_cv).expect("one thread reads the last piece");
                    } else {
                        sub_cvs[s].write(tree.subtree_cv(SUB_LEVEL, sub_index, bytes));
                    }
                }
                if i + 1 < pieces {
                    // Sound: non-final pieces have `sub_count == SUB_PER_PIECE`, so all 8 `sub_cvs` slots were written.
                    let all = unsafe { core::slice::from_raw_parts(sub_cvs.as_ptr().cast::<Cv>(), SUB_PER_PIECE) };
                    let mut l1 = [MaybeUninit::<Cv>::uninit(); 4];
                    let mut l2 = [MaybeUninit::<Cv>::uninit(); 2];
                    let l1 = tree.parent_cvs(all, &mut l1);
                    let l2 = tree.parent_cvs(l1, &mut l2);
                    tree.parent_cvs(l2, cv_slot);
                }
            }
        };
        if threads == 1 {
            work();
        } else {
            std::thread::scope(|scope| {
                for _ in 1..threads {
                    if std::thread::Builder::new().spawn_scoped(scope, work).is_err() {
                        break;
                    }
                }
                work();
            });
        }
    }
    if let Some(fail) = shared.into_inner().unwrap().failure {
        return Err(fail);
    }
    probe_eof(file, len)?;
    let last = last.into_inner().expect("the last piece was read");
    cvs.truncate(pieces - 1);
    reduce_piece_cvs(&tree, cvs, last, len)
}

/// Single-thread `io_uring` + `O_DIRECT` hash of `file` (`len > PIECE`),
/// spawning zero threads and never touching the global hash pool.
pub(crate) fn hash_uring_1t(mode: blake3::Mode, file: &std::fs::File, len: usize) -> Result<blake3::Hash, Failure> {
    assert!(len > PIECE, "two pieces or more");
    const LEVEL: u32 = level_of(PIECE as u64);
    let tree = TreeHasher::new(mode).on_this_core();
    let pieces = len.div_ceil(PIECE);
    let mut cvs = Vec::new();
    if cvs.try_reserve_exact(pieces).is_err() {
        return Err(Failure::Unavailable);
    }
    cvs.resize_with(pieces, core::mem::MaybeUninit::uninit);
    let mut last: Option<LastCv> = None;
    read_uring_1t(file, len, &mut cvs, 1, |i, bytes, cv| {
        if i + 1 == pieces {
            assert!(last.replace(tree.last_cv((i << LEVEL) as u64, bytes)).is_none(), "last piece hashed once");
        } else {
            cv[0].write(tree.subtree_cv(LEVEL, i as u64, bytes));
        }
    })?;
    #[cfg(test)]
    URING_DIRECT_HASHED.with(|h| h.set(h.get() + 1));
    let last = last.expect("the last piece was read");
    cvs.truncate(pieces - 1);
    reduce_piece_cvs(&tree, cvs, last, len)
}

#[cfg(test)]
mod test {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;

    /// A file read directly hashes as its bytes do: at two pieces, an odd
    /// count of pieces, a ragged last piece and a last piece of one byte;
    /// on one thread and on several; plain and keyed. A length that the
    /// file's pieces do not bear returns `Err(Failure::Changed)`. (Where the
    /// test's directory has no direct reads, as a tmpfs before Linux 6.6, there
    /// is nothing to compare.)
    #[test]
    fn a_file_read_directly_hashes_as_its_bytes_do() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let all: Vec<u8> = (0..7 * PIECE + 12345).map(|i: usize| (i.wrapping_mul(37) ^ (i >> 11)) as u8).collect();
        let key = [0x33u8; 32];
        let mut piece = Piece::new();
        for len in [PIECE + 1, 2 * PIECE, 2 * PIECE + 1, 3 * PIECE, 4 * PIECE - 1, 5 * PIECE + 4096, all.len()] {
            let path = dir.path().join(format!("file-{len}"));
            std::fs::write(&path, &all[..len]).unwrap();
            if std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(&path).is_err() {
                eprintln!("no direct reads in {}", dir.path().display());
                return;
            }
            let file = std::fs::File::open(&path).unwrap();
            for mode in [blake3::Mode::Plain, blake3::Mode::Keyed(&key)] {
                let want = blake3::convenience::hash_with(mode, &all[..len]);
                for threads in [1, 2, 5] {
                    assert!(matches!(hash(mode, &file, len, threads, &mut piece), Ok(h) if h == want), "len={len} threads={threads}");
                }
                // Any other length, one that ends a piece too: the file's
                // end is where its reads say (`Err(Failure::Changed)`, distinct
                // from `Err(Failure::Unavailable)`).
                for wrong in [len + 1, len - 1, len + PIECE, len - PIECE, len.next_multiple_of(PIECE) - PIECE] {
                    if wrong == len || wrong <= PIECE {
                        continue;
                    }
                    assert!(matches!(hash(mode, &file, wrong, 2, &mut piece), Err(Failure::Changed)), "len={len} read as {wrong}");
                }
            }
        }
        // What is read directly: a cold file of DIRECT_MIN bytes or more.
        let path = dir.path().join(format!("file-{}", all.len()));
        let file = std::fs::File::open(&path).unwrap();
        assert!(!is_for(&file, all.len() as u64), "just written: the cache holds it");
        TAKE_FOR_COLD.with(|c| c.set(true));
        assert!(is_for(&file, DIRECT_MIN) && !is_for(&file, DIRECT_MIN - 1));
        TAKE_FOR_COLD.with(|c| c.set(false));
    }

    /// Replacing a pathname after open must not switch which file is
    /// hashed. Rename is the synchronization: no racing threads or sleeps.
    #[test]
    fn direct_reads_keep_the_open_file_when_its_path_is_replaced() {
        blake3::initialize();
        if crate::threads().get() == 1 {
            return;
        }
        let dir = crate::tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        let original = vec![0x35u8; DIRECT_MIN as usize];
        std::fs::write(&path, &original).unwrap();
        if std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(&path).is_err() {
            return;
        }
        let file = std::fs::File::open(&path).unwrap();
        std::fs::rename(&path, dir.path().join("moved")).unwrap();
        std::fs::write(&path, vec![0x97u8; original.len()]).unwrap();
        let args = crate::Args::for_test_plain(vec![path.clone()]);
        crate::linux_pipe::set_force_miss(true);
        let got = crate::hash_open_file(&args, file).unwrap();
        crate::linux_pipe::set_force_miss(false);
        assert_eq!(got, blake3::convenience::hash(&original), "hash the open file, not a replacement at its old name");
    }

    /// b3sum's one-file path reads a cold file of DIRECT_MIN or more
    /// directly, and no other: with every file taken for cold (the engine's
    /// seam), a file of DIRECT_MIN goes this way and one a byte shorter
    /// does not, and both hash as their bytes do.
    #[test]
    fn the_one_file_path_reads_a_cold_long_file_directly() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let all: Vec<u8> = (0..DIRECT_MIN as usize + 4096).map(|i: usize| (i.wrapping_mul(41) ^ (i >> 9)) as u8).collect();
        let probe = dir.path().join("probe");
        std::fs::write(&probe, &all[..4096]).unwrap();
        if std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(&probe).is_err() || crate::threads().get() == 1 {
            return;
        }
        crate::linux_pipe::set_force_miss(true);
        for (len, direct) in [(DIRECT_MIN as usize - 1, 0), (DIRECT_MIN as usize, 1), (all.len(), 1)] {
            let path = dir.path().join(format!("file-{len}"));
            std::fs::write(&path, &all[..len]).unwrap();
            let args = crate::Args::for_test_plain(vec![path.clone()]);
            HASHED.with(|h| h.set(0));
            assert_eq!(
                crate::hash_path_hash(&args, &path, &crate::file_end::StdinContext::current(), None).unwrap(),
                blake3::convenience::hash(&all[..len]),
                "len={len}"
            );
            assert_eq!(HASHED.with(|h| h.get()), direct, "len={len}");
        }
        crate::linux_pipe::set_force_miss(false);
    }

    /// Single-thread `io_uring` + `O_DIRECT` hashes boundary lengths in plain
    /// and keyed modes, retries `EINTR` CQEs, detects truncation/growth via
    /// `Failure::Changed`, and reports `Failure::Unavailable` when `io_uring`
    /// is refused.
    #[test]
    fn hash_uring_1t_matches_reference_and_handles_faults() {
        use std::sync::atomic::Ordering;
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        // Allocate > URING_SLOTS pieces with distinct 2 MiB piece contents (mixing
        // `i >> 21` breaks the 512 KiB period) so slot recycling and piece indexing
        // are genuinely verified on real O_DIRECT + io_uring completions.
        let all: Vec<u8> = (0..10 * PIECE + 12345).map(|i: usize| (i.wrapping_mul(43) ^ (i >> 11) ^ (i >> 21)) as u8).collect();
        assert_ne!(&all[..PIECE], &all[8 * PIECE..9 * PIECE], "recycled slot pieces must have distinct bytes");
        let probe = dir.path().join("probe");
        std::fs::write(&probe, &all[..4096]).unwrap();
        if std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(&probe).is_err() {
            eprintln!("no direct reads in {}", dir.path().display());
            return;
        }
        if crate::uring::Uring::acquire(URING_ENTRIES).map(|r| r.release()).is_err() {
            eprintln!("no io_uring here");
            return;
        }
        let key = [0x44u8; 32];
        for len in [PIECE + 1, 2 * PIECE, 2 * PIECE + 1, 5 * PIECE + 4096, all.len()] {
            let path = dir.path().join(format!("u1t-{len}"));
            std::fs::write(&path, &all[..len]).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            for mode in [blake3::Mode::Plain, blake3::Mode::Keyed(&key)] {
                let want = blake3::convenience::hash_with(mode, &all[..len]);
                assert!(matches!(hash_uring_1t(mode, &file, len), Ok(h) if h == want), "len={len}");
                for wrong in [len + 1, len - 1, len + PIECE, len - PIECE] {
                    if wrong == len || wrong <= PIECE {
                        continue;
                    }
                    assert!(matches!(hash_uring_1t(mode, &file, wrong), Err(Failure::Changed)), "len={len} wrong={wrong}");
                }
            }
        }
        // EINTR CQE retry on > URING_SLOTS pieces produces bit-exact hash.
        let path = dir.path().join(format!("u1t-{}", all.len()));
        let file = std::fs::File::open(&path).unwrap();
        let want = blake3::convenience::hash(&all);
        crate::uring::SPOILED.store(0, Ordering::Relaxed);
        crate::uring::SPOIL.store(2, Ordering::Relaxed);
        let got = hash_uring_1t(blake3::Mode::Plain, &file, all.len());
        crate::uring::SPOIL.store(0, Ordering::Relaxed);
        assert!(matches!(got, Ok(h) if h == want));
        assert!(crate::uring::SPOILED.load(Ordering::Relaxed) > 0, "expected spoiled EINTR CQEs");

        // Refused io_uring returns Failure::Unavailable cleanly.
        crate::uring::REFUSED.store(true, Ordering::Relaxed);
        let refused = hash_uring_1t(blake3::Mode::Plain, &file, all.len());
        crate::uring::REFUSED.store(false, Ordering::Relaxed);
        assert!(matches!(refused, Err(Failure::Unavailable)));

        // A later in-flight EIO during drain must override an earlier lower-priority
        // Failure::Unavailable instead of being masked by `failure.is_some()`.
        INJECT_URING_ESCALATE.with(|f| f.set(true));
        let escalated = hash_uring_1t(blake3::Mode::Plain, &file, all.len());
        INJECT_URING_ESCALATE.with(|f| f.set(false));
        assert!(
            matches!(escalated, Err(Failure::Err(ref e)) if e.raw_os_error() == Some(libc::EIO)),
            "later in-flight EIO must override earlier Failure::Unavailable"
        );
    }

    /// With `THREADS == 1`, a cold file `>= DIRECT_MIN` uses `hash_uring_1t`
    /// without starting the global thread pool.
    #[test]
    fn one_thread_cold_large_file_uses_uring_direct_without_starting_pool() {
        blake3::initialize();
        crate::THREADS.set(std::num::NonZeroUsize::MIN).expect("fresh test process");
        let dir = crate::tempfile::tempdir().unwrap();
        let all: Vec<u8> = (0..DIRECT_MIN as usize + 4096).map(|i: usize| (i.wrapping_mul(53) ^ (i >> 7)) as u8).collect();
        let probe = dir.path().join("probe");
        std::fs::write(&probe, &all[..4096]).unwrap();
        if std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(&probe).is_err()
            || crate::uring::Uring::acquire(URING_ENTRIES).map(|r| r.release()).is_err()
        {
            return;
        }
        crate::linux_pipe::set_force_miss(true);
        for (len, expect_direct) in [(DIRECT_MIN as usize - 1, 0), (DIRECT_MIN as usize, 1), (all.len(), 1)] {
            let path = dir.path().join(format!("1t-{len}"));
            std::fs::write(&path, &all[..len]).unwrap();
            let args = crate::Args::for_test_plain(vec![path.clone()]);
            URING_DIRECT_HASHED.with(|h| h.set(0));
            assert_eq!(
                crate::hash_path_hash(&args, &path, &crate::file_end::StdinContext::current(), None).unwrap(),
                blake3::convenience::hash(&all[..len]),
                "len={len}"
            );
            assert_eq!(URING_DIRECT_HASHED.with(|h| h.get()), expect_direct, "len={len}");
        }
        crate::linux_pipe::set_force_miss(false);
        assert_eq!(crate::actual_pool_threads(), 0, "1-thread io_uring+O_DIRECT must not initialize the global thread pool");
    }

    /// Parallel buffered `pread` (`hash_buffered`) hashes bit-identically across
    /// every `256 KiB` sub-stride boundary (`1..=8` sub-pieces in the last `PIECE`),
    /// thread counts, and modes without requiring `O_DIRECT` or `mmap`, and
    /// rejects mismatched lengths as `Failure::Changed`.
    #[test]
    fn a_file_read_buffered_hashes_as_its_bytes_do() {
        blake3::initialize();
        let dir = crate::tempfile::tempdir().unwrap();
        let all: Vec<u8> = (0..5 * PIECE + 12_345).map(|i: usize| (i.wrapping_mul(41) ^ (i >> 11)) as u8).collect();
        let key = [0x55u8; 32];
        let lens = [
            PIECE + 1,
            PIECE + BUFFERED_STRIDE - 1,
            PIECE + BUFFERED_STRIDE,
            PIECE + BUFFERED_STRIDE + 1,
            PIECE + 2 * BUFFERED_STRIDE + 7,
            PIECE + 3 * BUFFERED_STRIDE,
            PIECE + 4 * BUFFERED_STRIDE + 1,
            PIECE + 5 * BUFFERED_STRIDE + 3,
            PIECE + 6 * BUFFERED_STRIDE,
            PIECE + 7 * BUFFERED_STRIDE + 5,
            2 * PIECE,
            3 * PIECE + 4096,
            all.len(),
        ];
        for len in lens {
            let path = dir.path().join(format!("buf-{len}"));
            std::fs::write(&path, &all[..len]).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            for mode in [blake3::Mode::Plain, blake3::Mode::Keyed(&key)] {
                let want = blake3::convenience::hash_with(mode, &all[..len]);
                for threads in [1, 2, 5] {
                    assert!(matches!(hash_buffered(mode, &file, len, threads), Ok(h) if h == want), "len={len} threads={threads}");
                }
                for wrong in [len + 1, len - 1, len + BUFFERED_STRIDE, len + PIECE, len - PIECE] {
                    if wrong == len || wrong <= PIECE {
                        continue;
                    }
                    assert!(matches!(hash_buffered(mode, &file, wrong, 2), Err(Failure::Changed)), "len={len} wrong={wrong}");
                }
            }
        }
    }
}
