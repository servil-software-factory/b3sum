//! Read-only file memory mapping over `libc::mmap` on Unix, replacing `memmap2`.
//! On Windows, `b3sum` uses parallel positioned `ReadFile` (`win_io`) instead
//! of `MapViewOfFile` (2x-18x faster on Windows 11 with zero file locking).

use core::ops::Deref;
#[cfg(unix)]
use core::ptr::{self, NonNull};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(unix)]
pub(crate) struct Mmap {
    ptr: NonNull<u8>,
    len: usize,
    #[cfg(target_os = "macos")]
    slot: Option<usize>,
}

/// Lock-free, async-signal-safe registry of live `Mmap` address ranges on macOS.
///
/// On ARM64 XNU (`bsd/dev/arm64/unix_signal.c`), `sendsig` hardcodes
/// `si_code = BUS_ADRALN` (1) even for truncated-`mmap` `SIGBUS`, while
/// non-mapping hardware faults also carry a non-null `si_addr`. Checking that
/// `si_addr` lies inside a currently live `Mmap` ensures `on_sigbus` emits the
/// `--no-mmap` diagnostic strictly for mapped-file faults and fails stop via
/// `SIG_DFL` for all non-mapping faults and software `SIGBUS`.
#[cfg(target_os = "macos")]
mod active {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

    /// Maximum simultaneously live `Mmap`s tracked for macOS `SIGBUS` attribution.
    /// `b3sum` caps worker threads at `MAX_REQUESTED_THREADS` (256), with at most
    /// one active mapping per worker; any mapping beyond `SLOTS` is simply
    /// untracked (`slot = None`, failing closed to `SIG_DFL` on fault rather than
    /// misattributing non-mapping faults).
    pub(super) const SLOTS: usize = 256;

    struct Slot {
        /// Monotonic 64-bit seqlock generation; low 2 bits encode state:
        /// `0` = free, `1` = registering, `2` = live.
        seq: AtomicU64,
        base: AtomicUsize,
        len: AtomicUsize,
    }

    pub(super) struct Table([Slot; SLOTS]);

    impl Table {
        pub(super) const fn new() -> Self {
            const EMPTY: Slot = Slot { seq: AtomicU64::new(0), base: AtomicUsize::new(0), len: AtomicUsize::new(0) };
            Self([EMPTY; SLOTS])
        }

        pub(super) fn register(&self, base: usize, len: usize) -> Option<usize> {
            if base == 0 || len == 0 {
                return None;
            }
            for (idx, slot) in self.0.iter().enumerate() {
                let s = slot.seq.load(Ordering::Relaxed);
                if (s & 3) == 0 && slot.seq.compare_exchange(s, s.wrapping_add(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                    // Boehm 2012 seqlock protocol: Release fence after claiming `s + 1`
                    // pairs with `contains`'s Acquire fence before re-reading `seq`.
                    fence(Ordering::Release);
                    slot.base.store(base, Ordering::Relaxed);
                    slot.len.store(len, Ordering::Relaxed);
                    slot.seq.store(s.wrapping_add(2), Ordering::Release);
                    return Some(idx);
                }
            }
            None
        }

        pub(super) fn unregister(&self, slot_idx: Option<usize>) {
            if let Some(idx) = slot_idx {
                let slot = &self.0[idx];
                let s = slot.seq.load(Ordering::Relaxed);
                // Debug-only: every live `Mmap` holding `Some(idx)` exclusively owns that slot in state `live` (2).
                debug_assert_eq!(s & 3, 2, "Mmap slot must be in live state on unregister");
                // Advance directly from `live` (2) to next-generation `free` (0): no
                // payload fields are written during unregister.
                slot.seq.store(s.wrapping_add(2), Ordering::Release);
            }
        }

        pub(super) fn contains(&self, addr: usize) -> bool {
            if addr == 0 {
                return false;
            }
            for slot in &self.0 {
                let s1 = slot.seq.load(Ordering::Acquire);
                if (s1 & 3) == 2 {
                    let base = slot.base.load(Ordering::Relaxed);
                    let len = slot.len.load(Ordering::Relaxed);
                    fence(Ordering::Acquire);
                    if slot.seq.load(Ordering::Relaxed) == s1 && addr >= base && addr - base < len {
                        return true;
                    }
                }
            }
            false
        }
    }

    static TABLE: Table = Table::new();

    pub(super) fn register(base: usize, len: usize) -> Option<usize> {
        TABLE.register(base, len)
    }

    pub(super) fn unregister(slot_idx: Option<usize>) {
        TABLE.unregister(slot_idx);
    }

    pub(super) fn contains(addr: usize) -> bool {
        TABLE.contains(addr)
    }
}

/// Async-signal-safe check: returns `true` iff `addr` falls inside a live
/// `Mmap` created by this process (used by `on_sigbus` on macOS).
#[cfg(target_os = "macos")]
pub(crate) fn contains_active_addr(addr: usize) -> bool {
    active::contains(addr)
}

#[cfg(not(unix))]
pub(crate) struct Mmap;

#[cfg(not(unix))]
impl Deref for Mmap {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &[]
    }
}

#[cfg(not(unix))]
impl AsRef<[u8]> for Mmap {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

#[cfg(unix)]
// Sound: `Mmap` holds a read-only mapping (`PROT_READ`) for its lifetime and
// exposes only `&[u8]`; moving or sharing it across threads introduces no
// data race.
unsafe impl Send for Mmap {}
#[cfg(unix)]
unsafe impl Sync for Mmap {}

#[cfg(unix)]
impl Mmap {
    /// Map `len` bytes of `file` read-only from offset 0 using the caller's
    /// already-queried `FdMeta.len` (single source of truth, avoiding a second
    /// `fstat` syscall).
    ///
    /// # Safety
    ///
    /// The underlying file must not be modified or truncated concurrently
    /// while the mapping is live (see `README.md`, `--no-mmap`).
    pub(crate) unsafe fn map(file: &impl AsRawFd, len: u64) -> io::Result<Self> {
        let fd = file.as_raw_fd();
        let Ok(len) = usize::try_from(len) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "file size overflows usize"));
        };
        if len > isize::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "file size overflows isize"));
        }
        if len == 0 {
            return Ok(Self {
                ptr: NonNull::dangling(),
                len: 0,
                #[cfg(target_os = "macos")]
                slot: None,
            });
        }
        // Sound: `len > 0` and fits in `isize`, `fd` is a live open descriptor,
        // and the mapping is read-only.
        let mapped = unsafe { libc::mmap(ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(ptr) = NonNull::new(mapped.cast::<u8>()) else {
            // Sound: `mapped` came from a successful `mmap` of length `len`
            // (not `MAP_FAILED`), so unmap it before returning an error.
            unsafe {
                let _ = libc::munmap(mapped, len);
            }
            return Err(io::Error::other("mmap returned null"));
        };
        #[cfg(target_os = "macos")]
        let slot = active::register(ptr.as_ptr() as usize, len);
        Ok(Self {
            ptr,
            len,
            #[cfg(target_os = "macos")]
            slot,
        })
    }
}

#[cfg(unix)]
impl Deref for Mmap {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // Sound: for `len == 0`, `ptr` is non-null and aligned for `u8`; for
        // `len > 0`, `ptr..ptr+len` is a valid read-only mapping owned by `self`
        // (under the caller's immutability contract on `Mmap::map`).
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

#[cfg(unix)]
impl AsRef<[u8]> for Mmap {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self
    }
}

#[cfg(unix)]
impl Drop for Mmap {
    fn drop(&mut self) {
        if self.len > 0 {
            #[cfg(target_os = "macos")]
            active::unregister(self.slot);
            // Sound: `self.ptr` and `self.len` came from a successful `mmap`
            // in `Mmap::map` and are unmapped once here.
            unsafe {
                let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod test {
    use super::*;
    use std::fs::{self, File};
    use std::os::fd::RawFd;

    struct BadFd(RawFd);
    impl AsRawFd for BadFd {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }

    #[test]
    fn maps_regular_and_empty_files_and_rejects_bad_fd() {
        let dir = crate::tempfile::tempdir().unwrap();
        let nonempty = dir.path().join("data");
        fs::write(&nonempty, b"hello mmap").unwrap();
        let f = File::open(&nonempty).unwrap();
        let m = unsafe { Mmap::map(&f, 10) }.unwrap();
        assert_eq!(&*m, b"hello mmap");
        #[cfg(target_os = "macos")]
        {
            let base = m.as_ptr() as usize;
            let stack_var = 0u64;
            assert!(contains_active_addr(base));
            assert!(contains_active_addr(base + 9));
            assert!(!contains_active_addr(0));
            assert!(!contains_active_addr(base - 1));
            assert!(!contains_active_addr(base + 10));
            assert!(!contains_active_addr(&raw const stack_var as usize));
            drop(m);
            assert!(!contains_active_addr(base));
        }
        #[cfg(not(target_os = "macos"))]
        drop(m);

        let empty = dir.path().join("empty");
        fs::write(&empty, b"").unwrap();
        let ef = File::open(&empty).unwrap();
        let em = unsafe { Mmap::map(&ef, 0) }.unwrap();
        assert_eq!(&*em, b"");

        assert!(unsafe { Mmap::map(&BadFd(-1), 16) }.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn active_registry_seqlock_reuse_and_exhaustion() {
        let table = active::Table::new();
        // Same-base reuse with a smaller length must not retain stale upper range.
        let base = 0x1000_0000usize;
        let s1 = table.register(base, 4096).unwrap();
        assert!(table.contains(base + 4095));
        table.unregister(Some(s1));
        assert!(!table.contains(base));

        let s2 = table.register(base, 64).unwrap();
        assert!(table.contains(base + 63));
        assert!(!table.contains(base + 64));
        assert!(!table.contains(base + 2048));
        table.unregister(Some(s2));

        // Exhausting all SLOTS returns None (fail-closed) without panicking, and freeing restores capacity.
        let mut held = Vec::with_capacity(active::SLOTS);
        for i in 0..active::SLOTS {
            held.push(table.register(0x2000_0000 + i * 4096, 4096));
        }
        assert!(held.iter().all(Option::is_some));
        assert_eq!(table.register(0x4000_0000, 4096), None);
        for s in held {
            table.unregister(s);
        }
        let s_after = table.register(0x4000_0000, 4096);
        assert!(s_after.is_some());
        table.unregister(s_after);
    }
}
