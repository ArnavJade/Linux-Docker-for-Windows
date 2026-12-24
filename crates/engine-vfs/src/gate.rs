//! Cross-process lock around a writable layer's redb database (F31).
//!
//! redb 5 `MultiWriter` deadlocked on Windows when a commit in one process
//! overlapped reads, writes or opens of the same file in another (a Go build with
//! ~13 concurrent processes hung within a minute). Every transaction on a writable
//! layer therefore runs under one named mutex per database file, so no process is
//! inside redb while another commits. A mutex rather than a file lock: blocking
//! LockFileEx on a handle shared by threads deadlocks (the waiter holds the file
//! object, so the holder's unlock queues behind it), and the mutex is recursive
//! for its owner thread and is handed over as "abandoned" if a holder dies.
use crate::named::{CreateEventW, CreateFileMappingW, CreateMutexW, OpenEventW};
use crate::sandbox::Owned;
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::{
    INFINITE, ReleaseMutex, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
};

/// The mutex, and the count of commits (`Layer::read`), which all processes share; the hash
/// in the names.
pub(crate) struct Gate(HANDLE, HANDLE, &'static AtomicU64, u64);

// SAFETY: a mutex handle is a kernel object reference usable from any thread.
unsafe impl Send for Gate {}
// SAFETY: as above; all operations on it are thread-safe kernel calls.
unsafe impl Sync for Gate {}

impl Gate {
    /// The gate of database file `db` (same canonical path => same mutex).
    pub(crate) fn for_db(db: &Path) -> io::Result<Gate> {
        let canon = std::fs::canonicalize(db)?;
        let key = canon.to_string_lossy().to_lowercase();
        // FNV-1a: mutex names are limited to MAX_PATH, database paths are not.
        let h = key.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
        });
        let name = |what: &str| crate::sandbox::wide(format!(r"Local\winlinux-{what}-{h:016x}"));
        // SAFETY: names are NUL-terminated; not initially owned; results checked. The view is
        // page-aligned, zeros at first, and mapped until `drop`.
        unsafe {
            let sa = crate::sandbox::shared();
            let m = CreateMutexW(sa, 0, name("db").as_ptr());
            let none = INVALID_HANDLE_VALUE;
            let s = CreateFileMappingW(none, sa, PAGE_READWRITE, 0, 8, name("dbn").as_ptr());
            let v = MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 8).Value;
            if m.is_null() || v.is_null() {
                let e = io::Error::last_os_error();
                CloseHandle(m);
                CloseHandle(s);
                return Err(e);
            }
            Ok(Gate(m, s, &*v.cast(), h))
        }
    }

    fn in_use(&self, ino: u64) -> Vec<u16> {
        crate::sandbox::wide(format!(r"Local\winlinux-use-{:016x}-{ino:x}", self.3))
    }

    /// Says that file `ino` is open, as long as a handle of it exists.
    pub(crate) fn hold(&self, ino: u64) -> io::Result<Owned> {
        // SAFETY: a NUL-terminated name; the new handle is ours.
        let h = unsafe { CreateEventW(crate::sandbox::shared(), 1, 0, self.in_use(ino).as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Owned(h))
    }

    pub(crate) fn held(&self, ino: u64) -> bool {
        // SAFETY: a NUL-terminated name; the new handle is ours.
        let h = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, self.in_use(ino).as_ptr()) };
        !h.is_null() && !Owned(h).0.is_null()
    }

    /// The number of commits so far; odd while one is on its way.
    pub(crate) fn commits(&self) -> &AtomicU64 {
        self.2
    }

    /// `enter` if nobody else is inside within `ms` milliseconds.
    pub(crate) fn try_enter(&self, ms: u32) -> Option<GateGuard<'_>> {
        // SAFETY: valid mutex handle owned by self.
        match unsafe { WaitForSingleObject(self.0, ms) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Some(GateGuard(self)),
            _ => None,
        }
    }

    pub(crate) fn enter(&self) -> io::Result<GateGuard<'_>> {
        // SAFETY: valid mutex handle owned by self.
        match unsafe { WaitForSingleObject(self.0, INFINITE) } {
            // Abandoned: the holder died; redb recovers its own crash state.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(GateGuard(self)),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let at = std::ptr::from_ref(self.2).cast_mut().cast();
        // SAFETY: we own the handles and the view, and nobody borrows it any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: at });
            CloseHandle(self.1);
            CloseHandle(self.0);
        }
    }
}

/// Owns one (recursive) acquisition of a `Gate`; released on drop.
pub(crate) struct GateGuard<'a>(&'a Gate);

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: this thread acquired the mutex in `Gate::enter`.
        unsafe { ReleaseMutex(self.0.0) };
    }
}
