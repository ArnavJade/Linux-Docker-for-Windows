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
use crate::named::CreateMutexW;
use std::io;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{INFINITE, ReleaseMutex, WaitForSingleObject};

pub(crate) struct Gate(HANDLE);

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
        let name: Vec<u16> = format!(r"Local\winlinux-db-{h:016x}")
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: name is NUL-terminated; not initially owned.
        let m = unsafe { CreateMutexW(crate::sandbox::shared(), 0, name.as_ptr()) };
        if m.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Gate(m))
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
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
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
