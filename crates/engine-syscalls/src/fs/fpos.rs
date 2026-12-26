//! File position of an open file description, shareable across processes.
//! Linux shares the offset between a parent and its fork child (and SCM_RIGHTS
//! receivers): `daemon > log 2>&1` with several writer processes appends instead
//! of overwriting. Until a description is first sent to another process its
//! position is a plain local value; `share()` then moves it into an 8-byte
//! pagefile section guarded by an unnamed kernel mutex (abandoned on process
//! death, so a writer killed mid-call cannot wedge the others). Both handles
//! travel with the description (fork.rs).
use crate::sys::ok;
use crate::vfs::FileKind;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{SEEK_CUR, SEEK_END, SEEK_SET};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};

struct Shared {
    section: usize,
    mutex: usize,
    cell: usize, // view address of the AtomicU64
}

impl Shared {
    fn map(section: usize, mutex: usize) -> Option<Shared> {
        // SAFETY: mapping 8 bytes of a section handle we own.
        let v = unsafe { MapViewOfFile(section as _, FILE_MAP_ALL_ACCESS, 0, 0, 8) };
        if v.Value.is_null() {
            return None;
        }
        Some(Shared {
            section,
            mutex,
            cell: v.Value as usize,
        })
    }
    fn cell(&self) -> &AtomicU64 {
        // SAFETY: `cell` is a live, 8-byte aligned (view start) mapping until drop.
        unsafe { &*(self.cell as *const AtomicU64) }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: unmapping our view and closing handles we own.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.cell as _,
            });
            CloseHandle(self.section as _);
            CloseHandle(self.mutex as _);
        }
    }
}

pub struct Pos {
    local: Mutex<u64>,
    shared: OnceLock<Shared>,
}

pub struct PosGuard<'a> {
    g: MutexGuard<'a, u64>,
    sh: Option<&'a Shared>,
}

impl Pos {
    pub fn new(v: u64) -> Pos {
        Pos {
            local: Mutex::new(v),
            shared: OnceLock::new(),
        }
    }

    /// Locks the position (in this process, and across processes once shared).
    /// Returns a Result only so call sites read like `Mutex::lock().unwrap()`.
    #[allow(clippy::result_unit_err)]
    pub fn lock(&self) -> Result<PosGuard<'_>, ()> {
        let mut g = self.local.lock().unwrap();
        let sh = self.shared.get();
        if let Some(s) = sh {
            // SAFETY: waiting on our own mutex handle (WAIT_ABANDONED also owns it).
            unsafe { WaitForSingleObject(s.mutex as _, INFINITE) };
            *g = s.cell().load(Ordering::SeqCst);
        }
        Ok(PosGuard { g, sh })
    }

    /// (section, mutex) handles of the shared position, created on first use;
    /// None if the kernel objects could not be made (the copy then diverges).
    pub fn share(&self) -> Option<(usize, usize)> {
        let g = self.local.lock().unwrap();
        if let Some(s) = self.shared.get() {
            return Some((s.section, s.mutex));
        }
        // SAFETY: creating an unnamed 8-byte pagefile section and mutex.
        let (sec, mtx) = unsafe {
            (
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    8,
                    std::ptr::null(),
                ) as usize,
                CreateMutexW(std::ptr::null(), 0, std::ptr::null()) as usize,
            )
        };
        let s = match (sec, mtx) {
            (0, _) | (_, 0) => None,
            _ => Shared::map(sec, mtx),
        };
        let Some(s) = s else {
            // SAFETY: closing whichever handles were created.
            unsafe {
                if sec != 0 {
                    CloseHandle(sec as _);
                }
                if mtx != 0 {
                    CloseHandle(mtx as _);
                }
            }
            return None;
        };
        s.cell().store(*g, Ordering::SeqCst);
        let r = (s.section, s.mutex);
        let _ = self.shared.set(s);
        Some(r)
    }

    /// Receiver side of a snapshot: takes the sender's position, unless it is shared:
    /// that one is live, and another process may have moved it since the snapshot.
    pub fn restore(&self, v: u64) {
        if self.shared.get().is_none() {
            *self.local.lock().unwrap() = v;
        }
    }

    /// Receiver side of `share`: takes ownership of the two handles.
    pub fn adopt(&self, section: usize, mutex: usize) {
        match Shared::map(section, mutex) {
            Some(s) => {
                let _ = self.shared.set(s);
            }
            // SAFETY: closing handles we were given and cannot use.
            None => unsafe {
                CloseHandle(section as _);
                CloseHandle(mutex as _);
            },
        }
    }
}

impl Drop for PosGuard<'_> {
    fn drop(&mut self) {
        if let Some(s) = self.sh {
            s.cell().store(*self.g, Ordering::SeqCst);
            // SAFETY: releasing the mutex `lock` acquired on this thread.
            unsafe { ReleaseMutex(s.mutex as _) };
        }
    }
}

impl Deref for PosGuard<'_> {
    type Target = u64;
    fn deref(&self) -> &u64 {
        &self.g
    }
}
impl DerefMut for PosGuard<'_> {
    fn deref_mut(&mut self) -> &mut u64 {
        &mut self.g
    }
}

impl Process {
    pub(crate) fn lseek(&self, fd: u64, off: i64, whence: u32) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        if whence > 4 {
            return Err(EINVAL);
        }
        match &f.kind {
            FileKind::Stdio(_) if !f.is_tty() => return Err(ESPIPE),
            FileKind::Pipe(_)
            | FileKind::Socket(_)
            | FileKind::Unix(_)
            | FileKind::Netlink(_)
            | FileKind::Packet(_) => {
                return Err(ESPIPE);
            }
            FileKind::Stdio(_) | FileKind::Dev(_) => return ok(0),
            FileKind::Dir { snap, .. } => {
                let off = match whence {
                    SEEK_SET => off,
                    SEEK_CUR => *f.pos.lock().unwrap() as i64 + off,
                    SEEK_END => self.vfs.dir_entries(&f)?.len() as i64 + off,
                    _ => return Err(EINVAL),
                };
                if off < 0 {
                    return Err(EINVAL);
                }
                if off == 0 && whence == SEEK_SET {
                    *snap.lock().unwrap() = None;
                }
                *f.pos.lock().unwrap() = off as u64;
                return ok(off);
            }
            // the memory of a process has no end, a file of /proc no size
            FileKind::Mem { path, .. } if whence > SEEK_CUR && path.starts_with(b"/proc/") => {
                return Err(EINVAL);
            }
            _ => {}
        }
        let mut pos = f.pos.lock().unwrap();
        let size = f.size() as i64;
        let new = match whence {
            SEEK_SET => off,
            SEEK_CUR => *pos as i64 + off,
            SEEK_END => size + off,
            3 | 4 if !(0..size).contains(&off) => return Err(ENXIO),
            // SEEK_DATA, SEEK_HOLE
            3 | 4 => match &f.kind {
                FileKind::Host { file, .. } => {
                    file.seek(off as u64, whence == 4)?.ok_or(ENXIO)? as i64
                }
                _ if whence == 4 => size,
                _ => off,
            },
            _ => return Err(EINVAL),
        };
        if new < 0 {
            return Err(EINVAL);
        }
        *pos = new as u64;
        ok(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_position_survives_adopt() {
        let a = Pos::new(5);
        *a.lock().unwrap() += 10;
        let (s, m) = a.share().unwrap();
        // a second description in "another process": duplicate the handles
        let dup = |h: usize| {
            use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
            use windows_sys::Win32::System::Threading::GetCurrentProcess;
            let mut out = std::ptr::null_mut();
            // SAFETY: duplicating our own handle into ourselves.
            unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    h as _,
                    GetCurrentProcess(),
                    &mut out,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            out as usize
        };
        let b = Pos::new(0);
        b.adopt(dup(s), dup(m));
        assert_eq!(*b.lock().unwrap(), 15);
        b.restore(5); // the snapshot's value must not rewind a shared position
        assert_eq!(*b.lock().unwrap(), 15);
        *b.lock().unwrap() = 40;
        assert_eq!(*a.lock().unwrap(), 40);
    }
}
