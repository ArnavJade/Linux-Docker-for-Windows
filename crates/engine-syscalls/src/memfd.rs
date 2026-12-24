//! memfd_create and file seals (C10). A memfd is an unlinked file in /dev/shm; its name in
//! the overlay marks it. The seals belong to the file, not to an fd: a named section that
//! every open file of it holds, passed along through fork and SCM_RIGHTS.
use crate::guest::cstr;
use crate::pipe::Handle;
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{O_CREAT, O_EXCL, O_RDWR, O_TRUNC};
use engine_cpu::section::file_id;
use engine_vfs::named::CreateFileMappingW;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;

pub const SEAL_SEAL: u32 = 1;
pub const SEAL_SHRINK: u32 = 2;
pub const SEAL_GROW: u32 = 4;
pub const SEAL_WRITE: u32 = 8;
pub const SEAL_FUTURE_WRITE: u32 = 0x10;
pub const SEAL_EXEC: u32 = 0x20;
const PREFIX: &[u8] = b".memfd-";

/// The memfd name in the path of a memfd, None for other files.
pub fn name_of(comps: &[Vec<u8>]) -> Option<&[u8]> {
    match comps {
        [dev, shm, last] if dev == b"dev" && shm == b"shm" && last.starts_with(PREFIX) => {
            last.iter().position(|&c| c == b':').map(|i| &last[i + 1..])
        }
        _ => None,
    }
}

pub struct Seals {
    sec: Handle,
    bits: *const AtomicU32,
}

// SAFETY: the view lives as long as the Seals and holds one atomic.
unsafe impl Send for Seals {}
// SAFETY: as above.
unsafe impl Sync for Seals {}

impl Drop for Seals {
    fn drop(&mut self) {
        // SAFETY: our own view, not used any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.bits as _,
            })
        };
    }
}

impl Seals {
    /// The seals of an open file: only memfds have them.
    pub fn of(kind: &FileKind) -> Option<Seals> {
        let (comps, node) = match kind {
            FileKind::Host { comps, node, .. } | FileKind::Empty { comps, node } => (comps, node),
            _ => return None,
        };
        name_of(comps)?;
        let host = String::from_utf8_lossy(crate::inotify::host()).into_owned();
        let n =
            engine_vfs::sandbox::wide(format!("Local\\winlinux-seals-{host}-{:x}", node.st_ino()));
        // SAFETY: creates or opens a named pagefile section; checked in `from_handle`.
        let h = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                engine_vfs::sandbox::private(),
                PAGE_READWRITE,
                0,
                4096,
                n.as_ptr(),
            )
        };
        Seals::from_handle(h as u64)
    }

    /// Takes a section handle (received from another process).
    pub fn from_handle(h: u64) -> Option<Seals> {
        if h == 0 {
            return None;
        }
        let sec = Handle(h as _);
        // SAFETY: maps the start of the section; unmapped in `drop`.
        let v = unsafe { MapViewOfFile(sec.0, FILE_MAP_ALL_ACCESS, 0, 0, 0) };
        (!v.Value.is_null()).then(|| Seals {
            sec,
            bits: v.Value as _,
        })
    }

    pub fn handle(&self) -> u64 {
        self.sec.0 as u64
    }

    fn bits(&self) -> &AtomicU32 {
        // SAFETY: see `Send`; a new section is zeroed.
        unsafe { &*self.bits }
    }

    pub fn get(&self) -> u32 {
        self.bits().load(SeqCst)
    }

    /// How much of a write of `len` bytes at `at` into a file of `size` bytes may happen.
    pub fn clip(&self, at: u64, len: usize, size: u64) -> R<usize> {
        let s = self.get();
        if len == 0 {
            return Ok(0);
        }
        if s & (SEAL_WRITE | SEAL_FUTURE_WRITE) != 0 {
            return Err(EPERM);
        }
        if s & SEAL_GROW == 0 || at.saturating_add(len as u64) <= size {
            return Ok(len);
        }
        // Linux checks page by page: the whole pages before the end are written
        let whole = size & !0xfff;
        if whole > at {
            Ok((whole - at) as usize)
        } else {
            Err(EPERM)
        }
    }
}

/// fcntl(F_ADD_SEALS).
pub fn add(p: &Process, f: &OpenFile, arg: u64) -> R<()> {
    let mut new = arg as u32;
    if !f.writable() {
        return Err(EPERM);
    }
    if new & !0x3f != 0 {
        return Err(EINVAL);
    }
    let s = f.seals.as_ref().ok_or(EINVAL)?;
    let cur = s.get();
    if cur & SEAL_SEAL != 0 {
        return Err(EPERM);
    }
    if let FileKind::Host { file, node, .. } = &f.kind {
        // shortcut: only mappings of this process count, not those of forked ones.
        if new & SEAL_WRITE != 0 && p.mem.writable_view_of(file_id(file.file()?)) {
            return Err(EBUSY);
        }
        let mode = p.vfs.ov.refresh(&[], node).map_or(0, |n| n.inode.mode);
        if new & SEAL_EXEC != 0 && mode & 0o111 != 0 {
            new |= SEAL_SHRINK | SEAL_GROW | SEAL_WRITE | SEAL_FUTURE_WRITE;
        }
    }
    s.bits().fetch_or(new, SeqCst);
    Ok(())
}

/// open(2) of /proc/self/fd/N: a new open file with its own access mode and position, so
/// that a read-only one can neither write nor add seals.
pub fn reopen(p: &Process, f: &OpenFile, flags: u32) -> R<Arc<OpenFile>> {
    let FileKind::Host {
        file,
        node,
        comps,
        quota,
    } = &f.kind
    else {
        return Err(EPERM);
    };
    // the unlinked file cannot be opened by name again; the access mode is in `flags`
    let kind = FileKind::Host {
        file: file.file()?.try_clone().map_err(|_| ENFILE)?.into(),
        node: node.clone(),
        comps: comps.clone(),
        quota: quota.clone(),
    };
    let f = OpenFile::new(kind, flags & !(O_CREAT | O_EXCL | O_TRUNC));
    if flags & O_TRUNC != 0 && f.writable() {
        crate::sys::truncate(p, &f, 0)?;
    }
    Ok(f)
}

/// memfd_create(name, flags).
pub fn create(p: &Process, a: [u64; 6]) -> R<Flow> {
    const CLOEXEC: u32 = 1;
    const ALLOW_SEALING: u32 = 2;
    const HUGETLB: u32 = 4; // shortcut: an ordinary file
    const NOEXEC_SEAL: u32 = 8;
    const EXEC: u32 = 0x10;
    const HUGE_SIZES: u32 = 0x3f << 26;
    let flags = a[1] as u32;
    let known = CLOEXEC | ALLOW_SEALING | HUGETLB | NOEXEC_SEAL | EXEC;
    let sizes = if flags & HUGETLB != 0 { HUGE_SIZES } else { 0 };
    if flags & !(known | sizes) != 0 || flags & (NOEXEC_SEAL | EXEC) == NOEXEC_SEAL | EXEC {
        return Err(EINVAL);
    }
    let name = match cstr(&p.mem, a[0], 249) {
        Ok(n) if n.len() <= 249 => n,
        Ok(_) | Err(ENAMETOOLONG) => return Err(EINVAL),
        Err(e) => return Err(e),
    };
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = vec![b"dev".to_vec(), b"shm".to_vec()];
    let mut entry =
        format!(".memfd-{}-{}:", std::process::id(), N.fetch_add(1, SeqCst)).into_bytes();
    // fork and SCM_RIGHTS send the path joined with '/'
    entry.extend(name.iter().map(|&c| if c == b'/' { b'_' } else { c }));
    let mode = if flags & NOEXEC_SEAL != 0 {
        0o666
    } else {
        0o777
    };
    let node = p.vfs.create_file(&dir, &entry, mode, 0, p.owner())?;
    let mut comps = dir.clone();
    comps.push(entry.clone());
    let f = p.vfs.open_node(comps, node, O_RDWR);
    p.vfs.ov.remove(&dir, &entry, false)?;
    let f = f?;
    let seals = if flags & NOEXEC_SEAL != 0 {
        SEAL_EXEC
    } else if flags & ALLOW_SEALING != 0 {
        0
    } else {
        SEAL_SEAL
    };
    let s = f.seals.as_ref().ok_or(ENOMEM)?;
    s.bits().store(seals, SeqCst);
    let fd = p.fds.lock().unwrap().insert(f, flags & CLOEXEC != 0)?;
    Ok(Flow::Ret(fd as u64))
}
