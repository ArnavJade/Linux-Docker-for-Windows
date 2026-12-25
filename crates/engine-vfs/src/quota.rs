//! Size limits of writable layers: `--tmpfs PATH:size=` and `--storage-opt size=`.
//!
//! What is used is counted in pages, as tmpfs does, in a section shared by the container's
//! processes. Two processes that extend one file at the same time, or a write to a deleted
//! file, make the count too high; when it says "full" the files are therefore measured.
//! This stops honest programs, with ENOSPC. What a hostile one writes past it is the
//! supervisor's business (cli-runner, supervise.rs).
//! shortcut: a hole counts like data (not on Linux), also one that was punched, until a program
//! makes sparse files larger than its limit.
use crate::named::CreateFileMappingW;
use crate::overlay::Res;
use crate::sandbox::{Owned, wide};
use engine_abi::errno::ENOSPC;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;

/// File beside `upper.redb`: "tmpfs BYTES" or "disk BYTES"; 0 = no limit.
const FILE: &str = "limit";
const PAGE: u64 = 4096;

pub struct Quota {
    pub tmpfs: bool,
    /// In pages; 0 = none.
    limit: u64,
    files: PathBuf,
    /// A section with [pages used, time of the last measurement in ms].
    shared: usize,
    /// Its handle: without one the section loses its name.
    _section: Option<Owned>,
}

/// Limits the layer in `dir`; before it is opened.
pub fn set(dir: &Path, tmpfs: bool, bytes: u64) -> io::Result<()> {
    let kind = if tmpfs { "tmpfs" } else { "disk" };
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(FILE), format!("{kind} {bytes}"))
}

/// Takes the limit away.
pub fn clear(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(FILE));
}

fn pages(bytes: u64) -> u64 {
    bytes.div_ceil(PAGE)
}

impl Quota {
    /// The limit of the layer in `dir`, whose files are in `files`.
    pub(crate) fn open(dir: &Path, files: PathBuf) -> io::Result<Option<Quota>> {
        let Ok(s) = std::fs::read_to_string(dir.join(FILE)) else {
            return Ok(None);
        };
        let bad = || io::Error::other("bad size limit");
        let (kind, n) = s.split_once(' ').ok_or_else(bad)?;
        let limit = n.parse::<u64>().map_err(|_| bad())?.div_ceil(PAGE);
        let mut q = Quota {
            tmpfs: kind == "tmpfs",
            limit,
            files,
            shared: 0,
            _section: None,
        };
        if limit > 0 {
            let name = std::fs::canonicalize(dir)?;
            let name = crate::store::sha256_bytes(name.to_string_lossy().to_lowercase().as_bytes());
            let name = format!("Local\\winlinux-quota-{}", crate::store::hex(&name[..12]));
            // SAFETY: a new or existing 16-byte pagefile section, whose handle we own.
            let new = unsafe {
                let h = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    crate::sandbox::private(),
                    PAGE_READWRITE,
                    0,
                    16,
                    wide(name).as_ptr(),
                );
                let new = GetLastError() != ERROR_ALREADY_EXISTS;
                if h.is_null() {
                    return Err(io::Error::last_os_error());
                }
                q.shared = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 16).Value as usize;
                q._section = Some(Owned(h));
                new
            };
            if q.shared == 0 {
                return Err(io::Error::last_os_error());
            }
            if new {
                q.measure();
            }
        }
        Ok(Some(q))
    }

    /// Has it a size? Then it counts files on disk, and all are there (body.rs).
    pub(crate) fn limited(&self) -> bool {
        self.limit > 0
    }

    fn cell(&self, k: usize) -> &AtomicU64 {
        // SAFETY: a mapping of 16 bytes that is never unmapped before drop.
        unsafe { &*(self.shared as *const AtomicU64).add(k) }
    }

    /// Counts the files again, at most once a second.
    fn measure(&self) -> bool {
        // SAFETY: plain call.
        let now = unsafe { GetTickCount64() }.max(1);
        let last = self.cell(1).load(SeqCst);
        if last != 0 && now < last + 1000
            || (self.cell(1).compare_exchange(last, now, SeqCst, SeqCst)).is_err()
        {
            return false;
        }
        let dir = std::fs::read_dir(&self.files).into_iter().flatten();
        // not DirEntry::metadata: NTFS updates that when the file is closed
        let len = dir
            .flatten()
            .filter_map(|e| std::fs::metadata(e.path()).ok());
        self.cell(0)
            .store(len.map(|m| pages(m.len())).sum(), SeqCst);
        true
    }

    /// A file of `old` bytes is about to be written at `at`: how many of `len` bytes fit.
    pub fn write(&self, old: u64, at: u64, len: u64) -> Res<u64> {
        let (have, want) = (pages(old), pages(at.saturating_add(len)));
        if self.limit == 0 || want <= have {
            return Ok(len);
        }
        loop {
            let used = self.cell(0).load(SeqCst);
            let n = (want - have).min(self.limit.saturating_sub(used));
            let fits = (have + n) * PAGE;
            if fits <= at {
                if self.measure() {
                    continue;
                }
                return Err(ENOSPC);
            }
            let c = self.cell(0);
            if c.compare_exchange(used, used + n, SeqCst, SeqCst).is_ok() {
                return Ok(len.min(fits - at));
            }
        }
    }

    /// A file changes its size from `old` to `new` bytes, all or nothing.
    pub fn resize(&self, old: u64, new: u64) -> Res<()> {
        let (have, want) = (pages(old), pages(new));
        if self.limit == 0 {
            return Ok(());
        }
        loop {
            let used = self.cell(0).load(SeqCst);
            let next = (used + want).saturating_sub(have);
            if want > have && next > self.limit {
                if self.measure() {
                    continue;
                }
                return Err(ENOSPC);
            }
            let c = self.cell(0);
            if c.compare_exchange(used, next, SeqCst, SeqCst).is_ok() {
                return Ok(());
            }
        }
    }

    /// (size, free) in bytes; None without a limit.
    pub fn space(&self) -> Option<(u64, u64)> {
        let used = (self.limit > 0).then(|| self.cell(0).load(SeqCst))?;
        Some((self.limit * PAGE, self.limit.saturating_sub(used) * PAGE))
    }
}

impl Drop for Quota {
    fn drop(&mut self) {
        if self.shared != 0 {
            // SAFETY: our own view.
            unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.shared as _,
                })
            };
        }
    }
}

/// (size, free) of the disk that holds `dir`, in bytes.
pub fn disk_space(dir: &Path) -> (u64, u64) {
    let (mut free, mut total) = (0, 0);
    // SAFETY: NUL-terminated path, valid out-pointers.
    unsafe {
        let none = std::ptr::null_mut();
        GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut free, &mut total, none)
    };
    (total, free)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_pages_and_heals() {
        let dir = std::env::temp_dir().join(format!("winlinux-quota-{}", std::process::id()));
        let files = dir.join("upper");
        std::fs::create_dir_all(&files).unwrap();
        assert!(Quota::open(&dir, files.clone()).unwrap().is_none());
        set(&dir, true, 10 * PAGE).unwrap();
        std::fs::write(files.join("1"), vec![0; 4097]).unwrap();
        let q = Quota::open(&dir, files.clone()).unwrap().unwrap();
        let again = Quota::open(&dir, files.clone()).unwrap().unwrap(); // another process
        let full = Some((10 * PAGE, 0));
        assert_eq!(q.space(), Some((10 * PAGE, 8 * PAGE)));
        assert_eq!(q.write(4097, 4097, 10), Ok(10)); // in its last page
        assert_eq!(again.write(4097, 8000, 100_000), Ok(10 * PAGE - 8000));
        assert_eq!((q.space(), again.space()), (full, full));
        // in the same second as the first count
        assert_eq!(q.write(10 * PAGE, 10 * PAGE, 1), Err(ENOSPC));
        assert_eq!(q.resize(0, 1), Err(ENOSPC));
        assert_eq!(q.resize(10 * PAGE, 9 * PAGE), Ok(()));
        assert_eq!(q.write(0, 0, PAGE), Ok(PAGE));
        assert_eq!(q.space(), full);
        // the write above never came: a second later the truth is found out
        q.cell(1).store(1, SeqCst);
        assert_eq!(q.write(0, 0, 9 * PAGE), Ok(8 * PAGE));
        clear(&dir);
        assert!(Quota::open(&dir, files).unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
        let (total, free) = disk_space(&std::env::temp_dir());
        assert!(free > 0 && free <= total);
    }
}
