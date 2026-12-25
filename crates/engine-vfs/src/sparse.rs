//! Files with holes (NTFS sparse files). A file becomes one only where that saves space:
//! `ftruncate` or a write far beyond its end, `fallocate(PUNCH_HOLE)`. All others stay as
//! they are, and where the file system has no such files (exFAT, network) everything does.
//!
//! What a program writes into a hole through a mapping is allocated only when Windows writes the
//! page to the file, and until then no call tells of it. A program that asks for holes would lose
//! that data (`cp`, `tar`), so a sparse file that was mapped for writing carries a mark
//! (`UNSURE`, set by engine-cpu, section.rs) and counts as all data from then on.
use std::fs::{File, Metadata};
use std::io;
use std::ops::Range;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::*;

/// NTFS leaves out space in units of 16 clusters: a smaller gap saves nothing.
pub const UNIT: u64 = 64 << 10;

/// The mark. Files take this attribute from their directory, so `set` clears it.
const UNSURE: u32 = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

pub fn is_sparse(m: &Metadata) -> bool {
    m.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE != 0
}

/// A control code of the file system; the bytes it gave, and whether there are more.
fn control<I, O>(f: &File, code: u32, input: &[I], out: &mut [O]) -> io::Result<(usize, bool)> {
    let mut n = 0;
    // SAFETY: an open handle that is not overlapped; both buffers are valid for the sizes
    // given with them, and callers only use plain structures of integers.
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle() as _,
            code,
            input.as_ptr().cast(),
            size_of_val(input) as u32,
            out.as_mut_ptr().cast(),
            size_of_val(out) as u32,
            &mut n,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok((n as usize, false));
    }
    match io::Error::last_os_error() {
        e if e.raw_os_error() == Some(ERROR_MORE_DATA as i32) => Ok((n as usize, true)),
        e => Err(e),
    }
}

/// Makes `f` (open for writing) a sparse file. An error: it stays what it was.
pub fn set(f: &File) -> io::Result<()> {
    let m = f.metadata()?;
    if is_sparse(&m) {
        return Ok(());
    }
    if m.file_attributes() & UNSURE != 0 {
        let b = FILE_BASIC_INFO {
            FileAttributes: match m.file_attributes() & !UNSURE {
                0 => FILE_ATTRIBUTE_NORMAL, // 0 would change nothing
                a => a,
            },
            ..Default::default() // times of 0 stay
        };
        // SAFETY: an open handle and the structure that the class names.
        unsafe {
            let size = size_of_val(&b) as u32;
            SetFileInformationByHandle(
                f.as_raw_handle() as _,
                FileBasicInfo,
                (&raw const b).cast(),
                size,
            )
        };
    }
    control::<u8, u8>(f, FSCTL_SET_SPARSE, &[], &mut []).map(drop)
}

/// An empty file that is to get space for what is added to it: no longer sparse.
pub fn clear_empty(f: &File) -> io::Result<()> {
    let m = f.metadata()?;
    if !is_sparse(&m) || m.len() != 0 {
        return Ok(());
    }
    let no = FILE_SET_SPARSE_BUFFER { SetSparse: false };
    control::<_, u8>(f, FSCTL_SET_SPARSE, &[no], &mut []).map(drop)
}

/// Makes the bytes [from, to) zeros; whole units of a sparse file give their space back. The
/// size stays.
pub fn zero(f: &File, from: u64, to: u64) -> io::Result<()> {
    let r = FILE_ZERO_DATA_INFORMATION {
        FileOffset: from as i64,
        BeyondFinalZero: to as i64,
    };
    control::<_, u8>(f, FSCTL_SET_ZERO_DATA, &[r], &mut []).map(drop)
}

/// The first parts of [from, to) that may hold something else than zeros, in order; are there
/// more?
fn ranges(f: &File, from: u64, to: u64) -> io::Result<(Vec<Range<u64>>, bool)> {
    let part = |from: u64, len: u64| FILE_ALLOCATED_RANGE_BUFFER {
        FileOffset: from as i64,
        Length: len as i64,
    };
    let mut out = [part(0, 0); 256];
    let asked = [part(from, to.saturating_sub(from))];
    let (n, more) = control(f, FSCTL_QUERY_ALLOCATED_RANGES, &asked, &mut out)?;
    let found = out[..n / size_of_val(&out[0])].iter().map(|r| {
        let start = r.FileOffset as u64;
        start.max(from)..(start + r.Length as u64).min(to)
    });
    Ok((found.filter(|r| !r.is_empty()).collect(), more))
}

/// How many bytes of [from, to) take no space on the disk.
pub fn holes_in(f: &File, from: u64, to: u64) -> u64 {
    let Ok((found, more)) = ranges(f, from, to) else {
        return 0;
    };
    let mut data: u64 = found.iter().map(|r| r.end - r.start).sum();
    if more {
        // very many parts: what the file system has counted
        let mut i = FILE_STANDARD_INFO::default();
        // SAFETY: an open handle and the structure that the class names.
        unsafe {
            let size = size_of_val(&i) as u32;
            GetFileInformationByHandleEx(
                f.as_raw_handle() as _,
                FileStandardInfo,
                (&raw mut i).cast(),
                size,
            )
        };
        data = data.max(i.AllocationSize as u64);
    }
    to.saturating_sub(from).saturating_sub(data)
}

/// The bytes of a file that take no space, for st_blocks. `open` is only called for a sparse one.
pub fn holes(m: &Metadata, open: impl FnOnce() -> io::Result<File>) -> u64 {
    if !is_sparse(m) || m.len() == 0 {
        return 0;
    }
    let n = open().map_or(0, |f| holes_in(&f, 0, m.len()));
    match m.file_attributes() & UNSURE {
        0 => n,
        _ => n.min(m.len() - 1), // `tar` reads nothing of a file without blocks
    }
}

/// lseek(SEEK_DATA), or with `hole` SEEK_HOLE: the next data or hole from `at` on, None = there
/// is none before the end.
pub fn seek(f: &File, at: u64, hole: bool) -> io::Result<Option<u64>> {
    let m = f.metadata()?;
    let size = m.len();
    if at >= size {
        return Ok(None);
    }
    let all_data = Some(if hole { size } else { at });
    if !is_sparse(&m) || m.file_attributes() & UNSURE != 0 {
        return Ok(all_data);
    }
    let found = next(at, size, hole, |at| ranges(f, at, size).map(|r| r.0));
    Ok(found.unwrap_or(all_data))
}

/// `seek` in a file of `size` bytes whose first parts with data from an offset on are `ranges`.
fn next(
    mut at: u64,
    size: u64,
    hole: bool,
    mut ranges: impl FnMut(u64) -> io::Result<Vec<Range<u64>>>,
) -> io::Result<Option<u64>> {
    loop {
        let found = ranges(at)?;
        if found.is_empty() {
            return Ok(hole.then_some(at));
        }
        for r in found {
            if !hole {
                return Ok(Some(r.start));
            }
            if r.start > at {
                return Ok(Some(at));
            }
            at = r.end; // the next part may begin right here
            if at >= size {
                return Ok(Some(size));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::FileExt;

    #[test]
    fn next_data_or_hole() {
        // two parts side by side, as a fragmented file may have them; asked for one or two at a time
        let parts = [10..20, 20..30, 50..60, 90..100];
        for many in [1, 2, 9] {
            let ask = |at, size, hole| {
                let r = |at: u64| {
                    let r = parts.iter().filter(|r| r.end > at && r.start < size);
                    Ok(r.map(|r| r.start.max(at)..r.end.min(size))
                        .take(many)
                        .collect())
                };
                next(at, size, hole, r).unwrap()
            };
            let data = [0, 10, 25, 30, 95].map(|at| ask(at, 100, false));
            assert_eq!(data, [10, 10, 25, 50, 95].map(Some));
            let holes = [0, 10, 25, 30, 55, 95].map(|at| ask(at, 100, true));
            assert_eq!(holes, [0, 30, 30, 30, 60, 100].map(Some));
            // a hole at the end
            assert_eq!((ask(70, 80, false), ask(70, 80, true)), (None, Some(70)));
        }
    }

    /// Not under Wine, which has no sparse files.
    #[test]
    fn holes_take_no_space() {
        let p = std::env::temp_dir().join(format!("winlinux-sparse-{}", std::process::id()));
        let mut o = File::options();
        let o = o.read(true).write(true).create(true).truncate(true);
        let f = o.open(&p).unwrap();
        f.seek_write(&[1; 4096], 0).unwrap();
        let space = |f: &File| {
            let m = f.metadata().unwrap();
            m.len() - holes(&m, || f.try_clone())
        };
        assert_eq!((space(&f), seek(&f, 0, true).unwrap()), (4096, Some(4096)));
        set(&f).unwrap();
        assert!(is_sparse(&f.metadata().unwrap()));
        f.set_len(1 << 40).unwrap();
        let last = (1 << 40) - 4096;
        f.seek_write(&[2; 4096], last).unwrap();
        assert!((8192..=2 * UNIT).contains(&space(&f)), "{}", space(&f));
        let hole = seek(&f, 0, true).unwrap().unwrap();
        assert!((4096..=UNIT).contains(&hole), "{hole}");
        let data = seek(&f, hole, false).unwrap().unwrap();
        assert!((last + 4096 - UNIT..=last).contains(&data), "{data}");
        assert_eq!(seek(&f, last, true).unwrap(), Some(1 << 40));
        assert_eq!(seek(&f, 1 << 40, true).unwrap(), None);
        zero(&f, 0, 1 << 40).unwrap();
        assert_eq!((space(&f), seek(&f, 0, false).unwrap()), (0, None));
        assert_eq!(f.metadata().unwrap().len(), 1 << 40);
        clear_empty(&f).unwrap();
        assert!(is_sparse(&f.metadata().unwrap()), "it has a size");
        f.set_len(0).unwrap();
        clear_empty(&f).unwrap();
        assert!(!is_sparse(&f.metadata().unwrap()));
        drop(f);
        std::fs::remove_file(p).unwrap();
    }
}
