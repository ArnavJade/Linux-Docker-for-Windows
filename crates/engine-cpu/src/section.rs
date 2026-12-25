//! Section views at any 4 KiB address and file offset, and the placeholders that make
//! that possible (`mem.rs` decides where; here are the Windows calls).
//!
//! A reservation is made as a placeholder and turned into plain reserved memory at once.
//! That keeps private memory as cheap as before, but any 4 KiB range of it can later be
//! given back to a placeholder of its own (`punch`), and a view may replace a placeholder
//! without the usual 64 KiB alignment.
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Memory::*;

const ME: HANDLE = -1isize as HANDLE;
const MEM_COALESCE_PLACEHOLDERS: u32 = 1;

/// What a shared mapping shows: a pagefile section or a file.
#[derive(Debug)]
pub struct Object {
    /// Section handle, or the file's handle: sections of files are made for each view, so
    /// that they have the file's size of that moment and do not block `ftruncate` longer
    /// than the views. Owned.
    pub handle: usize,
    /// Inode number of the file, 0 = a pagefile section.
    pub ino: u64,
    /// Tells pagefile sections apart, in every process that has them (`new_id`).
    pub id: u64,
    /// Bytes of the pagefile section.
    pub size: u64,
    pub write: bool,
    pub exec: bool,
    /// A file that never changes, for private mappings: they show it where nothing was
    /// written yet (`GuestMemory::map_image`).
    pub image: bool,
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.handle as _) };
    }
}

impl Object {
    /// An open file, mapped for writing if `write` (the handle must allow it). `exec` as
    /// for `with_exec`.
    pub fn file(f: &File, write: bool, exec: bool) -> Option<Arc<Object>> {
        let (from, mut h) = (f.as_raw_handle() as HANDLE, std::ptr::null_mut());
        // SAFETY: a second handle of an open file.
        unsafe { DuplicateHandle(ME, from, ME, &mut h, 0, 0, DUPLICATE_SAME_ACCESS) };
        let o = (!h.is_null()).then(|| Object {
            handle: h as usize,
            ino: file_id(f),
            id: 0,
            size: 0,
            write,
            exec: false,
            image: false,
        })?;
        if exec {
            o.with_exec()
        } else {
            Some(Arc::new(o))
        }
    }

    /// The same file for mappings that can be executed; None if Windows refuses that.
    /// Only when the guest asks: virus scanners look at every such open (10 ms and more).
    pub fn with_exec(&self) -> Option<Arc<Object>> {
        let write = if self.write { GENERIC_WRITE } else { 0 };
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let access = GENERIC_READ | GENERIC_EXECUTE | write;
        // SAFETY: opens our own file again with other rights.
        let h = unsafe { ReOpenFile(self.handle as _, access, share, 0) };
        (h != INVALID_HANDLE_VALUE).then(|| {
            Arc::new(Object {
                handle: h as usize,
                exec: true,
                ..*self
            })
        })
    }

    /// The program or library `f`, which nobody may ever write to.
    pub fn image(f: &File) -> Option<Arc<Object>> {
        let mut o = Self::file(f, false, true)?;
        Arc::get_mut(&mut o)?.image = true;
        Some(o)
    }

    /// The same for mappings that are only read (`with_exec` says what this saves).
    pub fn image_data(f: &File) -> Option<Arc<Object>> {
        let mut o = Self::file(f, false, false)?;
        Arc::get_mut(&mut o)?.image = true;
        Some(o)
    }

    /// Bytes behind the mapping now; an access to a page beyond them is SIGBUS.
    pub fn len(&self) -> u64 {
        if self.ino == 0 {
            return self.size;
        }
        let mut n = 0;
        // SAFETY: our own file handle and a local out-pointer.
        unsafe { GetFileSizeEx(self.handle as _, &mut n) };
        n as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Does it allow `prot`? (EACCES of mmap and mprotect.)
    pub fn allows(&self, prot: u32) -> bool {
        (self.write || prot & PROT_WRITE == 0) && (self.exec || prot & PROT_EXEC == 0)
    }

    fn protection(&self) -> u32 {
        match (self.write, self.exec) {
            (_, true) if self.image => PAGE_EXECUTE_WRITECOPY, // debuggers write to code
            _ if self.image => PAGE_WRITECOPY,
            (true, true) => PAGE_EXECUTE_READWRITE,
            (true, false) => PAGE_READWRITE,
            (false, true) => PAGE_EXECUTE_READ,
            (false, false) => PAGE_READONLY,
        }
    }

    /// msync(MS_SYNC): what `FlushViewOfFile` gave to the file system goes to the disk.
    pub fn flush(&self) {
        if self.ino != 0 && self.write {
            // SAFETY: our own file handle.
            unsafe { FlushFileBuffers(self.handle as _) };
        }
    }
}

/// All bytes of a file of an image, read-only and outside the guest's memory.
pub struct Bytes {
    at: *const u8,
    len: usize,
}

impl Bytes {
    pub fn of(f: &File) -> Option<Bytes> {
        let len = f.metadata().ok()?.len() as usize;
        // SAFETY: a section and a view of our own open file, which never changes; the view
        // keeps the section alive.
        let at = unsafe {
            let s = CreateFileMappingW(
                f.as_raw_handle() as _,
                std::ptr::null(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            );
            let v = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
            CloseHandle(s);
            v.Value as *const u8
        };
        (!at.is_null()).then_some(Bytes { at, len })
    }
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: the view made in `of` has `len` bytes and lives as long as this.
        unsafe { std::slice::from_raw_parts(self.at, self.len) }
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        // SAFETY: our own view.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.at as _,
            })
        };
    }
}

/// `Object::id` of a new pagefile section.
pub fn new_id() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(std::process::id())
}

/// `Object::ino` of an open file.
pub fn file_id(f: &File) -> u64 {
    // SAFETY: an open file and a local struct of plain integers.
    let i = unsafe {
        let mut i: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        GetFileInformationByHandle(f.as_raw_handle() as _, &mut i);
        i
    };
    (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64
}

/// The sparse file `f` is, or was, mapped for writing. What is written into a hole of it through
/// memory takes space only later, and may not count as a hole until then: engine-vfs, sparse.rs
/// knows the attribute as `UNSURE`. It stays, since a page can be written to the file long after
/// the process that changed it has ended.
pub fn tell_mapped(f: &File) {
    mark(f.as_raw_handle() as usize)
}

fn mark(f: usize) {
    const MARK: u32 = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    let mut b = FILE_BASIC_INFO::default();
    let size = size_of_val(&b) as u32;
    // SAFETY: an open handle of ours, and the structure that the class names.
    unsafe {
        if GetFileInformationByHandleEx(f as _, FileBasicInfo, (&raw mut b).cast(), size) == 0
            || b.FileAttributes & (FILE_ATTRIBUTE_SPARSE_FILE | MARK) != FILE_ATTRIBUTE_SPARSE_FILE
        {
            return;
        }
        b = FILE_BASIC_INFO {
            FileAttributes: b.FileAttributes | MARK,
            ..Default::default() // times of 0 stay
        };
        SetFileInformationByHandle(f as _, FileBasicInfo, (&raw const b).cast(), size);
    }
}

/// A piece of the address space that shows `obj` from `offset` on. All of it is ours; the
/// part from `mapped` on is a placeholder without a view (beyond the end of the file).
#[derive(Clone, Debug)]
pub struct View {
    pub size: u64,
    pub offset: u64,
    pub obj: Arc<Object>,
    pub mapped: u64,
}

impl View {
    /// Maps the view into the placeholder [base, base + size). Pages beyond the end of the
    /// object stay out (`mapped`); that alone is no error.
    pub(crate) fn map(&mut self, base: u64) -> Result<(), i32> {
        self.mapped = 0;
        let o = &*self.obj;
        let bytes = o.len().saturating_sub(self.offset).min(self.size);
        if bytes == 0 {
            return Ok(());
        }
        let prot = o.protection();
        let section = if o.ino == 0 {
            o.handle
        } else {
            if o.write {
                mark(o.handle);
            }
            // SAFETY: a section over our own file handle; size 0 = the whole file.
            let s = unsafe {
                CreateFileMappingW(
                    o.handle as _,
                    std::ptr::null(),
                    prot,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if s.is_null() {
                return Err(EACCES);
            }
            s as usize
        };
        // A file may be shorter than its mapping (LMDB, bolt map far beyond the end, then grow
        // it): `fault_in` maps the view again when that happened. Not an extendable view
        // (MEM_RESERVE): Windows lets a program read and write behind the end of a small file there.
        let valid = (bytes + 0xfff) & !0xfff;
        // SAFETY: [base, base + size) is a placeholder of ours, and the section is open; a
        // view replaces the placeholder exactly, or fails and leaves it.
        let ok = unsafe {
            (valid == self.size || split(base, base + valid))
                && !MapViewOfFile3(
                    section as _,
                    ME,
                    base as _,
                    self.offset,
                    // exact bytes: a view may not exceed a section that ends mid-page
                    bytes as usize,
                    MEM_REPLACE_PLACEHOLDER,
                    // commit is charged for each page that may be written
                    match o.image {
                        true if o.exec => PAGE_EXECUTE_READ,
                        true => PAGE_READONLY,
                        false => prot,
                    },
                    std::ptr::null_mut(),
                    0,
                )
                .Value
                .is_null()
        };
        if o.ino != 0 {
            // SAFETY: the section made above; the view keeps it alive.
            unsafe { CloseHandle(section as _) };
        }
        if !ok {
            if valid != self.size {
                join(base, base + self.size);
            }
            return Err(ENOMEM);
        }
        self.mapped = valid;
        Ok(())
    }

    /// Back to one placeholder. The data stays in the section or file.
    pub(crate) fn unmap(&mut self, base: u64) {
        if self.mapped > 0 {
            let v = MEMORY_MAPPED_VIEW_ADDRESS { Value: base as _ };
            // SAFETY: our own view; pages in use by other threads fault and are found again
            // by `GuestMemory::fault_in`.
            unsafe { UnmapViewOfFile2(ME, v, MEM_PRESERVE_PLACEHOLDER) };
            if self.mapped < self.size {
                join(base, base + self.size);
            }
            self.mapped = 0;
        }
    }
}

/// Reserves `len` bytes at `lo` (0 = anywhere) as plain reserved memory that can be
/// punched; None = taken.
pub(crate) fn reserve(lo: u64, len: u64) -> Option<u64> {
    // SAFETY: address space at a fixed or free address; fails cleanly if taken.
    let p = unsafe {
        VirtualAlloc2(
            ME,
            lo as _,
            len as usize,
            MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
            PAGE_NOACCESS,
            std::ptr::null_mut(),
            0,
        )
    } as u64;
    (p != 0 && plain(p, p + len)).then_some(p)
}

/// Turns the placeholder [lo, hi) into plain reserved memory.
pub(crate) fn plain(lo: u64, hi: u64) -> bool {
    // SAFETY: replaces a placeholder of ours, or fails if it is none.
    !unsafe {
        VirtualAlloc2(
            ME,
            lo as _,
            (hi - lo) as usize,
            MEM_RESERVE | MEM_REPLACE_PLACEHOLDER,
            PAGE_NOACCESS,
            std::ptr::null_mut(),
            0,
        )
    }
    .is_null()
}

/// Makes [lo, hi), part of one plain reservation or of one placeholder, a placeholder of
/// its own. Its pages are gone; the memory around it is not touched.
pub(crate) fn split(lo: u64, hi: u64) -> bool {
    // SAFETY: the caller owns the range and nothing uses it any more.
    unsafe {
        VirtualFree(
            lo as _,
            (hi - lo) as usize,
            MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER,
        ) != 0
    }
}

/// Joins the placeholders that make up [lo, hi).
pub(crate) fn join(lo: u64, hi: u64) -> bool {
    // SAFETY: placeholders of ours; fails if something else is between them.
    unsafe {
        VirtualFree(
            lo as _,
            (hi - lo) as usize,
            MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS,
        ) != 0
    }
}
