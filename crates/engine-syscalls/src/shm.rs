//! Section objects behind MAP_SHARED mappings (see engine_cpu::mem::map_shared).
use crate::R;
use engine_abi::errno::*;
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Memory::*;

pub const ACCESS_ALL: u32 = FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE;

/// Pagefile-backed section of `size` bytes (MAP_SHARED|MAP_ANONYMOUS, /dev/zero).
pub fn anon_section(size: u64) -> R<usize> {
    // SAFETY: creating an unnamed pagefile-backed section.
    let h = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_EXECUTE_READWRITE,
            (size >> 32) as u32,
            size as u32,
            std::ptr::null(),
        )
    };
    if h.is_null() {
        return Err(ENOMEM);
    }
    Ok(h as usize)
}

/// Section over a host file (its current size). Returns (section, FILE_MAP_* access).
pub fn file_section(file: &std::fs::File, writable: bool) -> R<(usize, u32)> {
    let (page, access) = if writable {
        (PAGE_READWRITE, FILE_MAP_READ | FILE_MAP_WRITE)
    } else {
        (PAGE_READONLY, FILE_MAP_READ)
    };
    // SAFETY: section over a file handle we hold open; size 0 = whole file.
    let h = unsafe {
        CreateFileMappingW(
            file.as_raw_handle() as _,
            std::ptr::null(),
            page,
            0,
            0,
            std::ptr::null(),
        )
    };
    if h.is_null() {
        return Err(EACCES);
    }
    Ok((h as usize, access))
}
