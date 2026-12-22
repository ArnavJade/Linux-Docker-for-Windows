//! Section objects behind MAP_SHARED mappings (see engine_cpu::mem::map_shared).
use crate::R;
use engine_abi::errno::*;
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
