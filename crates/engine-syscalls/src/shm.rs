//! Section objects behind MAP_SHARED mappings (see engine_cpu::mem::map_shared).
use crate::R;
use engine_abi::errno::*;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;

use engine_cpu::prepared::Shelf;
use engine_vfs::{named, sandbox};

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

/// Patched code for the other processes of this container (engine-cpu, prepared.rs).
pub const SHELF: Shelf = Shelf {
    open: |key| {
        let access = FILE_MAP_READ | FILE_MAP_EXECUTE;
        // SAFETY: NUL-terminated name.
        let h = unsafe { named::OpenFileMappingW(access, 0, shelf_name(key).as_ptr()) };
        (!h.is_null()).then_some(h as usize)
    },
    make: |key, size| {
        let (none, high, low) = (INVALID_HANDLE_VALUE, (size >> 32) as u32, size as u32);
        // SAFETY: NUL-terminated name, valid attributes; a handle of our own.
        unsafe {
            let (sa, name) = (sandbox::private(), shelf_name(key));
            let rwx = PAGE_EXECUTE_READWRITE;
            let h = named::CreateFileMappingW(none, sa, rwx, high, low, name.as_ptr());
            if !h.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                return None;
            }
            (!h.is_null()).then_some(h as usize)
        }
    },
    keep: |h| {
        let _ = engine_vfs::broker::keep(h as _);
    },
};

fn shelf_name(key: &str) -> Vec<u16> {
    let cid = sandbox::cid().unwrap_or_default();
    sandbox::wide(format!("winlinux-code-{cid}-{key}"))
}
