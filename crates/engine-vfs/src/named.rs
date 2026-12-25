//! Named mutexes, events and sections in a directory of our own (a private namespace) in
//! place of the logon session's `Local\`. Containers can open that one only with the logon
//! session's SID in their token, and it also opens what every other program of the user has
//! there, down to their processes (PROCESS_TERMINATE).
//!
//! The functions stand in for the Win32 ones of the same name, which fail without the
//! session's directory even for other names. Processes outside the sandboxes must use them
//! for the same objects. Jobs stay in `Local\`: only outsiders open those.
use crate::sandbox::{active, descriptor, user_sid};
use std::io;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Memory as mem;
use windows_sys::Win32::System::Threading as thr;

#[repr(C)]
struct UnicodeString {
    len: u16,
    max: u16,
    buf: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    len: u32,
    root: HANDLE,
    name: *const UnicodeString,
    attributes: u32,
    sd: *const std::ffi::c_void,
    qos: *const std::ffi::c_void,
}

type Oa = *const ObjectAttributes;

#[repr(C)]
#[derive(Default)]
struct SectionBasic {
    base: usize,
    attributes: u32,
    size: i64,
}

/// Bytes of a section, rounded up to pages; None if it is none.
pub(crate) fn section_size(h: HANDLE) -> Option<u64> {
    let mut b = SectionBasic::default();
    // SAFETY: class 0 fills this struct; any handle may be asked.
    let r = unsafe { NtQuerySection(h, 0, &mut b, size_of::<SectionBasic>(), null_mut()) };
    // even an empty one has to count, or there may be any number of them
    (r >= 0).then(|| (b.size as u64).max(1).next_multiple_of(4096))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateDirectoryObject(h: *mut HANDLE, access: u32, oa: Oa) -> i32;
    fn NtCreateMutant(h: *mut HANDLE, access: u32, oa: Oa, owner: u8) -> i32;
    fn NtOpenMutant(h: *mut HANDLE, access: u32, oa: Oa) -> i32;
    fn NtCreateEvent(h: *mut HANDLE, access: u32, oa: Oa, kind: i32, set: u8) -> i32;
    fn NtOpenEvent(h: *mut HANDLE, access: u32, oa: Oa) -> i32;
    fn NtCreateSection(
        h: *mut HANDLE,
        access: u32,
        oa: Oa,
        size: *const i64,
        protect: u32,
        kind: u32,
        file: HANDLE,
    ) -> i32;
    fn NtOpenSection(h: *mut HANDLE, access: u32, oa: Oa) -> i32;
    fn NtQuerySection(
        h: HANDLE,
        class: i32,
        out: *mut SectionBasic,
        n: usize,
        ret: *mut usize,
    ) -> i32;
}

/// The directory. It lives as long as a process has it open: a container's supervisor does.
pub fn directory() -> io::Result<HANDLE> {
    static DIR: Mutex<usize> = Mutex::new(0);
    // locked while it is opened: a process can open a namespace only once
    let mut dir = DIR.lock().unwrap();
    if *dir == 0 {
        *dir = open_directory()? as usize;
    }
    Ok(*dir as HANDLE)
}

/// Are we under Wine? Only the engine's own tests are (`scripts/dev/cross.sh`).
pub fn wine() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    let ntdll = crate::sandbox::wide("ntdll.dll");
    // SAFETY: NUL-terminated names; ntdll is always loaded.
    unsafe {
        GetProcAddress(
            GetModuleHandleW(ntdll.as_ptr()),
            c"wine_get_version".as_ptr().cast(),
        )
    }
    .is_some()
}

/// Wine has no private namespaces: a plain directory there. It has no sandbox either.
fn plain_directory() -> io::Result<HANDLE> {
    const OBJ_OPENIF: u32 = 0x80;
    const DIRECTORY_ALL_ACCESS: u32 = 0xF000F;
    let path: Vec<u16> = r"\BaseNamedObjects\winlinux".encode_utf16().collect();
    let name = UnicodeString {
        len: path.len() as u16 * 2,
        max: path.len() as u16 * 2,
        buf: path.as_ptr(),
    };
    let oa = ObjectAttributes {
        len: size_of::<ObjectAttributes>() as u32,
        root: null_mut(),
        name: &name,
        attributes: OBJ_OPENIF,
        sd: null(),
        qos: null(),
    };
    let mut h = null_mut();
    // SAFETY: all of it outlives the call.
    match unsafe { NtCreateDirectoryObject(&mut h, DIRECTORY_ALL_ACCESS, &oa) } {
        0.. => Ok(h),
        e => Err(io::Error::other(format!("object directory: {e:#x}"))),
    }
}

fn open_directory() -> io::Result<HANDLE> {
    if !crate::sandbox::wanted() && wine() {
        return plain_directory();
    }
    let name = crate::sandbox::wide("winlinux");
    // Containers may make and open objects, not list or change the directory.
    let sddl = format!(
        "D:(A;;GA;;;{})(A;;0x6;;;{})S:(ML;;NW;;;LW)",
        user_sid(),
        crate::sandbox::ALL
    );
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor(&sddl)?,
        bInheritHandle: 0,
    };
    let sid = crate::sandbox::Sid::parse(user_sid())?;
    // SAFETY: NUL-terminated names and descriptors that outlive the calls; the boundary (the
    // user's own: others cannot make this directory first) is freed below.
    unsafe {
        let mut b = thr::CreateBoundaryDescriptorW(name.as_ptr(), 0);
        if b.is_null() || thr::AddSIDToBoundaryDescriptor(&mut b, sid.0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut r = Err(io::Error::other("no private namespace"));
        for _ in 0..100 {
            let mut h = null_mut();
            if !active() {
                h = thr::CreatePrivateNamespaceW(&sa, b, name.as_ptr());
            }
            if h.is_null() {
                h = thr::OpenPrivateNamespaceW(b, name.as_ptr());
            }
            if !h.is_null() {
                r = Ok(h);
                break;
            }
            // its last user has just closed it: make it again
            r = Err(io::Error::last_os_error());
            thr::Sleep(1);
        }
        thr::DeleteBoundaryDescriptor(b);
        r
    }
}

/// Calls `f` with the attributes for the object `name`, sets the last error as the Win32
/// functions do.
///
/// # Safety
/// `sa` is null or valid, `name` NUL-terminated.
unsafe fn with(
    sa: *const SECURITY_ATTRIBUTES,
    name: *const u16,
    open: bool,
    f: impl FnOnce(*mut HANDLE, Oa) -> i32,
) -> HANDLE {
    let root = match directory() {
        Ok(h) => h,
        Err(e) => {
            // SAFETY: plain call.
            unsafe { SetLastError(e.raw_os_error().unwrap_or(5) as u32) };
            return null_mut();
        }
    };
    // SAFETY: as promised by the caller; the locals outlive the call.
    unsafe {
        let n = (0..).take_while(|&i| *name.add(i) != 0).count();
        let mut s = std::slice::from_raw_parts(name, n);
        let local = crate::sandbox::wide("Local\\");
        s = s.strip_prefix(&local[..local.len() - 1]).unwrap_or(s);
        let bytes = (s.len() * 2) as u16;
        let us = UnicodeString {
            len: bytes,
            max: bytes,
            buf: s.as_ptr(),
        };
        const OBJ_INHERIT: u32 = 2;
        const OBJ_OPENIF: u32 = 0x80;
        let inherit = !sa.is_null() && (*sa).bInheritHandle != 0;
        let oa = ObjectAttributes {
            len: size_of::<ObjectAttributes>() as u32,
            root,
            name: &us,
            attributes: if inherit { OBJ_INHERIT } else { 0 } | if open { 0 } else { OBJ_OPENIF },
            sd: if sa.is_null() {
                null()
            } else {
                (*sa).lpSecurityDescriptor
            },
            qos: null(),
        };
        let mut h = null_mut();
        let st = f(&mut h, &oa);
        const STATUS_OBJECT_NAME_EXISTS: i32 = 0x4000_0000;
        SetLastError(match st {
            STATUS_OBJECT_NAME_EXISTS => ERROR_ALREADY_EXISTS,
            0.. => 0,
            _ => RtlNtStatusToDosError(st),
        });
        if st < 0 { null_mut() } else { h }
    }
}

/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn CreateMutexW(sa: *const SECURITY_ATTRIBUTES, owner: i32, name: *const u16) -> HANDLE {
    // SAFETY: as promised by the caller.
    unsafe {
        if name.is_null() {
            return thr::CreateMutexW(sa, owner, name);
        }
        with(sa, name, false, |h, oa| {
            NtCreateMutant(h, thr::MUTEX_ALL_ACCESS, oa, owner as u8)
        })
    }
}

/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn OpenMutexW(access: u32, _inherit: i32, name: *const u16) -> HANDLE {
    // SAFETY: as promised by the caller.
    unsafe { with(null(), name, true, |h, oa| NtOpenMutant(h, access, oa)) }
}

/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn CreateEventW(
    sa: *const SECURITY_ATTRIBUTES,
    manual: i32,
    set: i32,
    name: *const u16,
) -> HANDLE {
    // SAFETY: as promised by the caller.
    unsafe {
        if name.is_null() {
            return thr::CreateEventW(sa, manual, set, name);
        }
        let kind = (manual == 0) as i32; // NotificationEvent = 0
        with(sa, name, false, |h, oa| {
            NtCreateEvent(h, thr::EVENT_ALL_ACCESS, oa, kind, (set != 0) as u8)
        })
    }
}

/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn OpenEventW(access: u32, _inherit: i32, name: *const u16) -> HANDLE {
    // SAFETY: as promised by the caller.
    unsafe { with(null(), name, true, |h, oa| NtOpenEvent(h, access, oa)) }
}

/// Named sections of the page file only.
///
/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn CreateFileMappingW(
    file: HANDLE,
    sa: *const SECURITY_ATTRIBUTES,
    protect: u32,
    high: u32,
    low: u32,
    name: *const u16,
) -> HANDLE {
    // SAFETY: as promised by the caller.
    unsafe {
        if name.is_null() {
            return mem::CreateFileMappingW(file, sa, protect, high, low, name);
        }
        assert_eq!(file, INVALID_HANDLE_VALUE, "a named section of a file");
        let size = (high as i64) << 32 | low as i64;
        let kind = match protect & !0xffff {
            0 => mem::SEC_COMMIT,
            k => k,
        };
        with(sa, name, false, |h, oa| {
            let all = mem::SECTION_ALL_ACCESS;
            NtCreateSection(h, all, oa, &size, protect & 0xffff, kind, null_mut())
        })
    }
}

/// # Safety
/// As for the Win32 function.
#[allow(non_snake_case)]
pub unsafe fn OpenFileMappingW(access: u32, _inherit: i32, name: *const u16) -> HANDLE {
    const SECTION_MAP_EXECUTE: u32 = 8;
    let access = match access & mem::FILE_MAP_EXECUTE {
        0 => access,
        x => access & !x | SECTION_MAP_EXECUTE,
    };
    // SAFETY: as promised by the caller.
    unsafe { with(null(), name, true, |h, oa| NtOpenSection(h, access, oa)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opened_by_many_threads() {
        std::thread::scope(|s| {
            let t: Vec<_> = (0..16).map(|_| s.spawn(|| directory().is_ok())).collect();
            assert!(t.into_iter().all(|t| t.join().unwrap()));
        });
    }

    #[test]
    fn like_win32() {
        let name = |s: &str| crate::sandbox::wide(format!("Local\\{s}-{}", std::process::id()));
        // SAFETY: NUL-terminated names; the handles live until the test's end.
        unsafe {
            assert!(OpenEventW(thr::EVENT_MODIFY_STATE, 0, name("e").as_ptr()).is_null());
            assert_eq!(GetLastError(), ERROR_FILE_NOT_FOUND);
            let e = CreateEventW(null(), 1, 1, name("e").as_ptr());
            assert!(!e.is_null() && GetLastError() == 0);
            assert!(!CreateEventW(null(), 1, 0, name("e").as_ptr()).is_null());
            assert_eq!(GetLastError(), ERROR_ALREADY_EXISTS);
            assert_eq!(thr::WaitForSingleObject(e, 0), WAIT_OBJECT_0);
            assert_eq!(thr::WaitForSingleObject(e, 0), WAIT_OBJECT_0); // manual reset
            let auto = CreateEventW(null(), 0, 1, name("a").as_ptr());
            assert_eq!(thr::WaitForSingleObject(auto, 0), WAIT_OBJECT_0);
            assert_eq!(thr::WaitForSingleObject(auto, 0), WAIT_TIMEOUT);
            let m = CreateMutexW(null(), 1, name("m").as_ptr());
            assert!(ReleaseMutexOnce(m) && !ReleaseMutexOnce(m));
            assert!(!OpenMutexW(thr::MUTEX_ALL_ACCESS, 0, name("m").as_ptr()).is_null());
            assert!(CreateMutexW(null(), 0, name("e").as_ptr()).is_null()); // another type
            assert_eq!(GetLastError(), ERROR_INVALID_HANDLE);
            let (rw, no) = (mem::PAGE_READWRITE, INVALID_HANDLE_VALUE);
            let s = CreateFileMappingW(no, null(), rw, 0, 5000, name("s").as_ptr());
            assert_eq!((section_size(s), section_size(e)), (Some(8192), None));
            let v = mem::MapViewOfFile(s, mem::FILE_MAP_ALL_ACCESS, 0, 0, 0)
                .Value
                .cast::<u8>();
            *v.add(4999) = 7;
            let x = mem::FILE_MAP_READ | mem::FILE_MAP_EXECUTE;
            let wx = CreateFileMappingW(
                no,
                null(),
                mem::PAGE_EXECUTE_READWRITE,
                0,
                1,
                name("x").as_ptr(),
            );
            assert!(!wx.is_null());
            let x = mem::MapViewOfFile(OpenFileMappingW(x, 0, name("x").as_ptr()), x, 0, 0, 0);
            assert!(!x.Value.is_null());
            let s = OpenFileMappingW(mem::FILE_MAP_READ, 0, name("s").as_ptr());
            let r = mem::MapViewOfFile(s, mem::FILE_MAP_READ, 0, 0, 5000)
                .Value
                .cast::<u8>();
            assert_eq!(*r.add(4999), 7);
        }
    }

    #[allow(non_snake_case)]
    unsafe fn ReleaseMutexOnce(m: HANDLE) -> bool {
        // SAFETY: a valid handle.
        unsafe { thr::ReleaseMutex(m) != 0 }
    }
}
