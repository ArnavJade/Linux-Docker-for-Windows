//! A container's job object, by name: the supervisor (or init without one) makes and holds
//! it, `winlinux-dockerd` freezes it.
use crate::sandbox::{Owned, wide};
use std::io;
use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError};
use windows_sys::Win32::System::JobObjects::OpenJobObjectW;

const JOB_OBJECT_SET_ATTRIBUTES: u32 = 2; // not in windows-sys
const FREEZE_INFORMATION: i32 = 18; // JobObjectFreezeInformation, not documented

#[repr(C)]
#[derive(Default)]
struct Freeze {
    /// 1: `freeze` is what to do
    flags: u32,
    freeze: u8,
    swap: u8,
    reserved: [u8; 2],
    wake_filter: [u32; 2],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationJobObject(job: HANDLE, class: i32, info: *const Freeze, len: u32) -> i32;
}

pub fn name(id: &str) -> Vec<u16> {
    wide(format!(r"Local\winlinux-job-{id}"))
}

/// Stops or resumes every process of the running container `id`, also those that join
/// while it is frozen. A frozen process can still be terminated.
pub fn freeze(id: &str, on: bool) -> io::Result<()> {
    // SAFETY: a NUL-terminated name; the handle is owned.
    let job = unsafe { OpenJobObjectW(JOB_OBJECT_SET_ATTRIBUTES, 0, name(id).as_ptr()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = Owned(job);
    let info = Freeze {
        flags: 1,
        freeze: on.into(),
        ..Freeze::default()
    };
    // SAFETY: a job handle we own, and the structure of this class with its size.
    let status = unsafe {
        NtSetInformationJobObject(job.0, FREEZE_INFORMATION, &info, size_of::<Freeze>() as u32)
    };
    if status < 0 {
        // SAFETY: plain call.
        let e = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(e as i32));
    }
    Ok(())
}
