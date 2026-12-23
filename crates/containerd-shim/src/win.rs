//! The Windows calls the shim needs.
use std::io;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::*;

/// Puts this process, and so every container it starts, in a kill-on-close job: containerd
/// takes a container whose shim died for dead.
pub fn contain_children() -> io::Result<()> {
    // SAFETY: plain calls on a job created here; its handle is leaked on purpose, so the
    // job closes when this process ends.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if job.is_null()
            || SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as _,
                size_of_val(&info) as u32,
            ) == 0
            || AssignProcessToJobObject(job, GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Keeps our standard handles from the processes we start.
pub fn keep_std_handles() {
    for n in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: our own standard handles; a missing one only makes the call fail.
        unsafe { SetHandleInformation(GetStdHandle(n), HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Ends process `pid`, which the caller knows to be one it started and has not closed yet.
pub fn kill(pid: u32, code: u32) {
    // SAFETY: plain Win32 calls; the handle is closed here.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            TerminateProcess(h, code);
            CloseHandle(h);
        }
    }
}

/// The processes that `parent` started.
pub fn children(parent: u32) -> Vec<u32> {
    let mut out = Vec::new();
    // SAFETY: a snapshot handle we own, and an entry with its size set, as the API asks.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(h, &mut e);
        while more != 0 {
            if e.th32ParentProcessID == parent {
                out.push(e.th32ProcessID);
            }
            more = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
    }
    out
}
