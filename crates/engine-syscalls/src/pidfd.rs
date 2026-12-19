//! pidfd (B7): a file naming a process, readable (POLLIN) once it exited.
use crate::pipe::Handle;
use crate::{Process, R};
use engine_abi::errno::*;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};

pub struct PidFd {
    pub pid: u32,
    /// Process handle (SYNCHRONIZE at least); null = could not be obtained (after fork
    /// of a dead target), which reads as exited.
    pub h: Handle,
}

impl PidFd {
    pub fn open(p: &Process, pid: u32) -> R<PidFd> {
        let mut h = std::ptr::null_mut();
        if let Some(ch) = p.children.get(pid) {
            // A child (even a zombie): duplicate the table's handle, so the fd stays valid.
            // SAFETY: duplicating a live handle owned by the child table into ourselves.
            unsafe {
                let me = GetCurrentProcess();
                DuplicateHandle(me, ch.h.0, me, &mut h, 0, 0, DUPLICATE_SAME_ACCESS);
            }
        } else if let Some(i) = crate::proctab::get(pid) {
            // SAFETY: plain OpenProcess on a winpid from the process table.
            h = unsafe {
                OpenProcess(0x0010_0000 | PROCESS_QUERY_LIMITED_INFORMATION, 0, i.winpid)
            };
        }
        if h.is_null() {
            return Err(ESRCH);
        }
        Ok(PidFd { pid, h: Handle(h) })
    }

    pub fn exited(&self) -> bool {
        // SAFETY: the handle is owned by `self` (or null, which waits fail on).
        self.h.0.is_null() || unsafe { WaitForSingleObject(self.h.0, 0) } == WAIT_OBJECT_0
    }
}
