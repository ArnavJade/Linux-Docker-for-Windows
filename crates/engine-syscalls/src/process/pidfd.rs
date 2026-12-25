//! pidfd (B7): a file naming a process, readable (POLLIN) once it exited.
use crate::pipe::Handle;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{O_NONBLOCK, O_RDWR};
use engine_vfs::peer;
use std::sync::Arc;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject};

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
            let it = peer::open(i.winpid, peer::LOOK | peer::WAIT);
            h = it.map_or(h, |it| it.into_raw());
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

pub(crate) fn sys_pidfd_open(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    // pidfd_open(pid, flags): PIDFD_NONBLOCK == O_NONBLOCK
    if a[1] & !(O_NONBLOCK as u64) != 0 || a[0] as i32 <= 0 {
        return Err(EINVAL);
    }
    let pf = crate::pidfd::PidFd::open(p, a[0] as u32)?;
    let f = OpenFile::new(FileKind::PidFd(pf), O_RDWR | (a[1] as u32 & O_NONBLOCK));
    ok(p.fds.lock().unwrap().insert(f, true)? as u64)
}

/// pidfd_getfd: the same open file description, as SCM_RIGHTS passes it
pub(crate) fn sys_pidfd_getfd(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let f = p.fd(a[0])?;
    let FileKind::PidFd(q) = &f.kind else {
        return Err(EBADF);
    };
    if a[2] != 0 {
        return Err(EINVAL);
    }
    if q.exited() {
        return Err(ESRCH);
    }
    let other = if q.pid == p.pid { 0 } else { q.pid };
    let file = p.link_file((other, a[1] as i32)).map_err(|e| match e {
        EACCES => EPERM,
        e => e,
    })?;
    ok(p.fds.lock().unwrap().insert(file, true)?)
}
