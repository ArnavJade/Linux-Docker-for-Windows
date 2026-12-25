//! Process groups and sessions.
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;

pub(crate) fn sys_setpgid(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    // setpgid(pid, pgid): self or a child, not a session leader.
    let pid = if a[0] == 0 { p.pid } else { a[0] as u32 };
    let pgid = if a[1] == 0 { pid } else { a[1] as u32 };
    if (a[1] as i32) < 0 {
        return Err(EINVAL);
    }
    let t = crate::proctab::get(pid).ok_or(ESRCH)?;
    let (_, my_sid) = crate::proctab::my_ids(p);
    if pid != p.pid && t.ppid != p.pid {
        return Err(ESRCH);
    }
    if pid != p.pid && t.state & crate::proctab::EXECED != 0 {
        return Err(EACCES);
    }
    if t.sid == pid || t.sid != my_sid {
        return Err(EPERM);
    }
    if pgid != pid
        && !crate::proctab::list()
            .iter()
            .any(|i| i.pgid == pgid && i.sid == my_sid)
    {
        return Err(EPERM);
    }
    crate::proctab::set_pgid(pid, pgid);
    ok(0)
}

pub(crate) fn sys_setsid(p: &Arc<Process>) -> R<Flow> {
    // setsid: EPERM for a group leader
    if crate::proctab::my_ids(p).0 == p.pid {
        return Err(EPERM);
    }
    crate::proctab::set_sid(p);
    ok(p.pid)
}

/// getpgid (121), getsid (124)
pub(crate) fn sys_getpgid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    // getpgid / getsid
    let i = if a[0] == 0 || a[0] as u32 == p.pid {
        crate::proctab::my_ids(p)
    } else {
        crate::proctab::get(a[0] as u32)
            .map(|i| (i.pgid, i.sid))
            .ok_or(ESRCH)?
    };
    ok(if nr == 121 { i.0 } else { i.1 })
}
