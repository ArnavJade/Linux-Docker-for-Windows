//! wait4 and waitid.
use crate::guest::{write, write_val};
use crate::sys::ok;
use crate::vfs::FileKind;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;

pub(crate) fn sys_wait4(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // WNOHANG|WUNTRACED|WCONTINUED|__WNOTHREAD|__WALL|__WCLONE
    if a[2] as u32 & !0xe000_000b != 0 {
        return Err(EINVAL);
    }
    use crate::fork::Sel;
    let sel = match a[0] as i32 {
        i32::MIN => return Err(ESRCH),
        -1 => Sel::Any,
        0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
        n if n < 0 => Sel::Pgrp(n.unsigned_abs()),
        n => Sel::Pid(n as u32),
    };
    // the __W* options are the sign bit and its neighbours of an int
    let opts = a[2] as u32 as u64 & !1;
    let (pid, status) = crate::fork::wait(p, sel, a[2] & 1 != 0, false, true, opts)?;
    if a[1] != 0 && pid != 0 {
        write_val(m, a[1], &status)?;
    }
    if a[3] != 0 {
        let ru = if pid != 0 {
            crate::rusage::last_reaped()
        } else {
            [0; 18]
        };
        write_val(m, a[3], &ru)?;
    }
    ok(pid)
}

pub(crate) fn sys_waitid(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // waitid(idtype, id, infop, options); options: WNOHANG|WSTOPPED|WEXITED|
    // WCONTINUED|WNOWAIT|__W*; at least one of WEXITED|WSTOPPED|WCONTINUED.
    let o = a[3] as u32 as u64;
    if o & !0xe100_000f != 0 || o & 0xe == 0 {
        return Err(EINVAL);
    }
    use crate::fork::Sel;
    let id = a[1] as i32;
    let sel = match a[0] {
        0 => Sel::Any,
        1 if id > 0 => Sel::Pid(id as u32),
        2 if id == 0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
        2 if id > 0 => Sel::Pgrp(id as u32),
        3 => match &p.fd(a[1])?.kind {
            FileKind::PidFd(pf) => Sel::Pid(pf.pid),
            _ => return Err(EBADF),
        },
        _ => return Err(EINVAL),
    };
    // A nonblocking pidfd never blocks: EAGAIN (Linux 5.4+) unless WNOHANG was given.
    let pidfd_nb = a[0] == 3 && p.fd(a[1])?.nonblock();
    let (cpid, status) = crate::fork::wait(
        p,
        sel,
        o & 1 != 0 || pidfd_nb,
        o & 0x100_0000 != 0,
        o & 4 != 0,
        o & 0xe000_000a,
    )?;
    if cpid == 0 && pidfd_nb && o & 1 == 0 {
        return Err(EAGAIN);
    }
    if a[2] != 0 {
        let mut si = [0u8; 128];
        if cpid != 0 {
            let (code, st) = if status == 0xffff {
                (6i32, 18) // CLD_CONTINUED by SIGCONT
            } else if status & 0xff == 0x7f && crate::ptrace::is_tracee(p, cpid) {
                (4, status >> 8) // CLD_TRAPPED
            } else if status & 0xff == 0x7f {
                (5, (status >> 8) & 0xff) // CLD_STOPPED
            } else {
                crate::fork::chld_code(status)
            };
            si[0..4].copy_from_slice(&17i32.to_le_bytes());
            si[8..12].copy_from_slice(&code.to_le_bytes());
            si[16..20].copy_from_slice(&cpid.to_le_bytes());
            si[24..28].copy_from_slice(&st.to_le_bytes());
        }
        write(m, a[2], &si)?;
    }
    if a[4] != 0 && cpid != 0 {
        write_val(m, a[4], &crate::rusage::last_reaped())?;
    }
    ok(0)
}
