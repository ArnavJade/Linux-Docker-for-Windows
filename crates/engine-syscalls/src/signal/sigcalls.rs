//! The calls about signals: actions, masks, waiting for one, signalfd. Sending is in sigsend.rs.
use crate::clock::read_ts;
use crate::guest::{read_val, write, write_val};
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::ThreadCtx;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// ppoll/pselect6/epoll_pwait: installs the caller's temporary signal mask
/// (`ptr` = guest sigset, 0 = none) for the duration of the wait.
pub(crate) fn swap_mask(p: &Process, ptr: u64, size: u64) -> R<Option<u64>> {
    if ptr == 0 {
        return Ok(None);
    }
    if size != 8 {
        return Err(EINVAL);
    }
    let tmp: u64 = read_val(&p.mem, ptr)?;
    let old = crate::signal::mask();
    crate::signal::set_mask(tmp);
    Ok(Some(old))
}

/// Undoes `swap_mask`. On EINTR the temporary mask stays in force until the
/// handler runs, whose frame then restores the old one (like rt_sigsuspend).
pub(crate) fn restore_mask(old: Option<u64>, r: &R<Flow>) {
    if let Some(old) = old {
        if matches!(r, Err(e) if *e == EINTR) {
            crate::signal::set_suspend_restore(Some(old));
        } else {
            crate::signal::set_mask(old);
        }
    }
}

pub(crate) fn sys_rt_sigaction(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let sig = a[0] as usize;
    if a[3] != 8 || !(1..=64).contains(&sig) || (a[1] != 0 && (sig == 9 || sig == 19)) {
        return Err(EINVAL);
    }
    let new = if a[1] != 0 {
        Some(read_val::<KSigaction>(m, a[1])?)
    } else {
        None
    };
    let old = {
        let mut s = p.sig.lock().unwrap();
        let old = s.actions[sig];
        if let Some(n) = new {
            s.actions[sig] = n;
            crate::proctab::handles(&s);
        }
        old
    };
    if a[2] != 0 {
        write_val(m, a[2], &old)?;
    }
    if new.is_some_and(|n| crate::signal::wants_watch(sig, &n)) {
        crate::watch_faults();
    }
    ok(0)
}

pub(crate) fn sys_rt_sigprocmask(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let old = crate::signal::mask();
    if a[1] != 0 {
        let set: u64 = read_val(m, a[1])?;
        crate::signal::set_mask(match a[0] as u32 {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return Err(EINVAL),
        });
    }
    if a[2] != 0 {
        write_val(m, a[2], &old)?;
    }
    ok(0)
}

pub(crate) fn sys_rt_sigreturn(p: &Arc<Process>, ctx: &mut ThreadCtx) -> R<Flow> {
    Ok(match p.sigreturn(ctx)? {
        Some(nr) => Flow::Restart(nr),
        None => Flow::Resume,
    })
}

pub(crate) fn sys_rt_sigpending(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    if a[1] > 8 {
        return Err(EINVAL);
    }
    let set = (p.pending_set() & crate::signal::mask()).to_le_bytes();
    write(m, a[0], &set[..a[1] as usize])?;
    ok(0)
}

pub(crate) fn sys_rt_sigtimedwait(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // rt_sigtimedwait(set, info, timeout, size)
    let set: u64 = read_val(m, a[0])?;
    let timeout = if a[2] != 0 {
        Some(read_ts(p, a[2])?)
    } else {
        None
    };
    let deadline = crate::signal::deadline(timeout);
    loop {
        if let Some(si) = p.take_pending(set) {
            if a[1] != 0 {
                write(m, a[1], &si.bytes())?;
            }
            return ok(si.signo as u64);
        }
        if p.signal_pending() {
            return Err(EINTR);
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err(EAGAIN);
        }
        crate::waiter::sleep(&[], deadline);
    }
}

pub(crate) fn sys_rt_sigsuspend(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // rt_sigsuspend(mask): wait for a signal with a temporary mask
    let tmp: u64 = read_val(m, a[0])?;
    let old = crate::signal::mask();
    crate::signal::set_mask(tmp);
    while !p.signal_pending() {
        crate::waiter::sleep(&[], None);
    }
    crate::signal::set_suspend_restore(Some(old));
    Err(EINTR)
}

pub(crate) fn sys_sigaltstack(p: &Arc<Process>, ctx: &ThreadCtx, a: [u64; 6]) -> R<Flow> {
    let sp = ctx.a64.as_ref().map_or(ctx.regs.rsp, |a| a.regs.sp());
    crate::signal::sigaltstack(p, a[0], a[1], sp)?;
    ok(0)
}

pub(crate) fn sys_pause(p: &Arc<Process>) -> R<Flow> {
    while !p.signal_pending() {
        crate::waiter::sleep(&[], None);
    }
    Err(EINTR)
}

/// signalfd (282), signalfd4 (289)
pub(crate) fn sys_signalfd(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // signalfd(fd, *mask, sizemask[, flags]); fd -1 creates, else updates
    let flags = if nr == 289 { a[3] as u32 } else { 0 };
    if a[2] != 8 || flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    let mask = read_val::<u64>(m, a[1])? & !(crate::signal::bit(9) | crate::signal::bit(19));
    if a[0] as i32 != -1 {
        let f = p.fd(a[0])?;
        let FileKind::SignalFd(cur) = &f.kind else {
            return Err(EINVAL);
        };
        cur.store(mask, Ordering::Relaxed);
        return ok(a[0] as i32 as u64);
    }
    let f = OpenFile::new(
        FileKind::SignalFd(mask.into()),
        O_RDWR | (flags & O_NONBLOCK),
    );
    ok(p.fds.lock().unwrap().insert(f, flags & O_CLOEXEC != 0)?)
}
