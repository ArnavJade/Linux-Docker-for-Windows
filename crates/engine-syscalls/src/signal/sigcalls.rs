//! The calls about signals: actions, masks, waiting for one, signalfd. Sending is in sigsend.rs.
use crate::guest::read_val;
use crate::{Flow, Process, R};
use engine_abi::errno::*;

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
