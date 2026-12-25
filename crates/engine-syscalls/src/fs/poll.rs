//! poll, ppoll, select, pselect6, and the wait that epoll_wait (events.rs) shares with them.
use crate::guest::{read_val, write_val};
use crate::waiter::WaitSet;
use crate::{Process, R};
use engine_abi::errno::*;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

impl Process {
    /// Readiness of `fds` (fd, events); 0x20 (POLLNVAL) for a bad fd, 0 for a negative one.
    pub(crate) fn poll_fds(&self, fds: &[(i32, u32)], set: Option<&mut WaitSet>) -> Vec<u32> {
        let mut out = vec![0; fds.len()];
        let mut files = Vec::with_capacity(fds.len());
        {
            let t = self.fds.lock().unwrap();
            for (i, &(fd, ev)) in fds.iter().enumerate() {
                match t.get(fd) {
                    Ok(f) => files.push((i, f, ev)),
                    Err(_) if fd >= 0 => out[i] = 0x20,
                    Err(_) => {}
                }
            }
        }
        let mut set = set;
        let it = files.iter().map(|(_, f, ev)| (f, *ev));
        let r = crate::events::readiness_all(it, set.as_deref_mut());
        for ((i, f, ev), r) in files.iter().zip(r) {
            out[*i] = r;
            if r == 0
                && let Some(set) = set.as_deref_mut()
            {
                crate::events::arm(f, ev | crate::events::EPOLLHUP, set);
            }
        }
        out
    }
}

/// select, pselect6 and ppoll leave the time that is left where they found the timeout.
pub(crate) fn leave_rest(p: &Process, since: std::time::Instant, at: u64, micros: bool) {
    const STICKY_TIMEOUTS: u32 = 0x400_0000;
    if at == 0 || p.attrs.persona.load(SeqCst) & STICKY_TIMEOUTS != 0 {
        return;
    }
    let Ok([s, part]) = read_val::<[i64; 2]>(&p.mem, at) else {
        return;
    };
    let unit = if micros { 1000 } else { 1 };
    let all = Duration::from_secs(s.max(0) as u64).saturating_add(Duration::from_nanos(
        (part.max(0) as u64).saturating_mul(unit),
    ));
    let left = all.saturating_sub(since.elapsed());
    let part = left.subsec_nanos() as u64 / unit;
    let _ = write_val(&p.mem, at, &[left.as_secs(), part]); // read-only memory is fine
}

/// Calls `check` (number of ready fds) until it is not zero or `timeout` (None = forever)
/// expires. Given a `WaitSet`, `check` fills in what to wait for.
pub(crate) fn wait_ready(
    p: &Process,
    timeout: Option<Duration>,
    mut check: impl FnMut(Option<&mut WaitSet>) -> R<u64>,
) -> R<u64> {
    let deadline = crate::signal::deadline(timeout);
    let n = check(None)?; // mostly something is ready: no need to register for that
    if n > 0 {
        return Ok(n);
    }
    let mut pace = crate::waiter::Pace::default();
    loop {
        if p.signal_pending() {
            return Err(EINTR);
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Ok(0);
        }
        let mut set = WaitSet::default();
        let n = check(Some(&mut set))?;
        if n > 0 {
            return Ok(n);
        }
        // a signal that came since the check above has set this thread's wake event
        pace.wait(set, deadline);
    }
}
