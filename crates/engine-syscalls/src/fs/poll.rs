//! poll, ppoll, select, pselect6, and the wait that epoll_wait (events.rs) shares with them.
use crate::clock::read_ts;
use crate::guest::{read_val, write_val};
use crate::sigcalls::{restore_mask, swap_mask};
use crate::sys::ok;
use crate::waiter::WaitSet;
use crate::{Flow, Process, R};
use engine_abi::Timeval;
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

impl Process {
    /// Readiness of `fds` (fd, events); 0x20 (POLLNVAL) for a bad fd, 0 for a negative one.
    fn poll_fds(&self, fds: &[(i32, u32)], set: Option<&mut WaitSet>) -> Vec<u32> {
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
fn leave_rest(p: &Process, since: std::time::Instant, at: u64, micros: bool) {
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

/// poll (7), ppoll (271)
pub(crate) fn sys_poll(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let since = std::time::Instant::now();
    let old = if nr == 271 {
        swap_mask(p, a[3], a[4])?
    } else {
        None
    };
    let r = (|| -> R<Flow> {
        let timeout = if nr == 7 {
            (a[2] as i32 >= 0).then(|| Duration::from_millis(a[2] as i32 as u64))
        } else if a[2] != 0 {
            Some(read_ts(p, a[2])?)
        } else {
            None
        };
        if a[1] as u32 as u64 > crate::rlimit::get(7)?.rlim_cur {
            return Err(EINVAL);
        }
        let nfds = a[1] as u32 as u64;
        let (mut fds, mut asked) = (Vec::new(), Vec::new());
        for i in 0..nfds {
            let pfd: [i16; 4] = read_val(m, a[0] + i * 8)?;
            // POLLRDNORM and POLLWRNORM mean the same as POLLIN and POLLOUT
            let ev = pfd[2] as u16 as u32;
            asked.push(ev | 0x38);
            fds.push((
                (pfd[0] as u16 as u32 | (pfd[1] as u16 as u32) << 16) as i32,
                ev | (ev >> 6 & 5),
            ));
        }
        let n = wait_ready(p, timeout, |set| {
            let mut n = 0;
            for (i, r) in p.poll_fds(&fds, set).into_iter().enumerate() {
                let rev = ((r | (r & 5) << 6) & asked[i]) as i16;
                write_val(m, a[0] + i as u64 * 8 + 6, &rev)?;
                n += (rev != 0) as u64;
            }
            Ok(n)
        })?;
        ok(n)
    })();
    if nr == 271 && !matches!(r, Err(EINVAL)) {
        leave_rest(p, since, a[2], false);
    }
    restore_mask(old, &r);
    r
}

/// select (23), pselect6 (270)
pub(crate) fn sys_select(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let since = std::time::Instant::now();
    let [set, size] = if nr == 270 && a[5] != 0 {
        read_val(m, a[5])?
    } else {
        [0; 2]
    };
    let old = swap_mask(p, set, size)?;
    let r = (|| -> R<Flow> {
        if (a[0] as i32) < 0 {
            return Err(EINVAL);
        }
        let nfds = (a[0] as u32 as usize).min(1024);
        let words = nfds.div_ceil(64);
        let timeout = match (a[4], nr) {
            (0, _) => None,
            (t, 23) => {
                let tv: Timeval = read_val(m, t)?;
                let s = tv.tv_sec.wrapping_add(tv.tv_usec / 1_000_000);
                let us = tv.tv_usec % 1_000_000;
                if s < 0 || us < 0 {
                    return Err(EINVAL);
                }
                Some(Duration::new(s as u64, us as u32 * 1000))
            }
            (t, _) => Some(read_ts(p, t)?),
        };
        let load = |set: u64| -> R<Vec<u64>> {
            if set == 0 {
                Ok(vec![])
            } else {
                (0..words)
                    .map(|w| read_val::<u64>(m, set + w as u64 * 8))
                    .collect()
            }
        };
        let (rin, win, ein) = (load(a[1])?, load(a[2])?, load(a[3])?);
        for fd in 0..nfds {
            for set in [&rin, &win, &ein] {
                if set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0) {
                    p.fd(fd as u64)?;
                }
            }
        }
        let has =
            |set: &[u64], fd: usize| set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0);
        let fds: Vec<_> = (0..nfds)
            .map(|fd| {
                let ev = has(&rin, fd) as u32
                    | (has(&ein, fd) as u32) << 1
                    | (has(&win, fd) as u32) << 2;
                (fd as i32, ev)
            })
            .filter(|(_, ev)| *ev != 0)
            .collect();
        let n = wait_ready(p, timeout, |set| {
            let mut n = 0;
            let mut outs = Vec::new();
            let ready = p.poll_fds(&fds, set);
            // HUP makes a file readable, ERR both
            for (set, ev, bits) in [(a[1], 1, 0x19), (a[2], 4, 0xc), (a[3], 2, 2)] {
                if set == 0 {
                    continue;
                }
                let mut out = vec![0u64; words];
                for ((fd, want), r) in fds.iter().zip(&ready) {
                    if want & ev != 0 && r & bits != 0 {
                        out[*fd as usize / 64] |= 1 << (fd % 64);
                        n += 1;
                    }
                }
                outs.push((set, out));
            }
            // every set is rewritten once anything is ready (an empty read
            // set must come back empty, not as the caller passed it)
            if n > 0 {
                for (set, out) in outs {
                    for (w, v) in out.iter().enumerate() {
                        write_val(m, set + w as u64 * 8, v)?;
                    }
                }
            }
            Ok(n)
        })?;
        if n == 0 {
            for set in [a[1], a[2], a[3]] {
                if set != 0 {
                    for w in 0..words {
                        write_val(m, set + w as u64 * 8, &0u64)?;
                    }
                }
            }
        }
        ok(n)
    })();
    if !matches!(r, Err(EINVAL)) {
        leave_rest(p, since, a[4], nr == 23);
    }
    restore_mask(old, &r);
    r
}
