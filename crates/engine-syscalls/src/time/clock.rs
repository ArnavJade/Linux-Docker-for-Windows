//! Clocks and sleeping: clock_*, time, gettimeofday, adjtimex, nanosleep.
use crate::guest::{read_val, write_val};
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::Timespec;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::time::Duration;

/// The seconds that the clock can be set to: what fits in nanoseconds, less 30 years.
pub(crate) const SETTABLE: std::ops::Range<i64> =
    0..i64::MAX / 1_000_000_000 - 30 * 365 * 24 * 3600;

pub(crate) fn now() -> Duration {
    Duration::from_nanos(engine_cpu::vdso::realtime())
}

pub(crate) fn ts(d: Duration) -> Timespec {
    Timespec {
        tv_sec: d.as_secs() as i64,
        tv_nsec: d.subsec_nanos() as i64,
    }
}

pub(crate) fn read_ts(p: &Process, addr: u64) -> R<Duration> {
    let t: Timespec = read_val(&p.mem, addr)?;
    if t.tv_sec < 0 || !(0..1_000_000_000).contains(&t.tv_nsec) {
        return Err(EINVAL);
    }
    Ok(Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// The _ALARM clocks wake a suspended machine, which takes CAP_WAKE_ALARM.
pub(crate) fn wake_alarm(p: &Process, clock: u32) -> R<()> {
    if matches!(clock, 8 | 9) && !p.cred.lock().unwrap().cap(crate::perm::CAP_WAKE_ALARM) {
        return Err(EPERM);
    }
    Ok(())
}

/// clock_gettime of clock `id`.
pub(crate) fn clock_time(p: &Process, id: u32) -> R<std::time::Duration> {
    Ok(match id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | 8 | 11 => now(), // _ALARM, TAI
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME | 9 => {
            crate::timer::mono()
        }
        CLOCK_PROCESS_CPUTIME_ID => crate::rusage::cpu_time(None),
        CLOCK_THREAD_CPUTIME_ID => {
            // SAFETY: pseudo-handle of this thread.
            let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentThread() };
            crate::rusage::cpu_time(Some(me))
        }
        // pthread_getcpuclockid, clock_getcpuclockid: ~id << 3 | (4 = thread) | kind
        id if (id as i32) < 0 && id & 3 != 3 => {
            let who = !(id as i32 >> 3) as u32;
            if id & 4 == 0 {
                // shortcut: of this process only
                if who != 0 && who != p.pid {
                    return Err(EINVAL);
                }
                crate::rusage::cpu_time(None)
            } else {
                let who = if who == 0 { crate::current_tid() } else { who };
                let g = p.gthreads.lock().unwrap();
                crate::rusage::cpu_time(Some(g.get(&who).ok_or(EINVAL)?.handle as _))
            }
        }
        _ => return Err(EINVAL),
    })
}

/// nanosleep that returns EINTR (writing the remaining time to `rem`) on a signal.
pub(crate) fn interruptible_sleep(p: &Process, d: Duration, rem: u64) -> R<Flow> {
    let end = crate::signal::deadline(Some(d));
    loop {
        let now = std::time::Instant::now();
        if end.is_some_and(|e| now >= e) {
            return ok(0);
        }
        if p.signal_pending() {
            if rem != 0 {
                write_val(&p.mem, rem, &ts(end.map_or(d, |e| e - now)))?;
            }
            return Err(EINTR);
        }
        crate::waiter::sleep(&[], end);
    }
}
