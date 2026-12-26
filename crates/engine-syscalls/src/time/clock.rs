//! Clocks and sleeping: clock_*, time, gettimeofday, adjtimex, nanosleep.
use crate::guest::{read_val, write_val};
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{Timespec, Timeval};
use std::sync::Arc;
use std::time::Duration;

/// The seconds that the clock can be set to: what fits in nanoseconds, less 30 years.
const SETTABLE: std::ops::Range<i64> = 0..i64::MAX / 1_000_000_000 - 30 * 365 * 24 * 3600;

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
                if who == 0 || who == p.pid {
                    crate::rusage::cpu_time(None)
                } else {
                    // of any process, and Linux asks no permission for it
                    let other = crate::proctab::get(who).ok_or(EINVAL)?;
                    crate::rusage::cpu_time_of(other.winpid).ok_or(EINVAL)?
                }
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
fn interruptible_sleep(p: &Process, d: Duration, rem: u64) -> R<Flow> {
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

pub(crate) fn sys_nanosleep(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let d = read_ts(p, a[0])?;
    interruptible_sleep(p, d, a[1])
}

pub(crate) fn sys_gettimeofday(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    if a[0] != 0 {
        let n = now();
        write_val(
            m,
            a[0],
            &Timeval {
                tv_sec: n.as_secs() as i64,
                tv_usec: n.subsec_micros() as i64,
            },
        )?;
    }
    if a[1] != 0 {
        write_val(m, a[1], &[0u32; 2])?; // struct timezone: UTC
    }
    ok(0)
}

/// settimeofday: Docker grants no CAP_SYS_TIME
pub(crate) fn sys_settimeofday(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    if a[0] != 0 {
        let tv: Timeval = read_val(m, a[0])?;
        if !(0..1_000_000).contains(&tv.tv_usec) || !SETTABLE.contains(&tv.tv_sec) {
            return Err(EINVAL);
        }
    }
    if a[1] != 0 {
        read_val::<[u32; 2]>(m, a[1])?;
    }
    Err(EPERM)
}

/// adjtimex, clock_adjtime(CLOCK_REALTIME): only looking is allowed
pub(crate) fn sys_adjtimex(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let at = if nr == 159 { a[0] } else { a[1] };
    let modes: u32 = read_val(m, at)?;
    if nr == 305 && a[0] != 0 {
        return Err(if (a[0] as i32) < 0 || a[0] > 11 {
            EINVAL
        } else {
            EOPNOTSUPP
        });
    }
    const ADJTIME: u32 = 0x8000;
    const READONLY: u32 = 0x2000;
    if modes & ADJTIME != 0 && modes & 1 == 0 {
        return Err(EINVAL);
    }
    if modes != 0 && modes & (ADJTIME | READONLY) != ADJTIME | READONLY {
        return Err(EPERM);
    }
    let n = now();
    // struct timex: status STA_UNSYNC, no offset, an unknown error, USER_HZ ticks
    let mut t = [0u64; 26];
    (t[0], t[3], t[4]) = (modes as u64, 16_000_000, 16_000_000);
    (t[5], t[6], t[7], t[8]) = (0x40, 2, 1, 32_768_000);
    (t[9], t[10], t[11]) = (n.as_secs(), n.subsec_micros() as u64, 10_000);
    write_val(m, at, &t)?;
    ok(5) // TIME_ERROR: not synchronised
}

pub(crate) fn sys_time(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let t = now().as_secs();
    if a[0] != 0 {
        write_val(m, a[0], &t)?;
    }
    ok(t)
}

pub(crate) fn sys_clock_gettime(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    write_val(m, a[1], &ts(clock_time(p, a[0] as u32)?))?;
    ok(0)
}

pub(crate) fn sys_clock_getres(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    clock_time(p, a[0] as u32)?;
    if a[1] != 0 {
        write_val(
            m,
            a[1],
            &Timespec {
                tv_sec: 0,
                tv_nsec: 1,
            },
        )?;
    }
    ok(0)
}

pub(crate) fn sys_clock_nanosleep(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    match a[0] as i32 {
        // no sleeping on _RAW, _COARSE and the thread's CPU time
        3..=6 => return Err(EOPNOTSUPP),
        c if c > 11 || c == 10 => return Err(EINVAL),
        _ => {}
    }
    let id = a[0] as u32;
    let d = read_ts(p, a[2])?;
    wake_alarm(p, id)?;
    let abs = a[1] & 1 != 0; // TIMER_ABSTIME
    let rem = if abs { 0 } else { a[3] };
    if id == CLOCK_PROCESS_CPUTIME_ID || (id as i32) < 0 {
        let who = !(id as i32 >> 3) as u32;
        if (id as i32) < 0 && id & 4 != 0 && (who == 0 || who == crate::current_tid()) {
            return Err(EINVAL); // its own time stands still while it sleeps
        }
        let start = if abs {
            Duration::ZERO
        } else {
            clock_time(p, id)?
        };
        return cpu_sleep(p, id, start.saturating_add(d), rem);
    }
    let d = if abs {
        d.saturating_sub(clock_time(p, id)?)
    } else {
        d
    };
    interruptible_sleep(p, d, rem)
}

/// Sleeps until the CPU time of clock `id` is `end`: only the work of others moves it.
/// shortcut: nothing announces that, so it looks as often as all processors could get there.
fn cpu_sleep(p: &Process, id: u32, end: Duration, rem: u64) -> R<Flow> {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    loop {
        let left = end.saturating_sub(clock_time(p, id)?);
        if left.is_zero() {
            return ok(0);
        }
        if p.signal_pending() {
            if rem != 0 {
                write_val(&p.mem, rem, &ts(left))?;
            }
            return Err(EINTR);
        }
        let look = (left / cpus).clamp(Duration::from_millis(1), Duration::from_secs(1));
        let look = std::time::Instant::now() + look;
        crate::waiter::sleep_or_look(&[], None, Some(look));
    }
}

/// clock_settime: the clock and the time before the right to set it
pub(crate) fn sys_clock_settime(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let id = a[0] as i32;
    if id > 0 {
        return Err(EINVAL);
    }
    let t: Timespec = read_val(m, a[1])?;
    let fits = (0..1_000_000_000).contains(&t.tv_nsec) && SETTABLE.contains(&t.tv_sec);
    Err(if fits || id < 0 { EPERM } else { EINVAL })
}
