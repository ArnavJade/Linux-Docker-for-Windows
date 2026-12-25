//! Interval timers (alarm/setitimer), POSIX timers (timer_*) and timerfd.
//! One host thread per process fires signal timers; timerfd expirations are
//! computed on demand from the deadline, so it needs no thread.
//! shortcut: ITIMER_VIRTUAL/ITIMER_PROF count wall time, not CPU time, and
//! SIGEV_THREAD_ID timers raise a process-directed signal; fine for musl/glibc
//! SIGEV_THREAD helpers (they sigwait), upgrade if a runtime needs the tid.
use crate::clock::{read_ts, ts};
use crate::guest::write_val;
use crate::signal::SigInfo;
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::Timeval;
use engine_abi::errno::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub const SI_TIMER: i32 = -2;
pub const SI_KERNEL: i32 = 0x80;
const CLOCK_REALTIME: u32 = 0;

/// System-wide monotonic clock (time since boot), identical in every process of
/// the container, unlike `Instant` which cannot be shared across processes.
pub fn mono() -> Duration {
    Duration::from_nanos(engine_cpu::vdso::monotonic())
}

/// Converts an absolute time on `clock` to an Instant; one that has passed too, as an
/// interval timer counts what it has missed since then.
pub fn abs_to_instant(clock: u32, t: Duration) -> Instant {
    let now = if clock == CLOCK_REALTIME {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    } else {
        mono()
    };
    let i = Instant::now();
    if t < now {
        return i.checked_sub(now - t).unwrap_or(i); // (before the machine started)
    }
    i + (t - now)
}

/// Expirations since the last call; re-arms an interval timer past `now`.
fn expire(next: &mut Option<Instant>, interval: Duration, now: Instant) -> u64 {
    match *next {
        Some(t) if t <= now => {
            if interval.is_zero() {
                *next = None;
                1
            } else {
                let n = 1 + ((now - t).as_nanos() / interval.as_nanos()) as u64;
                *next = Some(
                    t + Duration::from_nanos(
                        (interval.as_nanos() * n as u128).min(u64::MAX as u128) as u64,
                    ),
                );
                n
            }
        }
        _ => 0,
    }
}

fn remaining(next: Option<Instant>) -> Duration {
    next.map_or(Duration::ZERO, |t| {
        // An armed timer never reports 0 left (it would read as disarmed).
        t.saturating_duration_since(Instant::now())
            .max(Duration::from_nanos(1))
    })
}

struct Timer {
    next: Option<Instant>,
    /// CPU clocks: the CPU time it expires at; `next` is when to look again.
    due: Duration,
    interval: Duration,
    /// SIGEV_THREAD_ID: the thread that gets the signal.
    tid: Option<u32>,
    sig: u32,
    value: u64,
    code: i32,
    clock: u32,
    overrun: u32,
}

fn is_cpu(clock: u32) -> bool {
    clock == 2 || (clock as i32) < 0
}

/// The time on CPU clock `clock`: None for clocks that go with the wall, and once the
/// thread has ended.
fn cpu_now(clock: u32) -> Option<Duration> {
    if !is_cpu(clock) {
        return None;
    }
    crate::sys::clock_time(&*crate::inotify::process()?, clock).ok()
}

/// When the CPU clock `clock` with `left` to go is looked at again: all processors may
/// count for the clock of a process, one for that of a thread.
fn look_again(clock: u32, left: Duration) -> Instant {
    let thread = (clock as i32) < 0 && clock & 4 != 0;
    let all = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    let n = if thread { 1 } else { all };
    Instant::now() + (left / n).max(Duration::from_millis(1))
}

impl Timer {
    fn remaining(&self) -> Duration {
        match (self.next, cpu_now(self.clock)) {
            (Some(_), Some(now)) => (self.due.saturating_sub(now)).max(Duration::from_nanos(1)),
            (next, _) => remaining(next),
        }
    }

    /// Expirations since the last call.
    fn expire(&mut self, now: Instant) -> u64 {
        if self.next.is_none_or(|t| t > now) {
            return 0;
        }
        if !is_cpu(self.clock) {
            return expire(&mut self.next, self.interval, now);
        }
        let Some(cpu) = cpu_now(self.clock) else {
            self.next = None; // its thread has ended
            return 0;
        };
        if cpu < self.due {
            self.next = Some(look_again(self.clock, self.due - cpu));
            return 0;
        }
        if self.interval.is_zero() {
            self.next = None;
            return 1;
        }
        let n = 1 + ((cpu - self.due).as_nanos() / self.interval.as_nanos()) as u64;
        let step = self.interval.as_nanos().saturating_mul(n as u128);
        self.due += Duration::from_nanos(step.min(u64::MAX as u128) as u64);
        self.next = Some(look_again(self.clock, self.due.saturating_sub(cpu)));
        n
    }
}

#[derive(Default)]
struct Inner {
    /// Keys: -1/-2/-3 = ITIMER_REAL/VIRTUAL/PROF, >= 0 = POSIX timer ids.
    map: BTreeMap<i32, Timer>,
    next_id: i32,
    thread: bool,
}

#[derive(Default)]
struct Shared {
    m: Mutex<Inner>,
    w: Arc<crate::waiter::Waiters>,
}

/// Shared with the firing thread, which must not keep the Process alive.
#[derive(Default)]
pub struct Timers(Arc<Shared>);

/// (it_value remaining, it_interval)
pub type Setting = (Duration, Duration);

impl Timers {
    /// setitimer(which) / alarm: arms `value` (zero disarms). Returns the old setting.
    pub fn set_itimer(
        &self,
        p: &Arc<Process>,
        which: u32,
        value: Duration,
        interval: Duration,
    ) -> R<Setting> {
        let sig = match which {
            0 => 14, // SIGALRM
            1 => 26, // SIGVTALRM
            2 => 27, // SIGPROF
            _ => return Err(EINVAL),
        };
        let id = -(which as i32) - 1;
        let mut g = self.0.m.lock().unwrap();
        g.map.entry(id).or_insert(Timer {
            next: None,
            due: Duration::ZERO,
            interval: Duration::ZERO,
            tid: None,
            sig,
            value: 0,
            code: SI_KERNEL,
            // shortcut: ITIMER_VIRTUAL counts time in the kernel too
            clock: if which == 0 { 1 } else { 2 },
            overrun: 0,
        });
        drop(g);
        self.settime(p, id, false, value, interval)
    }

    pub fn get(&self, id: i32) -> R<Setting> {
        let g = self.0.m.lock().unwrap();
        match g.map.get(&id) {
            Some(t) => Ok((t.remaining(), t.interval)),
            None if id < 0 => Ok((Duration::ZERO, Duration::ZERO)),
            None => Err(EINVAL),
        }
    }

    /// timer_create: SIGEV_NONE has sig 0; `tid` = the thread that gets the signal.
    pub fn create(&self, clock: u32, sig: u32, value: Option<u64>, tid: Option<u32>) -> R<i32> {
        // this thread's CPU clock, by a number that means it to other threads
        let clock = match clock {
            3 => !crate::current_tid() << 3 | 6,
            c => c,
        };
        let mut g = self.0.m.lock().unwrap();
        let id = g.next_id;
        g.next_id += 1;
        g.map.insert(
            id,
            Timer {
                next: None,
                due: Duration::ZERO,
                interval: Duration::ZERO,
                tid,
                sig,
                value: value.unwrap_or(id as u64),
                code: SI_TIMER,
                clock,
                overrun: 0,
            },
        );
        Ok(id)
    }

    pub fn delete(&self, id: i32) -> R<()> {
        self.0
            .m
            .lock()
            .unwrap()
            .map
            .remove(&id)
            .map(|_| ())
            .ok_or(EINVAL)
    }

    /// A signal of timer `id` that counts `overrun` expirations goes to the program now.
    pub fn delivered(&self, id: i32, overrun: i32) {
        if let Some(t) = self.0.m.lock().unwrap().map.get_mut(&id) {
            t.overrun = overrun as u32;
        }
    }

    /// POSIX timers do not survive execve (interval timers do).
    pub fn clear_posix(&self) {
        self.0.m.lock().unwrap().map.retain(|k, _| *k < 0);
    }

    /// timer_getoverrun: of the signal that was delivered last.
    pub fn overrun(&self, id: i32) -> R<u32> {
        self.0
            .m
            .lock()
            .unwrap()
            .map
            .get(&id)
            .map(|t| t.overrun)
            .ok_or(EINVAL)
    }

    /// timer_settime: `value` is relative unless `abs` (then on the timer's clock).
    pub fn settime(
        &self,
        p: &Arc<Process>,
        id: i32,
        abs: bool,
        value: Duration,
        interval: Duration,
    ) -> R<Setting> {
        let mut g = self.0.m.lock().unwrap();
        let t = g.map.get_mut(&id).ok_or(EINVAL)?;
        let old = (t.remaining(), t.interval);
        t.next = match cpu_now(t.clock) {
            _ if value.is_zero() => None,
            Some(now) => {
                t.due = if abs { value } else { now + value };
                Some(look_again(t.clock, t.due.saturating_sub(now)))
            }
            None if abs => Some(abs_to_instant(t.clock, value)),
            None => Some(Instant::now() + value),
        };
        let next = t.next;
        t.interval = interval;
        t.overrun = 0;
        if next.is_some() && !g.thread {
            g.thread = true;
            let (sh, weak) = (self.0.clone(), Arc::downgrade(p));
            std::thread::spawn(move || fire_loop(sh, weak));
        }
        self.0.w.notify();
        Ok(old)
    }
}

/// Raises the signals of expired timers until the process is gone.
fn fire_loop(sh: Arc<Shared>, weak: Weak<Process>) {
    let _reg = sh.w.join();
    // busy guest threads must not delay their own expirations (Linux fires from the tick)
    // SAFETY: the pseudo-handle of this thread.
    unsafe {
        use windows_sys::Win32::System::Threading::*;
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
    loop {
        let mut g = sh.m.lock().unwrap();
        let now = Instant::now();
        let mut fire = Vec::new();
        for (id, t) in g.map.iter_mut() {
            let n = t.expire(now);
            if n > 0 && t.sig != 0 {
                let info = SigInfo {
                    signo: t.sig as i32,
                    code: t.code,
                    pid: if t.code == SI_TIMER { *id as u32 } else { 0 },
                    status: (n - 1).min(i32::MAX as u64) as i32,
                    addr: 0,
                    value: t.value,
                    uid: 0,
                };
                fire.push((t.tid, info));
            }
        }
        // A time of day is kept to microseconds by spinning at its end; a CPU clock is only
        // looked at, as our spinning would be counted by the process's clock.
        let soonest = |cpu: bool| {
            let of = g.map.values().filter(|t| is_cpu(t.clock) == cpu);
            of.filter_map(|t| t.next).min()
        };
        let (next, look) = (soonest(false), soonest(true));
        drop(g);
        if !fire.is_empty() {
            let Some(p) = weak.upgrade() else { return };
            for (tid, info) in fire {
                p.raise_timer(info, tid);
            }
        }
        if weak.strong_count() == 0 {
            return;
        }
        // Wake at the earliest deadline, when a timer is (re)armed, or to see the process end.
        let end = now + Duration::from_secs(1);
        crate::waiter::sleep_or_look(&[], next, Some(look.map_or(end, |t| t.min(end))));
    }
}

/// timerfd state: (next expiry, interval, unread expirations).
pub struct TimerFd {
    pub clock: u32,
    st: Mutex<(Option<Instant>, Duration, u64)>,
}

impl TimerFd {
    pub fn new(clock: u32) -> TimerFd {
        TimerFd {
            clock,
            st: Mutex::new((None, Duration::ZERO, 0)),
        }
    }

    fn ticks(&self) -> std::sync::MutexGuard<'_, (Option<Instant>, Duration, u64)> {
        let mut s = self.st.lock().unwrap();
        let (mut next, iv) = (s.0, s.1);
        s.2 += expire(&mut next, iv, Instant::now());
        s.0 = next;
        s
    }

    /// When it expires next.
    pub fn next(&self) -> Option<Instant> {
        self.ticks().0
    }

    pub fn ready(&self) -> bool {
        self.ticks().2 > 0
    }

    pub fn get(&self) -> Setting {
        let s = self.ticks();
        (remaining(s.0), s.1)
    }

    pub fn set(&self, abs: bool, value: Duration, interval: Duration) -> Setting {
        let mut s = self.ticks();
        let old = (remaining(s.0), s.1);
        s.0 = if value.is_zero() {
            None
        } else if abs {
            Some(abs_to_instant(self.clock, value))
        } else {
            Some(Instant::now() + value)
        };
        s.1 = interval;
        s.2 = 0;
        old
    }

    /// read(2): the expiration count; blocks until one, EINTR on a signal.
    pub fn read(&self, nonblock: bool, w: &Arc<crate::waiter::Waiters>) -> R<u64> {
        let _reg = w.join();
        loop {
            let next = {
                let mut s = self.ticks();
                if s.2 > 0 {
                    return Ok(std::mem::take(&mut s.2));
                }
                s.0
            };
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            crate::waiter::sleep(&[], next);
        }
    }
}

pub(crate) fn read_itimerspec(p: &Process, addr: u64) -> R<(Duration, Duration)> {
    Ok((read_ts(p, addr + 16)?, read_ts(p, addr)?))
}

/// struct itimerspec {interval, value}
pub(crate) fn write_itimerspec(p: &Process, addr: u64, (v, iv): crate::timer::Setting) -> R<Flow> {
    write_val(&p.mem, addr, &[ts(iv), ts(v)])?;
    ok(0)
}

/// struct itimerval {interval, value} (timevals; usecs rounded up like Linux)
pub(crate) fn write_itimerval(p: &Process, addr: u64, (v, iv): crate::timer::Setting) -> R<Flow> {
    let tv = |d: Duration| Timeval {
        tv_sec: d.as_secs() as i64,
        tv_usec: d.subsec_nanos().div_ceil(1000) as i64,
    };
    write_val(&p.mem, addr, &[tv(iv), tv(v)])?;
    ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expire_counts_missed_intervals() {
        let t0 = Instant::now();
        let iv = Duration::from_millis(10);
        let mut next = Some(t0);
        assert_eq!(expire(&mut next, iv, t0 + Duration::from_millis(35)), 4);
        assert_eq!(next, Some(t0 + Duration::from_millis(40)));
        let mut once = Some(t0);
        assert_eq!(expire(&mut once, Duration::ZERO, t0), 1);
        assert_eq!(once, None);
        assert_eq!(expire(&mut once, Duration::ZERO, t0), 0);
    }

    #[test]
    fn timerfd_interval_and_disarm() {
        let t = TimerFd::new(1);
        t.set(false, Duration::from_millis(5), Duration::from_millis(5));
        assert!(t.read(false, &Default::default()).unwrap() >= 1);
        let (left, iv) = t.set(false, Duration::ZERO, Duration::ZERO);
        assert!(left > Duration::ZERO && iv == Duration::from_millis(5));
        assert_eq!(t.read(true, &Default::default()), Err(EAGAIN));
        assert!(mono() > Duration::ZERO);
    }
}
