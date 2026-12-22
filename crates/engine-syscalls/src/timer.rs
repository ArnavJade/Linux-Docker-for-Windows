//! Interval timers (alarm/setitimer), POSIX timers (timer_*) and timerfd.
//! One host thread per process fires signal timers; timerfd expirations are
//! computed on demand from the deadline, so it needs no thread.
//! shortcut: ITIMER_VIRTUAL/ITIMER_PROF count wall time, not CPU time, and
//! SIGEV_THREAD_ID timers raise a process-directed signal; fine for musl/glibc
//! SIGEV_THREAD helpers (they sigwait), upgrade if a runtime needs the tid.
use crate::signal::SigInfo;
use crate::{Process, R};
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
    use windows_sys::Win32::System::Performance::*;
    let (mut c, mut f) = (0i64, 0i64);
    // SAFETY: plain Win32 queries into locals.
    unsafe {
        QueryPerformanceCounter(&mut c);
        QueryPerformanceFrequency(&mut f);
    }
    let f = f.max(1) as u128;
    Duration::from_nanos((c as u128 * 1_000_000_000 / f) as u64)
}

/// Converts an absolute time on `clock` to an Instant.
pub fn abs_to_instant(clock: u32, t: Duration) -> Instant {
    let now = if clock == CLOCK_REALTIME {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    } else {
        mono()
    };
    Instant::now() + t.saturating_sub(now)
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
    interval: Duration,
    sig: u32,
    value: u64,
    code: i32,
    clock: u32,
    overrun: u32,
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
            interval: Duration::ZERO,
            sig,
            value: 0,
            code: SI_KERNEL,
            clock: 1,
            overrun: 0,
        });
        drop(g);
        self.arm(
            p,
            id,
            (!value.is_zero()).then(|| Instant::now() + value),
            interval,
        )
    }

    pub fn get(&self, id: i32) -> R<Setting> {
        let g = self.0.m.lock().unwrap();
        match g.map.get(&id) {
            Some(t) => Ok((remaining(t.next), t.interval)),
            None if id < 0 => Ok((Duration::ZERO, Duration::ZERO)),
            None => Err(EINVAL),
        }
    }

    /// timer_create: SIGEV_NONE has sig 0.
    pub fn create(&self, clock: u32, sig: u32, value: Option<u64>) -> R<i32> {
        let mut g = self.0.m.lock().unwrap();
        let id = g.next_id;
        g.next_id += 1;
        g.map.insert(
            id,
            Timer {
                next: None,
                interval: Duration::ZERO,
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

    /// POSIX timers do not survive execve (interval timers do).
    pub fn clear_posix(&self) {
        self.0.m.lock().unwrap().map.retain(|k, _| *k < 0);
    }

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
        let clock = self.0.m.lock().unwrap().map.get(&id).ok_or(EINVAL)?.clock;
        let next = if value.is_zero() {
            None
        } else if abs {
            Some(abs_to_instant(clock, value))
        } else {
            Some(Instant::now() + value)
        };
        self.arm(p, id, next, interval)
    }

    fn arm(
        &self,
        p: &Arc<Process>,
        id: i32,
        next: Option<Instant>,
        interval: Duration,
    ) -> R<Setting> {
        let mut g = self.0.m.lock().unwrap();
        let t = g.map.get_mut(&id).ok_or(EINVAL)?;
        let old = (remaining(t.next), t.interval);
        t.next = next;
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
    loop {
        let mut g = sh.m.lock().unwrap();
        let now = Instant::now();
        let mut fire = Vec::new();
        for (id, t) in g.map.iter_mut() {
            let n = expire(&mut t.next, t.interval, now);
            if n > 0 && t.sig != 0 {
                t.overrun = (n - 1).min(i32::MAX as u64) as u32;
                fire.push(SigInfo {
                    signo: t.sig as i32,
                    code: t.code,
                    pid: if t.code == SI_TIMER { *id as u32 } else { 0 },
                    status: t.overrun as i32,
                    addr: 0,
                    value: t.value,
                    uid: 0,
                });
            }
        }
        let next = g.map.values().filter_map(|t| t.next).min();
        drop(g);
        if !fire.is_empty() {
            let Some(p) = weak.upgrade() else { return };
            for info in fire {
                p.raise(info);
            }
        }
        if weak.strong_count() == 0 {
            return;
        }
        // Wake at the earliest deadline, when a timer is (re)armed, or to see the process end.
        let end = now + Duration::from_secs(1);
        crate::waiter::sleep(&[], Some(next.map_or(end, |t| t.min(end))));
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
