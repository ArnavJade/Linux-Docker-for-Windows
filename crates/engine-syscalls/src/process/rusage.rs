//! getrusage/times and per-process memory counters from the Windows process.
//! RUSAGE_CHILDREN is accumulated by `reaped`, called by fork::wait once per reaped
//! child while its process handle is still open; wait4 reads it back via `last_reaped`.
//! shortcut: a child's own waited-for descendants are not folded into its times
//! (Windows has no cutime), until the B2 child table carries child rusage back.
use crate::guest::write_val;
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_vfs::peer;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::*;

/// struct rusage as 18 longs: utime{sec,usec}, stime{sec,usec}, maxrss (KiB), ixrss,
/// idrss, isrss, minflt, majflt, nswap, inblock, oublock, msgsnd, msgrcv, nsignals,
/// nvcsw, nivcsw.
pub type Rusage = [i64; 18];

/// Accumulated rusage of reaped children (RUSAGE_CHILDREN).
static CHILDREN: std::sync::Mutex<Rusage> = std::sync::Mutex::new([0; 18]);

thread_local! {
    /// The child this thread reaped last (wait4's rusage argument).
    static LAST: std::cell::Cell<Rusage> = const { std::cell::Cell::new([0; 18]) };
    /// What this thread has used.
    static THREAD: std::cell::Cell<Told> = const { std::cell::Cell::new(Told { user: 0, kernel: 0 }) };
}

pub fn last_reaped() -> Rusage {
    LAST.get()
}

fn ft(f: FILETIME) -> u64 {
    (f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64
}

/// (user, kernel) CPU time of a process (or thread) handle, in 100 ns units.
fn cpu_times(h: HANDLE, thread: bool) -> (u64, u64) {
    let z = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    // SAFETY: query into locals; h is a valid process/thread handle of the caller.
    unsafe {
        if thread {
            GetThreadTimes(h, &mut c, &mut e, &mut k, &mut u);
        } else {
            GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
        }
    }
    (ft(u), ft(k))
}

/// User and kernel time that were told before, in 100 ns units. Windows counts the two in steps
/// of 15.6 ms, but the cycles of both exactly: so the kernel's share follows Windows' count, but
/// neither grows by more than was really used since the last look.
#[derive(Clone, Copy, Default)]
struct Told {
    user: u64,
    kernel: u64,
}

impl Told {
    /// `total` used by now, of which Windows counts `kernel` for itself.
    fn update(&mut self, total: u64, kernel: u64) -> (u64, u64) {
        let new = total.saturating_sub(self.user + self.kernel);
        let k = new.min(kernel.saturating_sub(self.kernel));
        self.kernel += k;
        self.user += new - k;
        (self.user, self.kernel)
    }
}

/// What this process has used in all.
static PROCESS: std::sync::Mutex<Told> = std::sync::Mutex::new(Told { user: 0, kernel: 0 });

/// As `cpu_times`, exact.
fn exact_times(h: HANDLE, thread: bool, told: &mut Told) -> (u64, u64) {
    let (u, k) = cpu_times(h, thread);
    match cycles(h, thread) {
        0 => (u, k), // not told for this process
        c => told.update((c as f64 / tsc_hz() * 1e7) as u64, k),
    }
}

fn cycles(h: HANDLE, thread: bool) -> u64 {
    let mut c = 0;
    // SAFETY: a valid process or thread handle of the caller and a local out-pointer.
    unsafe {
        match thread {
            true => QueryThreadCycleTime(h, &mut c),
            false => QueryProcessCycleTime(h, &mut c),
        }
    };
    c
}

/// Memory counters of a process handle (zeroed on failure).
fn mem(h: HANDLE) -> PROCESS_MEMORY_COUNTERS {
    // SAFETY: plain-data struct with cb set as the API requires.
    let mut m: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    m.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: valid out-pointer and size.
    unsafe { K32GetProcessMemoryInfo(h, &mut m, m.cb) };
    m
}

/// (resident bytes, peak resident bytes, committed bytes) of a winlinux process.
pub fn mem_of(winpid: u32) -> (u64, u64, u64) {
    let m = if winpid == std::process::id() {
        // SAFETY: pseudo-handle of this process.
        mem(unsafe { GetCurrentProcess() })
    } else {
        match peer::open(winpid, peer::LOOK) {
            Some(h) => mem(h.0),
            None => return (0, 0, 0),
        }
    };
    (
        m.WorkingSetSize as u64,
        m.PeakWorkingSetSize as u64,
        m.PagefileUsage as u64,
    )
}

fn fill(r: &mut Rusage, (u, k): (u64, u64), m: &PROCESS_MEMORY_COUNTERS) {
    r[0] = (u / 10_000_000) as i64;
    r[1] = (u % 10_000_000 / 10) as i64;
    r[2] = (k / 10_000_000) as i64;
    r[3] = (k % 10_000_000 / 10) as i64;
    r[4] = (m.PeakWorkingSetSize / 1024) as i64;
    r[8] = m.PageFaultCount as i64;
}

/// getrusage(who): RUSAGE_SELF 0, RUSAGE_CHILDREN -1, RUSAGE_THREAD 1.
pub fn rusage(who: i32) -> Option<Rusage> {
    let mut r = [0; 18];
    // SAFETY: pseudo-handles of this process / thread.
    let (proc_h, thr_h) = unsafe { (GetCurrentProcess(), GetCurrentThread()) };
    match who {
        0 => {
            let t = exact_times(proc_h, false, &mut PROCESS.lock().unwrap());
            fill(&mut r, t, &mem(proc_h));
        }
        1 => {
            let m = mem(proc_h);
            let mut told = THREAD.get();
            fill(&mut r, exact_times(thr_h, true, &mut told), &m);
            THREAD.set(told);
            r[8] = 0; // shortcut: faults are only counted per process
        }
        -1 => r = *CHILDREN.lock().unwrap(),
        _ => return None,
    }
    Some(r)
}

/// CPU time (user + kernel) of this process, or of its thread with this handle. Counted in
/// cycles: GetProcessTimes moves in steps of 15.6 ms, too coarse for a profiler's timers.
pub fn cpu_time(thread: Option<HANDLE>) -> Duration {
    // SAFETY: the pseudo-handle of this process.
    let me = || unsafe { GetCurrentProcess() };
    let c = cycles(thread.unwrap_or_else(me), thread.is_some());
    Duration::from_secs_f64(c as f64 / tsc_hz())
}

/// CPU time of another process of ours; None once there is nothing to ask.
pub fn cpu_time_of(winpid: u32) -> Option<Duration> {
    let h = peer::open(winpid, peer::LOOK)?;
    Some(Duration::from_secs_f64(
        cycles(h.0, false) as f64 / tsc_hz(),
    ))
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryThreadCycleTime(thread: HANDLE, cycles: *mut u64) -> i32;
    fn QueryProcessCycleTime(process: HANDLE, cycles: *mut u64) -> i32;
}

/// Time stamp counter ticks in a second, the unit of the cycle counts; measured once.
fn tsc_hz() -> f64 {
    static HZ: std::sync::LazyLock<f64> = std::sync::LazyLock::new(|| {
        // SAFETY: reads a counter.
        let now = || unsafe { std::arch::x86_64::_rdtsc() };
        let (t, c) = (Instant::now(), now());
        while t.elapsed() < Duration::from_millis(2) {}
        (now() - c) as f64 / t.elapsed().as_secs_f64()
    });
    *HZ
}

/// User + kernel CPU seconds of this process.
pub fn cpu_secs() -> u64 {
    cpu_time(None).as_secs()
}

/// Records a reaped child (handle still open) in RUSAGE_CHILDREN and returns its own
/// rusage for wait4's 4th argument.
pub fn reaped(h: HANDLE) -> Rusage {
    let mut r = [0; 18];
    fill(&mut r, exact_times(h, false, &mut Told::default()), &mem(h));
    LAST.set(r);
    let mut c = CHILDREN.lock().unwrap();
    let usec = |s: i64, u: i64| s * 1_000_000 + u;
    let ut = usec(c[0], c[1]) + usec(r[0], r[1]);
    let st = usec(c[2], c[3]) + usec(r[2], r[3]);
    let (maxrss, flt) = (c[4].max(r[4]), c[8] + r[8]);
    *c = [0; 18];
    c[..4].copy_from_slice(&[
        ut / 1_000_000,
        ut % 1_000_000,
        st / 1_000_000,
        st % 1_000_000,
    ]);
    (c[4], c[8]) = (maxrss, flt);
    r
}

/// times(): (struct tms in USER_HZ=100 ticks, return value = ticks since boot).
pub fn times() -> ([i64; 4], u64) {
    let tick = |s: i64, us: i64| s * 100 + us / 10_000;
    let me = rusage(0).unwrap_or_default();
    let ch = *CHILDREN.lock().unwrap();
    (
        [
            tick(me[0], me[1]),
            tick(me[2], me[3]),
            tick(ch[0], ch[1]),
            tick(ch[2], ch[3]),
        ],
        crate::timer::mono().as_millis() as u64 / 10,
    )
}

pub(crate) fn sys_getrusage(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let r = crate::rusage::rusage(a[0] as i32).ok_or(EINVAL)?;
    write_val(m, a[1], &r)?;
    ok(0)
}

pub(crate) fn sys_times(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let (tms, ticks) = crate::rusage::times();
    if a[0] != 0 {
        write_val(m, a[0], &tms)?;
    }
    ok(ticks)
}

#[cfg(test)]
mod tests {
    #[test]
    fn times_grow_as_they_are_used() {
        let mut t = super::Told::default();
        assert_eq!(t.update(10, 0), (10, 0));
        assert_eq!(t.update(20, 156), (10, 10)); // a step of Windows: not more than was used
        assert_eq!(t.update(300, 156), (144, 156));
        assert_eq!(t.update(290, 156), (144, 156)); // never back
        assert_eq!(super::Told::default().update(300, 100), (200, 100)); // one look at the end
    }

    #[test]
    fn self_usage_is_live() {
        let t0 = std::time::Instant::now();
        while t0.elapsed().as_millis() < 50 {
            std::hint::black_box(0u64);
        }
        let r = super::rusage(0).unwrap();
        assert!(r[0] * 1_000_000 + r[1] + r[2] * 1_000_000 + r[3] > 0);
        assert!(r[4] > 100, "maxrss {} KiB", r[4]);
        assert!(super::rusage(7).is_none());
        let (rss, peak, _) = super::mem_of(std::process::id());
        assert!(rss > 0 && peak >= rss);
    }
}
