// Timer fixture: alarm + pause, setitimer interval, POSIX timer_create with
// SIGEV_SIGNAL + si_value, timerfd (relative, interval, absolute, poll), signalfd
// (blocked signal read via fd), CLOCK_MONOTONIC consistent across fork, and
// cross-process kill(): handler with si_pid, default-fatal while blocked in read,
// ESRCH for an unknown pid; async injection: tgkill to a thread spinning in pure
// compute runs the handler on that thread, and a process-directed signal blocked by
// main reaches a spinning thread; epoll EPOLLET edges on a pipe (Go's netpoller); the CPU
// timers of more busy threads than there are processors (Go's profiler); overruns of timers
// that start in the past.
// Prints "timers OK" and exits 0.
// The u8 pointer types are ABI-identical to the c_void ones libc declares.
#![allow(suspicious_runtime_symbol_definitions)]
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Ts {
    s: i64,
    ns: i64,
}
#[repr(C)]
struct SigEvent {
    value: u64,
    signo: i32,
    notify: i32,
    pad: [u64; 6],
}
#[repr(C)]
struct PollFd {
    fd: i32,
    ev: i16,
    rev: i16,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn sigprocmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
    fn alarm(s: u32) -> u32;
    fn pause() -> i32;
    fn setitimer(w: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
    fn getitimer(w: i32, cur: *mut [i64; 4]) -> i32;
    fn timer_create(clock: i32, ev: *mut SigEvent, id: *mut usize) -> i32;
    fn timer_settime(id: usize, fl: i32, new: *const [Ts; 2], old: *mut [Ts; 2]) -> i32;
    fn timer_delete(id: usize) -> i32;
    fn timerfd_create(clock: i32, fl: i32) -> i32;
    fn timerfd_settime(fd: i32, fl: i32, new: *const [Ts; 2], old: *mut [Ts; 2]) -> i32;
    fn timerfd_gettime(fd: i32, cur: *mut [Ts; 2]) -> i32;
    fn signalfd(fd: i32, mask: *const [u64; 16], fl: i32) -> i32;
    fn pthread_getcpuclockid(t: usize, c: *mut i32) -> i32;
    fn pthread_self() -> usize;
    fn clock_gettime(c: i32, t: *mut Ts) -> i32;
    fn clock_getcpuclockid(pid: i32, c: *mut i32) -> i32;
    #[link_name = "read"]
    fn sys_read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn poll(f: *mut PollFd, n: u64, ms: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn getpid() -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn usleep(us: u32) -> i32;
    fn pipe(fds: *mut [i32; 2]) -> i32;
    fn close(fd: i32) -> i32;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn _exit(c: i32) -> !;
    fn syscall(nr: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
    fn pipe2(fds: *mut [i32; 2], fl: i32) -> i32;
    fn epoll_create1(fl: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut EpEv) -> i32;
    fn epoll_wait(ep: i32, ev: *mut EpEv, max: i32, ms: i32) -> i32;
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct EpEv {
    events: u32,
    data: u64,
}

/// Events from one non-blocking epoll_wait on `ep` (0 = nothing ready).
fn ep_events(ep: i32) -> u32 {
    let mut e = [EpEv::default(); 4];
    // SAFETY: e has room for 4 records.
    match unsafe { epoll_wait(ep, e.as_mut_ptr(), 4, 0) } {
        0 => 0,
        1 => e[0].events,
        n => panic!("epoll_wait returned {n}"),
    }
}

fn ep_watch(fd: i32, events: u32) -> i32 {
    // SAFETY: plain syscalls on our own fds.
    unsafe {
        let ep = epoll_create1(0);
        let mut ev = EpEv { events, data: fd as u64 };
        assert_eq!(epoll_ctl(ep, 1, fd, &mut ev), 0);
        ep
    }
}

static ALRM: AtomicI32 = AtomicI32::new(0);
static TVAL: AtomicU64 = AtomicU64::new(0);
static TCODE: AtomicI32 = AtomicI32::new(0);
static FROM: AtomicI32 = AtomicI32::new(0);
static SPIN_TID: AtomicI32 = AtomicI32::new(0);
static HANDLER_TID: AtomicI32 = AtomicI32::new(0);
static STOP: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(sig: i32) {
    // SAFETY: gettid is async-signal-safe.
    HANDLER_TID.store(unsafe { syscall(186) } as i32, SeqCst);
    STOP.store(sig, SeqCst);
}

/// Spawns a thread that spins without syscalls until a handler sets STOP.
fn spinner() -> std::thread::JoinHandle<u64> {
    STOP.store(0, SeqCst);
    SPIN_TID.store(0, SeqCst);
    let h = std::thread::spawn(|| {
        // SAFETY: gettid.
        SPIN_TID.store(unsafe { syscall(186) } as i32, SeqCst);
        let mut x = 0u64;
        while STOP.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            x = x.wrapping_add(1);
        }
        x
    });
    while SPIN_TID.load(SeqCst) == 0 {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(30));
    h
}

extern "C" fn on_alrm(_: i32) {
    ALRM.fetch_add(1, SeqCst);
}
extern "C" fn on_timer(_: i32, info: *const u8, _: *const u8) {
    // SAFETY: the kernel-layout siginfo the engine wrote for this handler.
    unsafe {
        TCODE.store(*(info.add(8) as *const i32), SeqCst);
        TVAL.store(*(info.add(24) as *const u64), SeqCst);
    }
}

extern "C" fn on_term(_: i32, info: *const u8, _: *const u8) {
    // SAFETY: siginfo from the engine; si_pid at offset 16.
    FROM.store(unsafe { *(info.add(16) as *const i32) }, SeqCst);
}

fn handle(sig: i32, f: usize, flags: i32) {
    let a = SigAction { handler: f, mask: [0; 16], flags, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn mono() -> Ts {
    let mut t = Ts::default();
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { clock_gettime(1, &mut t) }, 0);
    t
}

fn ms(t: Ts) -> i64 {
    t.s * 1000 + t.ns / 1_000_000
}

fn read_u64(fd: i32) -> (isize, u64) {
    let mut v = 0u64;
    // SAFETY: 8-byte buffer.
    let n = unsafe { sys_read(fd, &mut v as *mut u64 as *mut u8, 8) };
    (n, v)
}

static IO: AtomicI32 = AtomicI32::new(0);
extern "C" fn on_io(sig: i32) {
    IO.store(sig, SeqCst);
}

/// Errors of the clock calls, and SIGIO with its owner.
fn clocks_and_sigio() {
    // SAFETY: plain libc calls on valid local buffers.
    unsafe {
        let err = || *__errno_location();
        let mut t = Ts::default();
        for bad in [-1, 10, 100] {
            assert_eq!((syscall(229, bad as i64, &mut t), err()), (-1, 22), "getres {bad}");
            assert_eq!((syscall(228, bad as i64, &mut t), err()), (-1, 22), "gettime {bad}");
        }
        for ok in [0, 1, 2, 3, 4, 7, 11] {
            assert_eq!(syscall(229, ok as i64, &mut t), 0, "getres {ok}");
            assert_eq!(syscall(228, ok as i64, &mut t), 0, "gettime {ok}");
        }
        let short = Ts { s: 0, ns: 1 };
        for c in [3i64, 4, 5, 6] {
            assert_eq!((syscall(230, c, 0, &short, 0usize), err()), (-1, 95), "nanosleep {c}");
        }
        // SIGEV_THREAD_ID must name a thread of ours
        let mut ev = SigEvent { value: 0, signo: 10, notify: 4, pad: [999_999; 6] };
        let mut id = 0usize;
        assert_eq!((syscall(222, 1i64, &mut ev, &mut id), err()), (-1, 22));
        assert_eq!((syscall(273, &t, 23usize), err()), (-1, 22), "set_robust_list");

        let mut fd = [0i32; 2];
        assert_eq!(pipe(&mut fd), 0);
        let r = fd[0] as i64;
        let fc = |cmd: i64, arg: i64| syscall(72, r, cmd, arg);
        let me = getpid() as i64;
        assert_eq!((fc(9, 0), fc(11, 0)), (0, 0), "no owner, SIGIO");
        assert_eq!((fc(10, 65), err()), (-1, 22));
        assert_eq!((fc(8, me), fc(9, 0)), (0, me));
        let mut own = [0i32; 2];
        assert_eq!((fc(16, own.as_mut_ptr() as i64), own), (0, [1, me as i32]));
        handle(29, on_io as extern "C" fn(i32) as usize, 0);
        assert_eq!(fc(4, 0x2000), 0, "O_ASYNC");
        assert!(fc(3, 0) & 0x2000 != 0);
        assert_eq!(write(fd[1], b"x".as_ptr(), 1), 1);
        let end = ms(mono()) + 2000;
        while IO.load(SeqCst) == 0 {
            assert!(ms(mono()) < end, "no SIGIO");
            usleep(1000);
        }
        assert_eq!(IO.load(SeqCst), 29);
        assert_eq!(fc(4, 0), 0);
    }
}

/// clock_nanosleep: an absolute time is one of the clock named, and a CPU clock moves only by work.
fn sleeps_by_clock() {
    // SAFETY: plain calls on valid local buffers.
    unsafe {
        let err = || *__errno_location();
        let after = |c: i64, ms: i64| {
            let mut t = Ts::default();
            assert_eq!(syscall(228, c, &mut t), 0, "gettime {c}");
            let ns = t.ns + ms * 1_000_000;
            Ts { s: t.s + ns / 1_000_000_000, ns: ns % 1_000_000_000 }
        };
        handle(14, on_alrm as extern "C" fn(i32) as usize, 0);
        for c in [0i64, 1, 7, 11] {
            alarm(5);
            let (end, t0) = (after(c, 50), mono());
            assert_eq!(syscall(230, c, 1, &end, 0usize), 0, "clock {c} until");
            assert!((49..2000).contains(&(ms(mono()) - ms(t0))), "clock {c}");
        }
        alarm(0);
        let short = Ts { s: 0, ns: 50_000_000 };
        assert_eq!((syscall(230, -2i64, 0, &short, 0usize), err()), (-1, 22), "its own time");
        // nobody works: only the signal ends it
        let mine = !(getpid() as i64) << 3 | 2;
        for c in [2, mine] {
            let mut rest = Ts { s: -7, ns: 0 };
            let t0 = mono();
            alarm(1);
            assert_eq!((syscall(230, c, 0, &short, &mut rest), err()), (-1, 4), "clock {c}");
            assert!(ms(mono()) - ms(t0) >= 900, "clock {c}");
            assert!(rest.s == 0 && (1..=50_000_000).contains(&rest.ns), "{} {}", rest.s, rest.ns);
        }
        let h = spinner();
        alarm(10);
        assert_eq!(syscall(230, 2i64, 0, &short, 0usize), 0, "a thread works");
        assert_eq!(syscall(230, 2i64, 1, &after(2, 50), 0usize), 0, "a thread works, until");
        alarm(0);
        STOP.store(1, SeqCst);
        h.join().unwrap();
        ALRM.store(0, SeqCst);
        STOP.store(0, SeqCst);
    }
}

/// An absolute start that has passed: the expirations since then count as missed.
fn started_long_ago() {
    // SAFETY: plain libc calls with live structures.
    unsafe {
        let now = mono();
        let (then, ms1) = (Ts { s: now.s - 1, ns: now.ns }, Ts { s: 0, ns: 1_000_000 });
        // (a machine that has only just started has no such time)
        if then.s < 0 {
            return;
        }
        let fd = timerfd_create(1, 0);
        assert_eq!(timerfd_settime(fd, 1, &[ms1, then], std::ptr::null_mut()), 0);
        let n = read_u64(fd).1;
        assert!((1000..60_000).contains(&n), "timerfd: {n}");
        close(fd);

        let mut set = [0u64; 16];
        set[0] = 1 << (40 - 1);
        sigprocmask(0, &set, std::ptr::null_mut());
        let mut ev = SigEvent { value: 0, signo: 40, notify: 0, pad: [0; 6] };
        let mut id = 0;
        assert_eq!(timer_create(1, &mut ev, &mut id), 0);
        let take = || {
            let mut info = [0i32; 32];
            let wait = Ts { s: 5, ns: 0 };
            assert_eq!(syscall(128, &set, &mut info, &wait, 8usize), 40);
            (info[5], syscall(225, id) as i32) // si_overrun, timer_getoverrun
        };
        assert_eq!(syscall(225, id), 0);
        assert_eq!(timer_settime(id, 1, &[Ts { s: 0, ns: 100_000_000 }, then], std::ptr::null_mut()), 0);
        let (a, b) = take();
        assert!((10..600).contains(&a) && a == b, "overruns {a} {b}");
        // more than the counter holds
        assert_eq!(timer_settime(id, 1, &[Ts { s: 0, ns: 1 }, Ts { s: 0, ns: 1 }], std::ptr::null_mut()), 0);
        usleep(20_000);
        // an interval of 1 ns: stop it before the signal is looked at
        let off = Ts::default();
        let long = now.s > 3; // up for more than 2^31 ns
        let got = take();
        assert_eq!(timer_settime(id, 0, &[off, off], std::ptr::null_mut()), 0);
        assert!(!long || got == (i32::MAX, i32::MAX), "overruns {got:?}");
        assert_eq!(timer_delete(id), 0);
        let none = Ts::default();
        while syscall(128, &set, 0usize, &none, 8usize) == 40 {}
        sigprocmask(1, &set, std::ptr::null_mut());
    }
}

/// O_ASYNC: each write to a pipe is told, also one that follows the read of the last at once.
fn sigio_each_write() {
    // SAFETY: plain libc calls on valid local buffers.
    unsafe {
        let mut fd = [0i32; 2];
        assert_eq!(pipe(&mut fd), 0);
        handle(29, on_io as extern "C" fn(i32) as usize, 0);
        assert_eq!(syscall(72, fd[0] as i64, 8i64, getpid() as i64), 0);
        assert_eq!(syscall(72, fd[0] as i64, 4i64, 0x2000i64), 0);
        for i in 0..50 {
            IO.store(0, SeqCst);
            assert_eq!(write(fd[1], b"x".as_ptr(), 1), 1);
            let end = ms(mono()) + 2000;
            while IO.load(SeqCst) == 0 {
                assert!(ms(mono()) < end, "no SIGIO for write {i}");
                std::hint::spin_loop();
            }
            let mut b = [0u8; 1];
            assert_eq!(sys_read(fd[0], b.as_mut_ptr(), 1), 1);
        }
        assert_eq!(syscall(72, fd[0] as i64, 4i64, 0i64), 0);
        close(fd[0]);
        close(fd[1]);
    }
}

static PROF: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_prof(_: i32) {
    PROF.fetch_add(1, SeqCst);
}

/// Two busy threads a processor, each with a timer of 10 ms of its own CPU time: a signal
/// for most of those (Linux: for all).
fn thread_cpu_timers() {
    handle(27, on_prof as extern "C" fn(i32) as usize, 0);
    let threads = 2 * std::thread::available_parallelism().unwrap().get();
    let used = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                // SAFETY: plain calls with live structures.
                unsafe {
                    let tid = syscall(186) as u64; // SIGEV_THREAD_ID keeps it behind notify
                    let mut ev = SigEvent { value: 0, signo: 27, notify: 4, pad: [0; 6] };
                    ev.pad[0] = tid;
                    let mut id = 0;
                    assert_eq!(timer_create(3, &mut ev, &mut id), 0);
                    let ten = Ts { s: 0, ns: 10_000_000 };
                    assert_eq!(timer_settime(id, 0, &[ten, ten], std::ptr::null_mut()), 0);
                    let end = ms(mono()) + 1500;
                    // pure computation: in a system call the signal is taken at its end
                    while ms(mono()) < end {
                        for i in 0..1_000_000u64 {
                            std::hint::black_box(i);
                        }
                    }
                    let mut t = Ts::default();
                    assert_eq!(clock_gettime(3, &mut t), 0);
                    used.fetch_add(ms(t) as u64, SeqCst);
                    assert_eq!(timer_delete(id), 0);
                }
            });
        }
    });
    let (signals, periods) = (PROF.load(SeqCst), used.load(SeqCst) / 10);
    assert!(2 * signals > periods, "{signals} signals for {periods} periods");
    handle(27, 0, 0);
}

/// The CPU clock of another process (clock_getcpuclockid): it runs while that one computes, and
/// is gone with it.
fn childs_cpu_clock() {
    // SAFETY: the child only computes until it is killed; valid out-pointers.
    unsafe {
        let pid = fork();
        if pid == 0 {
            loop {
                std::hint::black_box(0);
            }
        }
        let mut id = 0;
        assert_eq!(clock_getcpuclockid(pid, &mut id), 0);
        let mut t = Ts::default();
        let end = ms(mono()) + 10_000;
        loop {
            assert_eq!(clock_gettime(id, &mut t), 0, "the child's clock");
            if ms(t) >= 50 {
                break;
            }
            assert!(ms(mono()) < end, "the child's clock does not run");
            usleep(5_000);
        }
        assert_eq!(kill(pid, 9), 0);
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(clock_getcpuclockid(pid, &mut id), 3); // ESRCH
    }
}

fn main() {
    childs_cpu_clock();
    thread_cpu_timers();
    clocks_and_sigio();
    sleeps_by_clock();
    sigio_each_write();
    started_long_ago();
    // SAFETY: plain libc calls on valid local buffers throughout.
    unsafe {
        // 1. alarm + pause -> EINTR after the handler ran; alarm(0) returns the rest.
        handle(14, on_alrm as extern "C" fn(i32) as usize, 0);
        assert_eq!(alarm(1), 0);
        let t0 = mono();
        assert_eq!(pause(), -1);
        assert_eq!(*__errno_location(), 4);
        let dt = ms(mono()) - ms(t0);
        assert!((900..2000).contains(&dt), "alarm took {dt} ms");
        assert_eq!(ALRM.load(SeqCst), 1);
        assert_eq!(alarm(5), 0);
        let left = alarm(0);
        assert!(left == 5 || left == 4, "alarm left {left}");

        // CPU clocks count work, not time: of the process, the thread, and by thread id
        let mut ids = [2, 3, 0];
        assert_eq!(pthread_getcpuclockid(pthread_self(), &mut ids[2]), 0);
        let cpu = |c| {
            let mut t = Ts::default();
            assert_eq!(clock_gettime(c, &mut t), 0, "clock {c}");
            ms(t)
        };
        let before = ids.map(cpu);
        usleep(200_000);
        for (c, b) in ids.into_iter().zip(before) {
            assert!(cpu(c) - b < 100, "clock {c} ran while asleep");
            let end = ms(mono()) + 5000;
            while cpu(c) - b < 50 {
                assert!(ms(mono()) < end, "clock {c} does not run");
            }
        }

        // 2. setitimer: 20 ms interval fires repeatedly; getitimer sees the interval.
        let it = [0, 20_000, 0, 20_000];
        assert_eq!(setitimer(0, &it, std::ptr::null_mut()), 0);
        let mut cur = [0i64; 4];
        assert_eq!(getitimer(0, &mut cur), 0);
        assert_eq!(cur[1], 20_000);
        for _ in 0..20 {
            usleep(10_000);
        }
        assert_eq!(setitimer(0, &[0; 4], std::ptr::null_mut()), 0);
        let n = ALRM.load(SeqCst);
        assert!(n >= 4, "itimer fired {n} times");
        usleep(60_000);
        assert_eq!(ALRM.load(SeqCst), n, "disarmed itimer still fired");

        // a timer on CPU time fires once a period, as a profiler counts on
        let mut ev = SigEvent { value: 0, signo: 14, notify: 0, pad: [0; 6] };
        let mut id = 0usize;
        assert_eq!(timer_create(3, &mut ev, &mut id), 0);
        let spec = [Ts { s: 0, ns: 10_000_000 }; 2];
        let before = (ALRM.load(SeqCst), cpu(3));
        assert_eq!(timer_settime(id, 0, &spec, std::ptr::null_mut()), 0);
        while cpu(3) - before.1 < 500 {}
        assert_eq!(timer_delete(id), 0);
        let n = ALRM.load(SeqCst) - before.0;
        assert!((38..=55).contains(&n), "{n} expirations in 500 ms of CPU time");

        // 3. POSIX timer, SIGEV_SIGNAL SIGUSR1 with a value; SA_SIGINFO sees SI_TIMER.
        handle(10, on_timer as extern "C" fn(i32, *const u8, *const u8) as usize, 4);
        let mut ev = SigEvent { value: 0xfeed, signo: 10, notify: 0, pad: [0; 6] };
        let mut id = 0usize;
        assert_eq!(timer_create(1, &mut ev, &mut id), 0);
        let spec = [Ts::default(), Ts { s: 0, ns: 30_000_000 }];
        assert_eq!(timer_settime(id, 0, &spec, std::ptr::null_mut()), 0);
        for _ in 0..50 {
            if TVAL.load(SeqCst) != 0 {
                break;
            }
            usleep(5_000);
        }
        assert_eq!(TVAL.load(SeqCst), 0xfeed);
        assert_eq!(TCODE.load(SeqCst), -2); // SI_TIMER
        assert_eq!(timer_delete(id), 0);

        // 4. timerfd: relative interval, gettime, absolute, poll, nonblock EAGAIN.
        let fd = timerfd_create(1, 0o4000); // TFD_NONBLOCK
        assert!(fd >= 0);
        assert_eq!(read_u64(fd).0, -1);
        assert_eq!(*__errno_location(), 11);
        let spec = [Ts { s: 0, ns: 10_000_000 }, Ts { s: 0, ns: 10_000_000 }];
        assert_eq!(timerfd_settime(fd, 0, &spec, std::ptr::null_mut()), 0);
        let mut g = [Ts::default(); 2];
        assert_eq!(timerfd_gettime(fd, &mut g), 0);
        assert_eq!(g[0].ns, 10_000_000);
        let mut pf = PollFd { fd, ev: 1, rev: 0 };
        assert_eq!(poll(&mut pf, 1, 1000), 1);
        usleep(35_000);
        let (n, v) = read_u64(fd);
        assert!(n == 8 && v >= 3, "timerfd expirations {v}");
        let mut abs = mono();
        abs.ns += 20_000_000;
        if abs.ns >= 1_000_000_000 {
            abs.s += 1;
            abs.ns -= 1_000_000_000;
        }
        let t0 = mono();
        assert_eq!(timerfd_settime(fd, 1, &[Ts::default(), abs], std::ptr::null_mut()), 0);
        assert_eq!(poll(&mut pf, 1, 1000), 1);
        let dt = ms(mono()) - ms(t0);
        assert!((10..500).contains(&dt), "abs timerfd after {dt} ms");
        assert_eq!(read_u64(fd), (8, 1));

        // 5. signalfd: SIGUSR2 blocked, raised by kill(), read from the fd.
        let mut set = [0u64; 16];
        set[0] = 1 << (12 - 1);
        assert_eq!(sigprocmask(0, &set, std::ptr::null_mut()), 0); // SIG_BLOCK
        let sfd = signalfd(-1, &set, 0o4000);
        assert!(sfd >= 0);
        let mut buf = [0u8; 128];
        assert_eq!(sys_read(sfd, buf.as_mut_ptr(), 128), -1);
        assert_eq!(kill(getpid(), 12), 0);
        let mut pf = PollFd { fd: sfd, ev: 1, rev: 0 };
        assert_eq!(poll(&mut pf, 1, 1000), 1);
        assert_eq!(sys_read(sfd, buf.as_mut_ptr(), 128), 128);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 12);
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), getpid() as u32);

        // 6. CLOCK_MONOTONIC is one clock for parent and child.
        let before = ms(mono());
        let pid = fork();
        if pid == 0 {
            _exit(if ms(mono()) >= before { 0 } else { 1 });
        }
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "child monotonic clock went backwards");

        // 7. Cross-process kill: SIGTERM handler sees the sender's pid.
        let mut p = [0i32; 2];
        assert_eq!(pipe(&mut p), 0);
        let me = getpid();
        let pid = fork();
        if pid == 0 {
            handle(15, on_term as extern "C" fn(i32, *const u8, *const u8) as usize, 4);
            write(p[1], b"r".as_ptr(), 1);
            while FROM.load(SeqCst) == 0 {
                pause();
            }
            _exit(if FROM.load(SeqCst) == me { 33 } else { 34 });
        }
        let mut b = 0u8;
        assert_eq!(sys_read(p[0], &mut b, 1), 1);
        assert_eq!(kill(pid, 15), 0);
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 33 << 8, "SIGTERM handler in child");
        // Default action while the child is blocked in a pipe read: killed by 15.
        let pid = fork();
        if pid == 0 {
            sys_read(p[0], &mut b, 1);
            _exit(0);
        }
        usleep(200_000);
        assert_eq!(kill(pid, 15), 0);
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st & 0x7f, 15, "blocked child not killed by SIGTERM");
        assert_eq!(kill(0x7ff0_0000, 0), -1);
        assert_eq!(*__errno_location(), 3); // ESRCH

        // 8. Async injection. A hang here is the failure mode: SIGALRM (default
        // action) ends the process after 5 s instead of hanging the gate.
        let dfl = SigAction { handler: 0, mask: [0; 16], flags: 0, restorer: 0 };
        sigaction(14, &dfl, std::ptr::null_mut());
        alarm(5);
        handle(40, on_stop as extern "C" fn(i32) as usize, 0);
        handle(41, on_stop as extern "C" fn(i32) as usize, 0);
        let h = spinner();
        let tid = SPIN_TID.load(SeqCst);
        assert_eq!(syscall(234, getpid() as i64, tid as i64, 40i64), 0);
        assert!(h.join().unwrap() > 0);
        assert_eq!((STOP.load(SeqCst), HANDLER_TID.load(SeqCst)), (40, tid), "tgkill handler thread");
        // Process-directed, blocked in main: only the spinning thread can take it.
        let h = spinner();
        let mut set = [0u64; 16];
        set[0] = 1 << (41 - 1);
        assert_eq!(sigprocmask(0, &set, std::ptr::null_mut()), 0);
        assert_eq!(kill(getpid(), 41), 0);
        assert!(h.join().unwrap() > 0);
        assert_eq!((STOP.load(SeqCst), HANDLER_TID.load(SeqCst)), (41, SPIN_TID.load(SeqCst)));
        assert_eq!(sigprocmask(1, &set, std::ptr::null_mut()), 0); // SIG_UNBLOCK
        alarm(0);

        // 9. EPOLLET (1<<31) on a non-blocking pipe: an edge fires once; it fires
        // again only after new data following EAGAIN. Level interests repeat.
        let mut fds = [0; 2];
        assert_eq!(pipe2(&mut fds, 0o4000), 0); // O_NONBLOCK
        let (r, w) = (fds[0], fds[1]);
        let et = 1u32 << 31;
        let ep_w = ep_watch(w, 4 | et);
        assert_eq!(ep_events(ep_w), 4, "ET writable once");
        assert_eq!(ep_events(ep_w), 0, "ET writable not repeated (Go netpoll spin)");
        let ep_r = ep_watch(r, 1 | et);
        let ep_lt = ep_watch(r, 1);
        assert_eq!(ep_events(ep_r), 0);
        assert_eq!(write(w, b"ab".as_ptr(), 2), 2);
        assert_eq!(ep_events(ep_r), 1, "ET readable edge");
        assert_eq!(ep_events(ep_r), 0, "ET edge not repeated");
        assert_eq!((ep_events(ep_lt), ep_events(ep_lt)), (1, 1), "LT repeats");
        let mut b = [0u8; 8];
        assert_eq!(sys_read(r, b.as_mut_ptr(), 8), 2);
        assert_eq!(sys_read(r, b.as_mut_ptr(), 8), -1); // EAGAIN re-arms the edge
        assert_eq!(ep_events(ep_r), 0);
        assert_eq!(write(w, b"c".as_ptr(), 1), 1);
        assert_eq!(ep_events(ep_r), 1, "ET edge after EAGAIN + new data");
    }
    println!("timers OK");
}
