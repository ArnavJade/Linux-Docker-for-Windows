// futex fixture (B-G8/B-G9): requeue-then-timeout leaves no stale waiter, FUTEX_WAKE_OP,
// waits and wakes between processes (their latency and the counts they return),
// PI ops with Linux TID-word semantics (FUTEX_WAITERS, OWNER_DIED, EDEADLK, ESRCH,
// EPERM, ETIMEDOUT, handover) and a contended musl PTHREAD_PRIO_INHERIT mutex.
// robust mutexes whose owner died (EOWNERDEAD), exact counts and order of shared wake-ups,
// of processes and of threads. Prints "futex_ops OK".
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::Duration;

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
    fn mmap(a: *mut u8, n: usize, prot: i32, fl: i32, fd: i32, off: i64) -> *mut u8;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn pthread_mutexattr_init(a: *mut [u32; 2]) -> i32;
    fn pthread_mutexattr_setprotocol(a: *mut [u32; 2], p: i32) -> i32;
    fn pthread_mutex_init(m: *mut [u64; 5], a: *const [u32; 2]) -> i32;
    fn pthread_mutex_lock(m: *mut [u64; 5]) -> i32;
    fn pthread_mutex_unlock(m: *mut [u64; 5]) -> i32;
    fn pthread_mutexattr_setrobust(a: *mut [u32; 2], r: i32) -> i32;
    fn pthread_mutexattr_setpshared(a: *mut [u32; 2], s: i32) -> i32;
    fn pthread_mutex_consistent(m: *mut [u64; 5]) -> i32;
}

const SYS_FUTEX: i64 = 202;
const NT: *const Ts = std::ptr::null();
const NW: *const AtomicU32 = std::ptr::null();
const SYS_GETTID: i64 = 186;
const WAIT: i64 = 0;
const WAKE: i64 = 1;
const CMP_REQUEUE: i64 = 4;
const WAKE_OP: i64 = 5;
const LOCK_PI: i64 = 6;
const UNLOCK_PI: i64 = 7;
const TRYLOCK_PI: i64 = 8;
const PRIVATE: i64 = 128;
const WAITERS: u32 = 0x8000_0000;
const OWNER_DIED: u32 = 0x4000_0000;
const EAGAIN: i32 = 11;
const ESRCH: i32 = 3;
const EPERM: i32 = 1;
const EDEADLK: i32 = 35;
const ETIMEDOUT: i32 = 110;

#[repr(C)]
struct Ts {
    sec: i64,
    nsec: i64,
}

/// futex(2); Ok(ret) or Err(errno).
fn futex(w: &AtomicU32, op: i64, val: u32, ts: *const Ts, w2: *const AtomicU32, val3: u32) -> Result<i64, i32> {
    // SAFETY: raw futex syscall on live words.
    let r = unsafe { syscall(SYS_FUTEX, w.as_ptr(), op | PRIVATE, val, ts, w2, val3) };
    if r < 0 {
        // SAFETY: musl thread-local errno.
        Err(unsafe { *__errno_location() })
    } else {
        Ok(r)
    }
}

fn tid() -> u32 {
    // SAFETY: gettid has no arguments.
    unsafe { syscall(SYS_GETTID) as u32 }
}

fn leak<T>(v: T) -> &'static T {
    Box::leak(Box::new(v))
}

fn until(f: impl Fn() -> bool) {
    for _ in 0..5000 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("condition not reached");
}

fn requeue_timeout() {
    let (a, b) = (leak(AtomicU32::new(0)), leak(AtomicU32::new(0)));
    let t = std::thread::spawn(move || {
        let ts = Ts { sec: 0, nsec: 200_000_000 };
        futex(a, WAIT, 0, &ts, std::ptr::null(), 0)
    });
    // wake 0, requeue 1 from a to b (retry until the waiter is queued)
    until(|| futex(a, CMP_REQUEUE, 0, 1 as *const Ts, b, 0) == Ok(1));
    assert_eq!(t.join().unwrap(), Err(ETIMEDOUT), "requeued waiter must time out");
    assert_eq!(futex(b, WAKE, 1, std::ptr::null(), std::ptr::null(), 0), Ok(0), "stale waiter");
}

fn wake_op() {
    let (a, b) = (leak(AtomicU32::new(0)), leak(AtomicU32::new(0)));
    let ta = std::thread::spawn(move || futex(a, WAIT, 0, std::ptr::null(), std::ptr::null(), 0));
    let tb = std::thread::spawn(move || futex(b, WAIT, 0, std::ptr::null(), std::ptr::null(), 0));
    std::thread::sleep(Duration::from_millis(100)); // both queued
    // FUTEX_OP(SET, 1, CMP_EQ, 0): *b = 1; wake 1 on a; old *b == 0 -> wake 1 on b
    let op = (1 << 12) | 0;
    assert_eq!(futex(a, WAKE_OP, 1, 1 as *const Ts, b, op), Ok(2));
    assert_eq!(b.load(SeqCst), 1);
    assert_eq!(ta.join().unwrap(), Ok(0));
    assert_eq!(tb.join().unwrap(), Ok(0));
}

fn pi_ops() {
    let w = leak(AtomicU32::new(0));
    let me = tid();
    assert_eq!(futex(w, LOCK_PI, 0, NT, NW, 0), Ok(0));
    assert_eq!(w.load(SeqCst), me);
    assert_eq!(futex(w, TRYLOCK_PI, 0, NT, NW, 0), Err(EDEADLK));
    assert_eq!(futex(w, LOCK_PI, 0, NT, NW, 0), Err(EDEADLK));
    let got = leak(AtomicI32::new(0));
    let t = std::thread::spawn(move || {
        assert_eq!(futex(w, TRYLOCK_PI, 0, NT, NW, 0), Err(EAGAIN));
        assert_eq!(futex(w, UNLOCK_PI, 0, NT, NW, 0), Err(EPERM));
        // absolute CLOCK_REALTIME timeout in the past -> ETIMEDOUT at once
        let ts = Ts { sec: 1, nsec: 0 };
        assert_eq!(futex(w, LOCK_PI, 0, &ts, NW, 0), Err(ETIMEDOUT));
        assert_eq!(futex(w, LOCK_PI, 0, NT, NW, 0), Ok(0));
        got.store(1, SeqCst);
        let v = w.load(SeqCst);
        assert_eq!(futex(w, UNLOCK_PI, 0, NT, NW, 0), Ok(0));
        v
    });
    until(|| w.load(SeqCst) & WAITERS != 0);
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(got.load(SeqCst), 0);
    assert_eq!(futex(w, UNLOCK_PI, 0, NT, NW, 0), Ok(0));
    let v = t.join().unwrap();
    assert_eq!(v & WAITERS, WAITERS, "handover sets FUTEX_WAITERS");
    assert_ne!(v & 0x3fff_ffff, me);
    assert_eq!(w.load(SeqCst), 0);
    // owner died: tid 0 + OWNER_DIED -> taken, bit kept (glibc: EOWNERDEAD)
    w.store(OWNER_DIED, SeqCst);
    assert_eq!(futex(w, LOCK_PI, 0, NT, NW, 0), Ok(0));
    assert_eq!(w.load(SeqCst), me | OWNER_DIED);
    assert_eq!(futex(w, UNLOCK_PI, 0, NT, NW, 0), Ok(0));
    // owner tid that does not exist
    w.store(0x2abcdef, SeqCst);
    assert_eq!(futex(w, LOCK_PI, 0, NT, NW, 0), Err(ESRCH));
}

fn pi_mutex() {
    static mut M: [u64; 5] = [0; 5];
    static N: AtomicU32 = AtomicU32::new(0);
    let mut a = [0u32; 2];
    // SAFETY: attr and mutex are valid storage (musl sizes: 4 and 40 bytes).
    unsafe {
        assert_eq!(pthread_mutexattr_init(&mut a), 0);
        assert_eq!(pthread_mutexattr_setprotocol(&mut a, 1), 0); // PTHREAD_PRIO_INHERIT
        assert_eq!(pthread_mutex_init(&raw mut M, &a), 0);
    }
    let ts: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..5000 {
                    // SAFETY: initialised mutex shared by the threads.
                    unsafe { assert_eq!(pthread_mutex_lock(&raw mut M), 0) };
                    let v = N.load(SeqCst);
                    std::hint::spin_loop();
                    N.store(v + 1, SeqCst);
                    // SAFETY: we hold it.
                    unsafe { assert_eq!(pthread_mutex_unlock(&raw mut M), 0) };
                }
            })
        })
        .collect();
    for t in ts {
        t.join().unwrap();
    }
    assert_eq!(N.load(SeqCst), 20000);
}

/// Futex on memory shared with forked children (no PRIVATE flag).
fn shared(w: &AtomicU32, op: i64, val: u32, ts: *const Ts) -> i64 {
    // SAFETY: raw futex syscall on a live word.
    unsafe { syscall(SYS_FUTEX, w.as_ptr(), op, val, ts, NW, 0) }
}

fn between_processes() {
    // SAFETY: fresh MAP_SHARED | MAP_ANONYMOUS page, used through atomics only.
    let m: &'static [AtomicU32; 64] = unsafe {
        let p = mmap(std::ptr::null_mut(), 4096, 3, 0x21, -1, 0);
        &*(p as *const [AtomicU32; 64])
    };
    let spawn = |f: &dyn Fn()| {
        // SAFETY: the child runs `f` and exits.
        let pid = unsafe { fork() };
        if pid == 0 {
            f();
            unsafe { _exit(0) };
        }
        pid
    };
    let join = |pid| {
        let mut st = -1;
        // SAFETY: waits for our own child.
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        assert_eq!(st, 0);
    };
    // hand a word back and forth: each step needs a wake from the other process
    const ROUNDS: u32 = 500;
    let turn = |me: u32| {
        for i in 0..ROUNDS {
            let want = i * 2 + me;
            loop {
                let v = m[0].load(SeqCst);
                if v == want {
                    break;
                }
                shared(&m[0], WAIT, v, NT);
            }
            m[0].store(want + 1, SeqCst);
            shared(&m[0], WAKE, 1, NT);
        }
    };
    let c = spawn(&|| turn(1));
    let t = std::time::Instant::now();
    turn(0);
    join(c);
    let each = t.elapsed() / ROUNDS;
    println!("round trip between processes: {each:?}");
    assert!(each < Duration::from_millis(1), "{each:?}");

    // three children wait: a wake tells how many it woke, and leaves nobody behind
    let kids: Vec<_> = (0..3)
        .map(|_| {
            spawn(&|| {
                m[2].fetch_add(1, SeqCst);
                while m[1].load(SeqCst) == 0 {
                    shared(&m[1], WAIT, 0, NT);
                }
            })
        })
        .collect();
    until(|| m[2].load(SeqCst) == 3);
    std::thread::sleep(Duration::from_millis(100));
    m[1].store(1, SeqCst);
    assert_eq!(shared(&m[1], WAKE, i32::MAX as u32, NT), 3);
    kids.into_iter().for_each(join);
    assert_eq!(shared(&m[1], WAKE, 1, NT), 0);
    // CMP_REQUEUE: of three, one wakes and two move to the second word, still asleep
    let kids: Vec<_> = (0..3)
        .map(|_| {
            spawn(&|| {
                m[6].fetch_add(1, SeqCst);
                let ts = Ts { sec: 10, nsec: 0 };
                if shared(&m[4], WAIT, 0, &ts) != 0 {
                    // SAFETY: the child gives up.
                    unsafe { _exit(1) };
                }
            })
        })
        .collect();
    until(|| m[6].load(SeqCst) == 3);
    std::thread::sleep(Duration::from_millis(100));
    // SAFETY: raw futex syscall on live words; val2 = 2, val3 = the value of the first.
    let n = unsafe { syscall(SYS_FUTEX, m[4].as_ptr(), CMP_REQUEUE, 1u32, 2usize, m[5].as_ptr(), 0u32) };
    assert_eq!(n, 3, "woken and requeued");
    assert_eq!(shared(&m[4], WAKE, 10, NT), 0);
    assert_eq!(shared(&m[5], WAKE, 10, NT), 2);
    kids.into_iter().for_each(join);
    // a waiter that timed out is not counted
    let ts = Ts { sec: 0, nsec: 20_000_000 };
    assert_eq!(shared(&m[3], WAIT, 0, &ts), -1);
    assert_eq!(shared(&m[3], WAKE, 1, NT), 0);
}

/// Shared words: FUTEX_WAKE wakes as many as it was told to, the first to come first, and
/// tells how many. Programs that wait for others that way (LTP) add the answers up.
fn exact_counts() {
    // SAFETY: fresh MAP_SHARED | MAP_ANONYMOUS pages, used through atomics only.
    let page = || unsafe { &*(mmap(std::ptr::null_mut(), 4096, 3, 0x21, -1, 0) as *const [AtomicU32; 64]) };
    let (m, other): (&'static [AtomicU32; 64], &'static [AtomicU32; 64]) = (page(), page());
    // m[1]: how many wait or are about to; m[2 + i]: child i was woken
    let kids: Vec<i32> = (0..5usize)
        .map(|i| {
            // SAFETY: the child waits, tells and exits.
            let pid = unsafe { fork() };
            if pid == 0 {
                m[1].fetch_add(1, SeqCst);
                let ts = Ts { sec: 20, nsec: 0 };
                // FUTEX_WAIT_BITSET (absolute, so no timeout) for the last, bit 1
                let r = match i {
                    4 => unsafe { syscall(SYS_FUTEX, m[0].as_ptr(), 9i64, 0u32, NT, NW, 2u32) },
                    _ => shared(&m[0], WAIT, 0, &ts),
                };
                m[2 + i].store(1, SeqCst);
                // SAFETY: plain exit.
                unsafe { _exit((r != 0) as i32) };
            }
            until(|| m[1].load(SeqCst) == i as u32 + 1);
            std::thread::sleep(Duration::from_millis(50)); // asleep: the next one is behind it
            pid
        })
        .collect();
    let woken = || (0..5).map(|i| m[2 + i].load(SeqCst)).collect::<Vec<_>>();
    let settle = || std::thread::sleep(Duration::from_millis(100));
    assert_eq!(shared(&other[0], WAKE, 9, NT), 0, "another mapping, the same offset");
    let bits = |b: u32| unsafe { syscall(SYS_FUTEX, m[0].as_ptr(), 10i64, 9u32, NT, NW, b) };
    let op = |cmparg: u32| unsafe {
        // *m[10] |= 0; wake 1 of m[11], and if the old value was `cmparg` 1 of m[0]
        syscall(SYS_FUTEX, m[11].as_ptr(), WAKE_OP, 1u32, 1usize, m[10].as_ptr(), 2 << 28 | cmparg)
    };
    assert_eq!(op(1), 0);
    settle();
    assert_eq!(woken(), [0; 5]);
    assert_eq!(shared(&m[0], WAKE, 1, NT), 1);
    settle();
    assert_eq!(woken(), [1, 0, 0, 0, 0]);
    assert_eq!(shared(&m[0], WAKE, 2, NT), 2);
    settle();
    assert_eq!(woken(), [1, 1, 1, 0, 0]);
    assert_eq!(bits(4), 1, "the one that waits for any bit");
    settle();
    assert_eq!(woken(), [1, 1, 1, 1, 0]);
    assert_eq!((bits(4), bits(3), bits(3)), (0, 1, 0));
    for pid in kids {
        let mut st = -1;
        // SAFETY: waits for our own child.
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        assert_eq!(st, 0);
    }
    // threads of one process: each round wakes until all were counted, and none is left over
    const THREADS: u32 = 4;
    for round in 0..300u32 {
        let w = &m[20];
        let all: Vec<_> = (0..THREADS)
            .map(|_| {
                std::thread::spawn(move || {
                    let ts = Ts { sec: 10, nsec: 0 };
                    shared(w, WAIT, 0, &ts)
                })
            })
            .collect();
        let (mut sum, end) = (0, std::time::Instant::now() + Duration::from_secs(10));
        while sum < THREADS as i64 {
            assert!(std::time::Instant::now() < end, "round {round}: {sum} counted");
            sum += shared(w, WAKE, THREADS - sum as u32, NT);
            std::thread::yield_now();
        }
        assert_eq!(sum, THREADS as i64);
        assert!(all.into_iter().all(|t| t.join().unwrap() == 0), "round {round}");
    }
    // the robust list of another user's process is not to be seen
    // SAFETY: the child drops its rights, asks for the list of init (us) and exits.
    unsafe {
        let me = std::process::id();
        let pid = fork();
        if pid == 0 {
            let (mut head, mut len) = (0usize, 0usize);
            let own = syscall(274, 0i64, &mut head, &mut len);
            let ids = syscall(119, 1i64, 1i64, 1i64) | syscall(117, 1i64, 1i64, 1i64);
            let r = syscall(274, me as i64, &mut head, &mut len);
            _exit(!(own == 0 && ids == 0 && r == -1 && *__errno_location() == EPERM) as i32);
        }
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "get_robust_list");
    }
}

/// Robust mutexes: the next one to lock learns that the owner died (EOWNERDEAD).
fn robust() {
    const EOWNERDEAD: i32 = 130;
    let new = |m: *mut [u64; 5], pi: i32| unsafe {
        let mut a = [0u32; 2];
        assert_eq!(pthread_mutexattr_init(&mut a), 0);
        assert_eq!(pthread_mutexattr_setrobust(&mut a, 1), 0);
        assert_eq!(pthread_mutexattr_setpshared(&mut a, 1), 0);
        assert_eq!(pthread_mutexattr_setprotocol(&mut a, pi), 0);
        assert_eq!(pthread_mutex_init(m, &a), 0);
    };
    // locks as the one after a dead owner, and repairs
    let take = |m: *mut [u64; 5]| unsafe {
        assert_eq!(pthread_mutex_lock(m), EOWNERDEAD);
        assert_eq!(pthread_mutex_consistent(m), 0);
        assert_eq!(pthread_mutex_unlock(m), 0);
        assert_eq!(pthread_mutex_lock(m), 0);
        assert_eq!(pthread_mutex_unlock(m), 0);
    };
    // SAFETY: a new shared anonymous mapping of one page, used only here.
    let page = unsafe { mmap(std::ptr::null_mut(), 4096, 3, 0x21, -1, 0) };
    let held = page.wrapping_add(2048) as *mut AtomicU32;
    // SAFETY: zeroed, aligned, lives until the process ends.
    let held = unsafe { &*held };
    for pi in [0, 1] {
        // another process ends with two locks, while we wait
        let m = page as *mut [u64; 5];
        let m2 = m.wrapping_add(1);
        new(m, pi);
        new(m2, pi);
        held.store(0, SeqCst);
        // SAFETY: the child uses only async-signal-safe calls and the mutexes.
        let c = unsafe { fork() };
        if c == 0 {
            unsafe {
                pthread_mutex_lock(m);
                pthread_mutex_lock(m2);
                held.store(1, SeqCst);
                std::thread::sleep(Duration::from_millis(200));
                _exit(0)
            }
        }
        until(|| held.load(SeqCst) == 1);
        take(m);
        take(m2);
        let mut st = 0;
        // SAFETY: waits for our own child.
        assert_eq!(unsafe { waitpid(c, &mut st, 0) }, c);
        // a thread ends without pthread_exit, which would do it itself
        let m = page.wrapping_add(1024) as *mut [u64; 5];
        new(m, pi);
        held.store(0, SeqCst);
        let at = m as usize;
        std::thread::spawn(move || unsafe {
            pthread_mutex_lock(at as *mut [u64; 5]);
            (*((at & !4095) as *const AtomicU32).add(512)).store(1, SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            syscall(60, 0); // exit
        });
        until(|| held.load(SeqCst) == 1);
        take(m);
    }
    let (mut head, mut len) = (0u64, 0u64);
    // SAFETY: valid pointers.
    unsafe {
        assert_eq!(syscall(274, 0, &mut head, &mut len), 0);
        assert_eq!(len, 24);
        let mine = syscall(SYS_GETTID);
        let mut again = 0u64;
        assert_eq!(syscall(274, mine, &mut again, &mut len), 0);
        assert_eq!(again, head);
        assert_eq!(syscall(274, 999_999_999, &mut head, &mut len), -1);
        assert_eq!(*__errno_location(), 3); // ESRCH
    }
}

/// A process that is killed lets go of its robust futexes: of every thread.
fn killed() {
    const EOWNERDEAD: i32 = 130;
    // SAFETY: a new shared anonymous mapping of one page, used only here.
    let page = unsafe { mmap(std::ptr::null_mut(), 4096, 3, 0x21, -1, 0) };
    // SAFETY: zeroed, aligned, lives until the process ends.
    let held = unsafe { &*(page.wrapping_add(2048) as *const AtomicU32) };
    let m = page as *mut [u64; 5];
    for (pi, sig) in [(0, 9), (1, 9), (0, 15), (1, 15)] {
        // SAFETY: valid attribute and mutex storage.
        unsafe {
            let mut a = [0u32; 2];
            assert_eq!(pthread_mutexattr_init(&mut a), 0);
            assert_eq!(pthread_mutexattr_setrobust(&mut a, 1), 0);
            assert_eq!(pthread_mutexattr_setpshared(&mut a, 1), 0);
            assert_eq!(pthread_mutexattr_setprotocol(&mut a, pi), 0);
            for i in 0..3 {
                assert_eq!(pthread_mutex_init(m.add(i), &a), 0);
            }
        }
        held.store(0, SeqCst);
        // SAFETY: the child locks, starts one thread that locks too, and is killed.
        let c = unsafe { fork() };
        if c == 0 {
            let at = m as usize;
            std::thread::spawn(move || unsafe {
                pthread_mutex_lock((at as *mut [u64; 5]).add(2));
                held.fetch_add(1, SeqCst);
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                }
            });
            unsafe {
                pthread_mutex_lock(m);
                pthread_mutex_lock(m.add(1));
            }
            until(|| held.load(SeqCst) == 1);
            held.store(2, SeqCst);
            loop {
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        until(|| held.load(SeqCst) == 2);
        // kill while we wait for the first lock
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: our own child.
            assert_eq!(unsafe { kill(c, sig) }, 0);
        });
        for i in 0..3 {
            // SAFETY: initialised mutexes in shared memory.
            unsafe {
                assert_eq!(pthread_mutex_lock(m.add(i)), EOWNERDEAD, "pi {pi} signal {sig} lock {i}");
                assert_eq!(pthread_mutex_consistent(m.add(i)), 0);
                assert_eq!(pthread_mutex_unlock(m.add(i)), 0);
            }
        }
        killer.join().unwrap();
        let mut st = 0;
        // SAFETY: waits for our own child.
        assert_eq!(unsafe { waitpid(c, &mut st, 0) }, c);
        assert_eq!(st & 0x7f, sig);
    }
    // a PI lock without a robust list goes to the one who waits for it
    let w = held;
    w.store(0, SeqCst);
    // SAFETY: the child takes the lock and is killed.
    let c = unsafe { fork() };
    if c == 0 {
        shared(w, LOCK_PI, 0, NT);
        loop {
            std::thread::sleep(Duration::from_secs(5));
        }
    }
    until(|| w.load(SeqCst) == c as u32);
    let killer = std::thread::spawn(move || {
        until(|| w.load(SeqCst) & WAITERS != 0);
        std::thread::sleep(Duration::from_millis(100));
        // SAFETY: our own child.
        assert_eq!(unsafe { kill(c, 9) }, 0);
    });
    assert_eq!(shared(w, LOCK_PI, 0, NT), 0);
    assert_eq!(w.load(SeqCst) & !WAITERS, tid() | OWNER_DIED);
    assert_eq!(shared(w, UNLOCK_PI, 0, NT), 0);
    killer.join().unwrap();
    // SAFETY: waits for our own child.
    assert_eq!(unsafe { waitpid(c, std::ptr::null_mut(), 0) }, c);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Waitv {
    val: u64,
    addr: u64,
    flags: u32,
    reserved: u32,
}

/// futex_waitv(2), with an absolute timeout on `clock`.
fn waitv(w: &[Waitv], flags: u32, ts: *const Ts, clock: i32) -> Result<i64, i32> {
    // SAFETY: a live array; every other argument is what the call expects or must refuse.
    let r = unsafe { syscall(449, w.as_ptr(), w.len() as u32, flags, ts, clock) };
    // SAFETY: musl thread-local errno.
    if r < 0 { Err(unsafe { *__errno_location() }) } else { Ok(r) }
}

/// One of several futexes: private ones, shared ones of other processes, and both at once.
fn wait_any() {
    const EINVAL: i32 = 22;
    const EFAULT: i32 = 14;
    const ANY: i32 = 0x20 | 1; // MAP_ANONYMOUS | MAP_SHARED
    let private = |w: &AtomicU32, val: u64| Waitv { val, addr: w.as_ptr() as u64, flags: 2 | 128, reserved: 0 };
    let shared = |w: &AtomicU32, val: u64| Waitv { val, addr: w.as_ptr() as u64, flags: 2, reserved: 0 };
    let words: &'static [AtomicU32; 128] = leak(std::array::from_fn(|_| AtomicU32::new(0)));
    let all: Vec<_> = words.iter().map(|w| private(w, 0)).collect();
    // what it refuses
    let one = all[0];
    assert_eq!(waitv(&[], 0, NT, 1), Err(EINVAL));
    assert_eq!(waitv(&[one; 129], 0, NT, 1), Err(EINVAL));
    assert_eq!(waitv(&[one], 1, NT, 1), Err(EINVAL));
    for bad in [
        Waitv { flags: 128, ..one },
        Waitv { flags: 2 | 1 << 10, ..one },
        Waitv { reserved: 1, ..one },
        Waitv { addr: one.addr + 1, ..one },
    ] {
        assert_eq!(waitv(&[one, bad], 0, NT, 1), Err(EINVAL));
    }
    assert_eq!(waitv(&[one, Waitv { addr: 0, ..one }], 0, NT, 1), Err(EFAULT));
    assert_eq!(waitv(&[one], 0, &Ts { sec: 1, nsec: 0 }, 7), Err(EINVAL));
    assert_eq!(waitv(&[one], 0, &Ts { sec: 1, nsec: -1 }, 1), Err(EINVAL));
    // another value, and nobody is left waiting for the first word
    assert_eq!(waitv(&[one, private(&words[1], 5)], 0, NT, 1), Err(EAGAIN));
    assert_eq!(futex(&words[0], WAKE, 9, NT, NW, 0), Ok(0));
    for clock in [0, 1] {
        assert_eq!(waitv(&all, 0, &Ts { sec: 1, nsec: 0 }, clock), Err(ETIMEDOUT));
    }
    for i in [0, 77, 127] {
        let list = all.clone();
        let t = std::thread::spawn(move || waitv(&list, 0, NT, 0));
        until(|| futex(&words[i], WAKE, 1, NT, NW, 0) == Ok(1));
        assert_eq!(t.join().unwrap(), Ok(i as i64));
        assert_eq!(futex(&words[5], WAKE, 9, NT, NW, 0), Ok(0), "left behind");
    }
    // a child wakes one of 100 shared words, among private ones; then we wake the child
    // SAFETY: a fresh mapping of zeroes.
    let far: &'static [AtomicU32; 101] = unsafe {
        let m = mmap(std::ptr::null_mut(), 4096, 3, ANY, -1, 0);
        assert!(m as isize > 0);
        &*m.cast()
    };
    let wake = |w: &AtomicU32| {
        // SAFETY: raw futex syscall on a live word, without FUTEX_PRIVATE_FLAG.
        unsafe { syscall(SYS_FUTEX, w.as_ptr(), WAKE, 1, NT, NW, 0) == 1 }
    };
    // SAFETY: the child uses system calls and the shared words only.
    let pid = unsafe { fork() };
    if pid == 0 {
        for (n, i) in [3, 70, 99].into_iter().enumerate() {
            until(|| wake(&far[i]));
            until(|| far[100].load(SeqCst) == n as u32 + 1); // two at once count as the last
        }
        let r = waitv(&[shared(&far[1], 0), shared(&far[2], 0)], 0, NT, 1);
        // SAFETY: ends the child.
        unsafe { _exit(r.unwrap_or(99) as i32) };
    }
    let mut list = vec![private(&words[0], 0)];
    list.extend(far[..100].iter().map(|w| shared(w, 0)));
    for i in [3, 70, 99] {
        assert_eq!(waitv(&list, 0, NT, 1), Ok(i + 1), "woken by another process");
        far[100].fetch_add(1, SeqCst);
    }
    until(|| wake(&far[2]));
    let mut st = 0;
    // SAFETY: our child and a valid pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 1 << 8);
}

fn main() {
    requeue_timeout();
    wait_any();
    between_processes();
    exact_counts();
    wake_op();
    pi_ops();
    pi_mutex();
    robust();
    killed();
    println!("futex_ops OK");
}
