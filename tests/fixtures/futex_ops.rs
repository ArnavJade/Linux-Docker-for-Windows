// futex fixture (B-G8/B-G9): requeue-then-timeout leaves no stale waiter, FUTEX_WAKE_OP,
// PI ops with Linux TID-word semantics (FUTEX_WAITERS, OWNER_DIED, EDEADLK, ESRCH,
// EPERM, ETIMEDOUT, handover) and a contended musl PTHREAD_PRIO_INHERIT mutex.
// Prints "futex_ops OK".
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::Duration;

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
    fn pthread_mutexattr_init(a: *mut [u32; 2]) -> i32;
    fn pthread_mutexattr_setprotocol(a: *mut [u32; 2], p: i32) -> i32;
    fn pthread_mutex_init(m: *mut [u64; 5], a: *const [u32; 2]) -> i32;
    fn pthread_mutex_lock(m: *mut [u64; 5]) -> i32;
    fn pthread_mutex_unlock(m: *mut [u64; 5]) -> i32;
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

fn main() {
    requeue_timeout();
    wake_op();
    pi_ops();
    pi_mutex();
    println!("futex_ops OK");
}
