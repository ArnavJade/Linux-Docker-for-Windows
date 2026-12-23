// Sleep accuracy: the sleeping calls must end on time (LTP allows about 0.1 ms over for short
// sleeps). Prints the overshoot distribution in microseconds per call and length; a quarter of
// the short sleeps of each call must end within 0.15 ms. A long sleep must not burn CPU.
// Prints "sleeps OK" and exits 0.
use std::time::{Duration, Instant};

#[repr(C)]
struct Ts {
    s: i64,
    ns: i64,
}
#[repr(C)]
struct Tv {
    s: i64,
    us: i64,
}

unsafe extern "C" {
    fn syscall(nr: i64, ...) -> i64;
    fn clock_gettime(c: i32, t: *mut Ts) -> i32;
    fn epoll_create1(fl: i32) -> i32;
    fn epoll_wait(ep: i32, ev: *mut u8, max: i32, ms: i32) -> i32;
    fn poll(f: *mut u8, n: u64, ms: i32) -> i32;
    fn select(n: i32, r: *mut u8, w: *mut u8, e: *mut u8, t: *mut Tv) -> i32;
    fn nanosleep(req: *const Ts, rem: *mut Ts) -> i32;
}

fn cpu() -> Duration {
    let mut t = Ts { s: 0, ns: 0 };
    // CLOCK_PROCESS_CPUTIME_ID
    assert_eq!(unsafe { clock_gettime(2, &mut t) }, 0);
    Duration::new(t.s as u64, t.ns as u32)
}

fn main() {
    let ep = unsafe { epoll_create1(0) };
    let word = 0u32;
    let calls: [(&str, &dyn Fn(i64)); 5] = [
        ("nanosleep", &|ms| unsafe {
            let t = Ts { s: ms / 1000, ns: ms % 1000 * 1_000_000 };
            assert_eq!(nanosleep(&t, std::ptr::null_mut()), 0);
        }),
        ("select", &|ms| unsafe {
            let mut t = Tv { s: ms / 1000, us: ms % 1000 * 1000 };
            let n = std::ptr::null_mut();
            assert_eq!(select(0, n, n, n, &mut t), 0);
        }),
        ("poll", &|ms| unsafe {
            assert_eq!(poll(std::ptr::null_mut(), 0, ms as i32), 0);
        }),
        ("epoll_wait", &|ms| unsafe {
            let mut ev = [0u8; 12];
            assert_eq!(epoll_wait(ep, ev.as_mut_ptr(), 1, ms as i32), 0);
        }),
        ("futex", &|ms| unsafe {
            let t = Ts { s: ms / 1000, ns: ms % 1000 * 1_000_000 };
            // futex(FUTEX_WAIT_PRIVATE): times out
            assert_eq!(syscall(202, &word as *const u32, 128, 0, &t), -1);
        }),
    ];
    let mut bad = Vec::new();
    for (name, call) in calls {
        // Three tries: a busy machine wakes everybody late.
        let ok = (0..3).any(|_| {
            let mut short = Vec::new();
            for (ms, n) in [(1, 50), (2, 50), (10, 20), (25, 10), (100, 4)] {
                let mut over: Vec<i128> = (0..n)
                    .map(|_| {
                        let t0 = Instant::now();
                        call(ms);
                        t0.elapsed().as_micros() as i128 - ms as i128 * 1000
                    })
                    .collect();
                over.sort();
                let (min, med, p90, max) = (over[0], over[n / 2], over[n * 9 / 10], over[n - 1]);
                println!("{name} {ms} ms: over min {min} median {med} p90 {p90} max {max} us");
                assert!(min >= 0, "{name} {ms} ms ended early: {min} us");
                if ms <= 10 {
                    short.extend(over);
                }
            }
            short.sort();
            short[short.len() / 4] < 150
        });
        if !ok {
            bad.push(name);
        }
    }
    let (c0, t0) = (cpu(), Instant::now());
    std::thread::sleep(Duration::from_millis(1000));
    let (used, took) = (cpu() - c0, t0.elapsed());
    println!("1 s sleep: {took:?}, {used:?} CPU");
    assert!(used < Duration::from_millis(100), "a sleep used {used:?} of CPU");
    assert!(bad.is_empty(), "late: {bad:?}");
    println!("sleeps OK");
}
