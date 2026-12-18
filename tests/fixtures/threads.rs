// Threads fixture: clone(CLONE_THREAD), TLS (FS base per thread), futex-based
// Mutex/Condvar/park, channels, join (CLONE_CHILD_CLEARTID wake), exit from a thread.
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
use std::time::Duration;

thread_local!(static ME: Cell<u64> = const { Cell::new(0) });

fn main() {
    // many threads hammering a Mutex + atomic
    let m = Arc::new(Mutex::new(0u64));
    let a = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..8)
        .map(|i| {
            let (m, a) = (m.clone(), a.clone());
            std::thread::spawn(move || {
                ME.set(i);
                for _ in 0..20_000 {
                    *m.lock().unwrap() += 1;
                    a.fetch_add(1, Ordering::Relaxed);
                }
                assert_eq!(ME.get(), i, "thread-local must be per thread (FS base)");
                i
            })
        })
        .collect();
    let ids: u64 = hs.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(ids, 28);
    assert_eq!(*m.lock().unwrap(), 160_000);
    assert_eq!(a.load(Ordering::Relaxed), 160_000);

    // condvar ping-pong
    let pair = Arc::new((Mutex::new(0u32), Condvar::new()));
    let p2 = pair.clone();
    let t = std::thread::spawn(move || {
        for i in 0..200 {
            let (l, c) = &*p2;
            let mut g = c.wait_while(l.lock().unwrap(), |v| *v % 2 == 0).unwrap();
            assert_eq!(*g, 2 * i + 1);
            *g += 1;
            c.notify_all();
        }
    });
    for i in 0..200 {
        let (l, c) = &*pair;
        let mut g = c.wait_while(l.lock().unwrap(), |v| *v % 2 == 1).unwrap();
        assert_eq!(*g, 2 * i);
        *g += 1;
        c.notify_all();
    }
    t.join().unwrap();

    // channels + barrier + scoped threads
    let (tx, rx) = mpsc::channel();
    let b = Arc::new(Barrier::new(4));
    std::thread::scope(|s| {
        for i in 0..4 {
            let (tx, b) = (tx.clone(), b.clone());
            s.spawn(move || {
                b.wait();
                tx.send(i * 10).unwrap();
            });
        }
    });
    drop(tx);
    let mut got: Vec<i32> = rx.iter().collect();
    got.sort();
    assert_eq!(got, [0, 10, 20, 30]);

    // timed wait (FUTEX_WAIT_BITSET with absolute timeout)
    let (l, c) = (Mutex::new(()), Condvar::new());
    let t0 = std::time::Instant::now();
    let (_g, r) = c.wait_timeout(l.lock().unwrap(), Duration::from_millis(30)).unwrap();
    assert!(r.timed_out() && t0.elapsed() >= Duration::from_millis(25));

    // park/unpark
    let main = std::thread::current();
    let t = std::thread::spawn(move || main.unpark());
    std::thread::park_timeout(Duration::from_secs(5));
    t.join().unwrap();

    println!("threads OK");
    // exit_group from a non-main thread ends the process with its code
    std::thread::spawn(|| std::process::exit(5)).join().unwrap();
    unreachable!();
}
