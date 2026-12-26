// Signals to a child that was forked a moment ago (F169). It has its parent's mask, so what
// that blocks stays pending in it: signals that are ignored by default or by SIG_IGN too, and
// those that would end it. Counts the children that saw something else. Prints "forksig OK".
use std::time::{Duration, Instant};

type Set = [u64; 16];

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn sigprocmask(how: i32, set: *const Set, old: *mut Set) -> i32;
    fn sigpending(set: *mut Set) -> i32;
    fn sigtimedwait(set: *const Set, info: *mut u8, timeout: *const [i64; 2]) -> i32;
    fn _exit(c: i32) -> !;
}

const SIGHUP: i32 = 1;
const SIGUSR1: i32 = 10;
const SIGTERM: i32 = 15;
const SIGCHLD: i32 = 17;
const SIGURG: i32 = 23;
const SIGWINCH: i32 = 28;
const SIG_IGN: usize = 1;

/// Children of a round, alive at once: more than there are processors.
const BURST: usize = 10;

fn set(sigs: &[i32]) -> Set {
    let mut s = [0; 16];
    s[0] = sigs.iter().map(|n| 1 << (n - 1)).sum();
    s
}

fn pending() -> u64 {
    let mut s = [0; 16];
    // SAFETY: valid out-pointer.
    assert_eq!(unsafe { sigpending(&mut s) }, 0);
    s[0]
}

/// The child: 0, or 100 if it has a signal that nobody sent, 101 if one went away again, 102 if
/// one could not be taken, else a bit for each of `sigs` that did not come.
fn child(sigs: &[i32], hold: Duration) -> i32 {
    let all = set(sigs);
    let start = Instant::now();
    loop {
        let now = pending();
        if now & !all[0] != 0 {
            return 100;
        }
        if now == all[0] {
            break;
        }
        if start.elapsed() > Duration::from_secs(2) {
            let missing = |(k, n): (usize, &i32)| ((now >> (n - 1) & 1) as i32 ^ 1) << k;
            return sigs.iter().enumerate().map(missing).sum();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(hold);
    if pending() != all[0] {
        return 101;
    }
    for _ in sigs {
        // SAFETY: valid set and timeout; no siginfo is asked for.
        if unsafe { sigtimedwait(&all, std::ptr::null_mut(), &[0, 0]) } <= 0 {
            return 102;
        }
    }
    0
}

/// `rounds` bursts of children, each sent `sigs` after 0 to 390 us: some before they run, some
/// while they start. They keep them pending for `hold`. False if one of them saw anything else.
fn group(name: &str, rounds: usize, sigs: &[i32], hold: Duration) -> bool {
    let (mut bad, mut first) = (0, 0);
    for round in 0..rounds {
        let pids: Vec<i32> = (0..BURST)
            .map(|k| {
                // SAFETY: the child only runs `child` and _exits.
                let pid = unsafe { fork() };
                assert!(pid >= 0, "fork failed");
                if pid == 0 {
                    // SAFETY: plain exit of the child.
                    unsafe { _exit(child(sigs, hold)) }
                }
                let wait = Duration::from_micros((round * BURST + k) as u64 % 40 * 10);
                let start = Instant::now();
                while start.elapsed() < wait {
                    std::hint::spin_loop();
                }
                for &n in sigs {
                    // SAFETY: plain syscall to our child, a zombie at worst.
                    assert_eq!(unsafe { kill(pid, n) }, 0);
                }
                pid
            })
            .collect();
        for pid in pids {
            let mut st = 0;
            // SAFETY: valid out-pointer.
            assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
            if st != 0 {
                bad += 1;
                first = if first == 0 { st } else { first };
            }
        }
    }
    println!("{name}: {bad} of {} bad, first status {first:#x}", rounds * BURST);
    bad == 0
}

fn main() {
    let mask = set(&[SIGHUP, SIGUSR1, SIGTERM, SIGCHLD, SIGURG, SIGWINCH]);
    // SAFETY: valid set; SIG_IGN is no function.
    unsafe {
        assert_eq!(sigprocmask(0, &mask, std::ptr::null_mut()), 0);
        signal(SIGHUP, SIG_IGN);
    }
    // apart, so that the death by one of B does not hide the loss of one of A
    let a = group("A", 40, &[SIGURG, SIGCHLD, SIGWINCH, SIGHUP], Duration::ZERO);
    // a child that is ended for a signal it blocks may be so only after a while
    let b = group("B", 8, &[SIGUSR1, SIGTERM], Duration::from_millis(500));
    assert!(a && b);
    println!("forksig OK");
}
