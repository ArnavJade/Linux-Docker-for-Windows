// What /proc says of another process: a signal that reaches a child while it starts leaves no
// mark, and its threads are all shown. Prints "procview OK".
use std::time::{Duration, Instant};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn pause() -> i32;
    fn pipe(fd: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn _exit(c: i32) -> !;
}

const SIGKILL: i32 = 9;
const SIGUSR1: i32 = 10;

/// Forks a child that runs `f` and exits with its result.
fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit of the child.
        unsafe { _exit(c) }
    }
    pid
}

fn wait(pid: i32) -> (i32, i32) {
    let mut st = 0;
    // SAFETY: st is a valid out-pointer.
    let r = unsafe { waitpid(pid, &mut st, 0) };
    (r, st)
}

fn until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn pipes() -> [i32; 2] {
    let mut p = [0; 2];
    // SAFETY: two ints.
    assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
    p
}

fn tell(fd: i32) {
    // SAFETY: one byte.
    assert_eq!(unsafe { write(fd, b"x".as_ptr(), 1) }, 1);
}

fn hear(fd: i32) {
    let mut b = 0u8;
    // SAFETY: room for one byte.
    assert_eq!(unsafe { read(fd, &mut b, 1) }, 1);
}

/// A signal that reaches a child while it starts: once the child sleeps, it is shown so.
fn signalled_at_start() {
    extern "C" fn on_usr1(_: i32) {}
    let h = on_usr1 as *const () as usize;
    let a = SigAction { handler: h, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: a valid sigaction (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(SIGUSR1, &a, std::ptr::null_mut()) }, 0);
    for round in 0..30 {
        let c = spawn(|| loop {
            // SAFETY: plain syscall.
            unsafe { pause() };
        });
        // SAFETY: plain syscall.
        assert_eq!(unsafe { kill(c, SIGUSR1) }, 0);
        until(&format!("child {round} is shown asleep"), || {
            let s = std::fs::read_to_string(format!("/proc/{c}/stat")).unwrap();
            s.rsplit_once(") ").unwrap().1.starts_with('S')
        });
        // SAFETY: plain syscall.
        unsafe { kill(c, SIGKILL) };
        assert_eq!(wait(c), (c, SIGKILL));
    }
}

/// /proc shows the threads of another process, as many as it has at the time.
fn threads_of_another() {
    let (ready, go) = (pipes(), pipes());
    let child = spawn(move || {
        let threads: Vec<_> = (0..3)
            .map(|_| {
                let (end, ended) = std::sync::mpsc::channel::<()>();
                (end, std::thread::spawn(move || _ = ended.recv()))
            })
            .collect();
        tell(ready[1]);
        hear(go[0]);
        for (end, t) in threads {
            drop(end);
            t.join().unwrap();
        }
        tell(ready[1]);
        hear(go[0]);
        0
    });
    let at = format!("/proc/{child}");
    let read = |f: &str| std::fs::read_to_string(format!("{at}/{f}")).unwrap();
    let tasks = || -> Vec<String> {
        let dir = std::fs::read_dir(format!("{at}/task")).unwrap();
        dir.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    };
    // Threads of status, num_threads of stat, and the entries of task
    let shows = |n: usize| {
        let status = read("status");
        let line = status.lines().find_map(|l| l.strip_prefix("Threads:")).unwrap();
        let stat = read("stat");
        let field = stat.rsplit_once(") ").unwrap().1.split(' ').nth(17).unwrap();
        let count = |s: &str| s.trim().parse::<usize>().unwrap();
        (count(line), count(field), tasks().len()) == (n, n, n)
    };
    hear(ready[0]);
    until("four threads", || shows(4));
    for tid in tasks() {
        let stat = read(&format!("task/{tid}/stat"));
        assert_eq!(stat.split(' ').next(), Some(tid.as_str()));
    }
    tell(go[1]);
    hear(ready[0]);
    until("one thread again", || shows(1));
    tell(go[1]);
    assert_eq!(wait(child), (child, 0));
}

fn main() {
    let only = std::env::var("ONLY").unwrap_or_default();
    for (name, f) in [
        ("signalled", signalled_at_start as fn()),
        ("threads", threads_of_another),
    ] {
        if only.is_empty() || only == name {
            f();
            println!("{name} ok");
        }
    }
    println!("procview OK");
}
