// Child-process fixture (B-G6/7/11/23, B-G5 auto-reap): many children reaped from
// two threads at once, SIGCHLD=SIG_IGN auto-reap, wait4 pgrp selectors and option
// validation, a signal sent right after fork is handled (not fatal), kill(1, SIGKILL)
// from a child does not kill init, exit_group with a live thread closes sockets
// gracefully (peer reads all data, then EOF; B-G10), PR_SET_NAME is per thread
// (B-G18), SIGCHLD is delivered before waitpid returns (F44). Prints "children OK".
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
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
    fn pthread_sigmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn getpid() -> i32;
    fn usleep(us: u32) -> i32;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn prctl(op: i32, ...) -> i32;
}

const ECHILD: i32 = 10;
const EINVAL: i32 = 22;
const SIGUSR1: i32 = 10;
const SIGCHLD: i32 = 17;
static GOT: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_: i32) {
    GOT.store(1, SeqCst);
}

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn set_handler(sig: i32, handler: usize) {
    let a = SigAction { handler, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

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

fn wait(pid: i32, opt: i32) -> (i32, i32) {
    let mut st = 0;
    // SAFETY: st is a valid out-pointer.
    let r = unsafe { waitpid(pid, &mut st, opt) };
    (r, st)
}

fn many_two_threads() {
    const N: u32 = 100;
    let t0 = Instant::now();
    for i in 0..N {
        spawn(move || {
            // SAFETY: plain sleep.
            unsafe { usleep(1000 * (i % 7)) };
            (i % 50) as i32
        });
    }
    let reaped = std::sync::Arc::new(AtomicU32::new(0));
    let ts: Vec<_> = (0..2)
        .map(|_| {
            let r = reaped.clone();
            std::thread::spawn(move || {
                loop {
                    let (pid, st) = wait(-1, 0);
                    if pid < 0 {
                        assert_eq!(errno(), ECHILD);
                        return;
                    }
                    assert_eq!(st & 0x7f, 0, "child killed: {st:#x}");
                    r.fetch_add(1, SeqCst);
                }
            })
        })
        .collect();
    for t in ts {
        t.join().unwrap();
    }
    assert_eq!(reaped.load(SeqCst), N);
    eprintln!("100 children reaped by 2 threads in {:?}", t0.elapsed());
}

static CHLD: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_chld(_: i32) {
    CHLD.fetch_add(1, SeqCst);
}

/// F44: Linux queues SIGCHLD before the zombie is waitable, so the handler has run by
/// the time waitpid returns; a late SIGCHLD would interrupt the next blocking call.
fn sigchld_before_reap() {
    set_handler(SIGCHLD, on_chld as *const () as usize);
    // Spinners preempt the host reaper thread, which opened the race under load. They block
    // SIGCHLD, else one of them may take the signal and run the handler late (Linux does that).
    let mut chld = [0u64; 16];
    chld[0] = 1 << (SIGCHLD - 1);
    // SAFETY: a valid set; threads started now inherit the mask.
    unsafe { pthread_sigmask(0, &chld, std::ptr::null_mut()) };
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spin: Vec<_> = (0..8)
        .map(|_| {
            let s = stop.clone();
            std::thread::spawn(move || while !s.load(SeqCst) {})
        })
        .collect();
    // SAFETY: as above.
    unsafe { pthread_sigmask(1, &chld, std::ptr::null_mut()) };
    let mut late = 0;
    for i in 1..=15 {
        let pid = spawn(|| 0);
        assert_eq!(wait(pid, 0).0, pid);
        late += (CHLD.load(SeqCst) != i) as u32;
        while CHLD.load(SeqCst) < i {} // a late one still arrives; resync
    }
    stop.store(true, SeqCst);
    spin.into_iter().for_each(|t| t.join().unwrap());
    assert_eq!(late, 0, "SIGCHLD not delivered before waitpid returned");
    set_handler(SIGCHLD, 0);
}

fn sig_ign_autoreap() {
    set_handler(SIGCHLD, 1); // SIG_IGN
    for _ in 0..20 {
        spawn(|| 0);
    }
    // blocks until every child is gone, then ECHILD (no zombies to report)
    let (r, _) = wait(-1, 0);
    assert_eq!((r, errno()), (-1, ECHILD));
    set_handler(SIGCHLD, 0);
}

fn selectors() {
    let (r, _) = wait(-1, 0x100); // unknown option bit
    assert_eq!((r, errno()), (-1, EINVAL));
    let a = spawn(|| {
        // SAFETY: plain syscalls.
        unsafe {
            setpgid(0, 0);
            usleep(300_000);
        }
        3
    });
    let b = spawn(|| 4);
    // b is in our group, a in its own (setpgid in the child, maybe not yet done:
    // set it from the parent too, as shells do)
    // SAFETY: plain syscall.
    unsafe { setpgid(a, a) };
    let (r, st) = wait(0, 0);
    assert_eq!((r, st >> 8), (b, 4), "wait(0) must reap the same-group child");
    let (r, _) = wait(0, 1);
    assert_eq!((r, errno()), (-1, ECHILD), "no child left in our group");
    let (r, st) = wait(-a, 0);
    assert_eq!((r, st >> 8), (a, 3));
}

fn signal_right_after_fork() {
    set_handler(SIGUSR1, on_usr1 as extern "C" fn(i32) as usize);
    for _ in 0..3 {
        let c = spawn(|| {
            let t = Instant::now();
            while GOT.load(SeqCst) == 0 && t.elapsed() < Duration::from_secs(5) {
                // SAFETY: plain sleep.
                unsafe { usleep(1000) };
            }
            7 + GOT.load(SeqCst)
        });
        // SAFETY: plain syscall to our child.
        assert_eq!(unsafe { kill(c, SIGUSR1) }, 0);
        let (r, st) = wait(c, 0);
        assert_eq!((r, st), (c, 8 << 8), "SIGUSR1 right after fork must run the handler");
    }
}

fn init_survives_sigkill() {
    // SAFETY: plain syscall.
    assert_eq!(unsafe { getpid() }, 1, "run as the container's init");
    let c = spawn(|| {
        // SAFETY: plain syscall; Linux ignores SIGKILL to init from inside the ns.
        unsafe { kill(1, 9) }
    });
    let (r, st) = wait(c, 0);
    assert_eq!((r, st), (c, 0));
}

fn fin_after_threaded_exit() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let c = spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(&[7u8; 100_000]).unwrap();
        std::thread::spawn(|| std::thread::sleep(Duration::from_secs(30)));
        std::thread::sleep(Duration::from_millis(50));
        0 // _exit = exit_group with the sleeper alive
    });
    let mut k = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut v = Vec::new();
    let r = k.read_to_end(&mut v);
    assert!(r.is_ok(), "peer must see FIN, not RST: {r:?} after {} bytes", v.len());
    assert_eq!(v.len(), 100_000);
    assert_eq!(wait(c, 0), (c, 0));
}

fn thread_names() {
    let get = || {
        let mut b = [0u8; 16];
        // SAFETY: PR_GET_NAME writes 16 bytes.
        assert_eq!(unsafe { prctl(16, b.as_mut_ptr()) }, 0);
        String::from_utf8_lossy(&b).trim_end_matches('\0').to_string()
    };
    // SAFETY: PR_SET_NAME reads a NUL-terminated string.
    unsafe { prctl(15, c"mainname".as_ptr()) };
    let t = std::thread::spawn(move || {
        // SAFETY: as above.
        unsafe { prctl(15, c"worker".as_ptr()) };
        get()
    });
    assert_eq!(t.join().unwrap(), "worker");
    assert_eq!(get(), "mainname");
    let comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    assert_eq!(comm.trim(), "mainname", "a thread's name must not rename the process");
}

fn main() {
    many_two_threads();
    sig_ign_autoreap();
    sigchld_before_reap();
    selectors();
    signal_right_after_fork();
    init_survives_sigkill();
    fin_after_threaded_exit();
    thread_names();
    println!("children OK");
}
