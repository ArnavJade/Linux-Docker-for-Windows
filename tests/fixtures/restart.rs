// EINTR / SA_RESTART fixture: a blocking pipe read is interrupted by a signal
// (EINTR without SA_RESTART, transparently restarted with it), and an ignored
// signal (SIGCHLD with SIG_DFL) never interrupts it. A stopped and continued sleep still
// ends on time. Prints "restart OK".
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::time::{Duration, Instant};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}
#[repr(C)]
struct ITimerVal {
    interval: [i64; 2],
    value: [i64; 2],
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn setitimer(which: i32, new: *const ITimerVal, old: *mut ITimerVal) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut std::ffi::c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const std::ffi::c_void, n: usize) -> isize;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn kill(pid: i32, sig: i32) -> i32;
    fn nanosleep(d: *mut [i64; 2], rem: *mut [i64; 2]) -> i32;
    fn poll(fds: *const u8, n: u64, ms: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

const SIGALRM: i32 = 14;
const SA_RESTART: i32 = 0x1000_0000;
static HITS: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_alrm(_: i32) {
    HITS.fetch_add(1, SeqCst);
}

fn handle(sig: i32, flags: i32) {
    let a = SigAction { handler: on_alrm as extern "C" fn(i32) as usize, mask: [0; 16], flags, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn alarm_ms(ms: i64) {
    let t = ITimerVal { interval: [0, 0], value: [0, ms * 1000] };
    // SAFETY: valid itimerval.
    assert_eq!(unsafe { setitimer(0, &t, std::ptr::null_mut()) }, 0);
}

fn new_pipe() -> (i32, i32) {
    let mut f = [0i32; 2];
    // SAFETY: f has room for two fds.
    assert_eq!(unsafe { pipe(f.as_mut_ptr()) }, 0);
    (f[0], f[1])
}

/// Writes one byte to `w` after `ms` from another thread.
fn write_later(w: i32, ms: u64) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        // SAFETY: valid fd and buffer.
        assert_eq!(unsafe { write(w, b"x".as_ptr().cast(), 1) }, 1);
    })
}

/// read(fd, 1 byte) -> (result, errno)
fn read1(fd: i32) -> (isize, i32) {
    let mut b = [0u8; 1];
    // SAFETY: valid fd and buffer; errno is thread-local.
    unsafe {
        *__errno_location() = 0;
        let n = read(fd, b.as_mut_ptr().cast(), 1);
        (n, *__errno_location())
    }
}

fn main() {
    // 1. No SA_RESTART: the blocked read fails with EINTR once the handler ran.
    let (r, w) = new_pipe();
    handle(SIGALRM, 0);
    alarm_ms(100);
    let t0 = Instant::now();
    assert_eq!(read1(r), (-1, 4), "read interrupted with EINTR");
    assert_eq!(HITS.load(SeqCst), 1, "handler ran");
    assert!(t0.elapsed() < Duration::from_millis(1500), "EINTR came promptly");

    // 2. SA_RESTART: the handler runs, then the read resumes and gets the byte.
    handle(SIGALRM, SA_RESTART);
    let wr = write_later(w, 400);
    alarm_ms(100);
    let t0 = Instant::now();
    assert_eq!(read1(r), (1, 0), "read restarted after the handler");
    assert_eq!(HITS.load(SeqCst), 2, "handler ran before the restart");
    assert!(t0.elapsed() >= Duration::from_millis(300), "read waited for the data");
    wr.join().unwrap();

    // 3. SIGCHLD with SIG_DFL is discarded: a child exit does not interrupt the read.
    // SAFETY: fork in a process whose other threads are joined.
    let pid = unsafe { fork() };
    if pid == 0 {
        std::thread::sleep(Duration::from_millis(50));
        // SAFETY: child exits at once.
        unsafe { _exit(0) };
    }
    let wr = write_later(w, 400);
    assert_eq!(read1(r), (1, 0), "SIGCHLD (ignored) did not interrupt the read");
    wr.join().unwrap();
    let mut st = 0;
    // SAFETY: valid child pid and out-pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);

    // 4. Stopped and continued, nanosleep and poll go on with the time that is left; with
    // the remaining time written over the request (what sleep(3) does), too.
    // SAFETY: as above.
    let pid = unsafe { fork() };
    if pid == 0 {
        let t0 = Instant::now();
        // SAFETY: valid timespec for both arguments; poll without fds only waits.
        unsafe {
            let mut d = [0, 500_000_000];
            let slept = nanosleep(&mut d, &mut d) == 0;
            let ends = [t0.elapsed().as_millis() as u64, {
                let ok = slept && poll(std::ptr::null(), 0, 500) == 0;
                if ok { t0.elapsed().as_millis() as u64 } else { 0 }
            }];
            write(w, ends.as_ptr().cast(), 16);
            _exit(0);
        }
    }
    let t0 = Instant::now();
    let mut stops = vec![];
    for wait in [200, 500] {
        std::thread::sleep(Duration::from_millis(wait));
        // SAFETY: our own child.
        unsafe { kill(pid, 19) }; // SIGSTOP
        let from = t0.elapsed().as_millis() as u64;
        std::thread::sleep(Duration::from_millis(100));
        // SAFETY: our own child.
        unsafe { kill(pid, 18) }; // SIGCONT
        stops.push(from..t0.elapsed().as_millis() as u64);
    }
    // SAFETY: valid child pid and out-pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    let mut ends = [0u64; 2];
    // SAFETY: valid fd and buffer.
    assert_eq!((st, unsafe { read(r, ends.as_mut_ptr().cast(), 16) }), (0, 16));
    // What ends while the child is stopped ends when it goes on (on a busy machine we may be
    // late with that ourselves).
    let end = |at: u64| stops.iter().find(|s| s.contains(&at)).map_or(at, |s| s.end);
    let sleep = end(500);
    for (is, least, due) in [(ends[0], 500, sleep), (ends[1], 1000, end(sleep + 500))] {
        assert!((least..due + 350).contains(&is), "{is} ms, not {due}: {ends:?}, stopped {stops:?}");
    }

    println!("restart OK");
}
