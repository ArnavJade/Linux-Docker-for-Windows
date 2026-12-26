// Job control: SIGSTOP/SIGCONT stop and resume every thread of a child; wait4
// WUNTRACED/WCONTINUED and waitid WSTOPPED/WCONTINUED report each event once;
// SIGCHLD carries CLD_STOPPED/CLD_CONTINUED (none with SA_NOCLDSTOP); SIGTERM sent
// while stopped waits for SIGCONT; a SIGTSTP handler runs instead of stopping; a
// read() interrupted by a stop resumes without EINTR; a stopped job that nobody can
// continue any more is hung up. Prints "jobctl OK".
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering::SeqCst};
use std::time::Duration;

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
    fn waitid(idtype: i32, id: u32, info: *mut [i32; 32], opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut std::ffi::c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const std::ffi::c_void, n: usize) -> isize;
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u64;
    fn setsid() -> i32;
    fn raise(sig: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn poll(p: *mut [i32; 2], n: u64, ms: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const SIGCHLD: i32 = 17;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;
const SIGTSTP: i32 = 20;
const WUNTRACED: i32 = 2;
const WCONTINUED: i32 = 8;
const WNOHANG: i32 = 1;

static CODES: AtomicU64 = AtomicU64::new(0); // last si_code values, 4 bits each
static NCHLD: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_chld(_: i32, si: *const i32, _: usize) {
    // SAFETY: siginfo_t from the kernel frame; si_code at offset 8.
    let code = unsafe { *si.add(2) } as u64;
    CODES.store(CODES.load(SeqCst) << 4 | code, SeqCst);
    NCHLD.fetch_add(1, SeqCst);
}

fn set(sig: i32, handler: usize, flags: i32) {
    let a = SigAction { handler, mask: [0; 16], flags, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit.
        unsafe { _exit(c) }
    }
    pid
}

/// waitpid, retried on EINTR (a SIGCHLD handler without SA_RESTART interrupts it).
fn wait(pid: i32, opt: i32) -> (i32, i32) {
    loop {
        let mut st = 0;
        // SAFETY: valid out-pointer.
        let r = unsafe { waitpid(pid, &mut st, opt) };
        if r >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(4) {
            return (r, st);
        }
    }
}

fn sleep_ms(n: u64) {
    std::thread::sleep(Duration::from_millis(n));
}

/// Shared page of counters, one per spinning thread of the child.
fn shared() -> &'static [AtomicU64] {
    // SAFETY: anonymous MAP_SHARED page, never unmapped; AtomicU64 has u64 layout.
    unsafe {
        let p = mmap(0, 4096, 3, 0x21, -1, 0);
        assert!(!p.is_null() && p as isize != -1);
        std::slice::from_raw_parts(p as *const AtomicU64, 4)
    }
}

fn stop_cont_threads() {
    let c = shared();
    let pid = spawn(move || {
        for i in 1..4 {
            std::thread::spawn(move || {
                loop {
                    c[i].fetch_add(1, SeqCst);
                }
            });
        }
        loop {
            c[0].fetch_add(1, SeqCst);
        }
    });
    sleep_ms(300);
    assert!(c.iter().all(|x| x.load(SeqCst) > 0), "child threads did not start");
    // SAFETY: plain kill.
    assert_eq!(unsafe { kill(pid, SIGSTOP) }, 0);
    let (r, st) = wait(pid, WUNTRACED);
    assert_eq!((r, st), (pid, SIGSTOP << 8 | 0x7f), "WIFSTOPPED/WSTOPSIG");
    assert_eq!(wait(pid, WUNTRACED | WNOHANG).0, 0, "a stop is reported once");
    sleep_ms(100);
    let a: Vec<u64> = c.iter().map(|x| x.load(SeqCst)).collect();
    sleep_ms(300);
    let b: Vec<u64> = c.iter().map(|x| x.load(SeqCst)).collect();
    assert_eq!(a, b, "a stopped child's threads kept running");
    // SAFETY: plain kill.
    assert_eq!(unsafe { kill(pid, SIGCONT) }, 0);
    let (r, st) = wait(pid, WCONTINUED);
    assert_eq!((r, st), (pid, 0xffff), "WIFCONTINUED");
    sleep_ms(200);
    let d: Vec<u64> = c.iter().map(|x| x.load(SeqCst)).collect();
    assert!(d.iter().zip(&b).all(|(d, b)| d > b), "threads did not resume: {b:?} {d:?}");
    // nobody outside our group in this session minds it (orphaned): SIGTSTP is ignored
    // SAFETY: plain kill.
    assert_eq!(unsafe { kill(pid, SIGTSTP) }, 0);
    sleep_ms(300);
    assert_eq!(wait(pid, WUNTRACED | WNOHANG).0, 0, "SIGTSTP stopped an orphaned group");
    // in a group of its own the child has us; waitid sees the second stop as CLD_STOPPED
    // with si_status = SIGTSTP (default action)
    // SAFETY: plain calls on our child.
    unsafe {
        assert_eq!(setpgid(pid, pid), 0);
        assert_eq!(kill(pid, SIGTSTP), 0);
    }
    let mut si = [0i32; 32];
    // SAFETY: valid siginfo buffer; P_PID = 1, WSTOPPED = 2.
    while unsafe { waitid(1, pid as u32, &mut si, 2) } != 0 {
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(4));
    }
    assert_eq!((si[0], si[2], si[4], si[6]), (SIGCHLD, 5, pid, SIGTSTP), "waitid CLD_STOPPED");
    // SIGTERM while stopped stays pending; SIGCONT lets it kill.
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGTERM) };
    sleep_ms(400);
    assert_eq!(wait(pid, WNOHANG).0, 0, "SIGTERM killed a stopped process");
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGCONT) };
    let (r, st) = wait(pid, 0);
    assert_eq!((r, st & 0x7f), (pid, SIGTERM), "SIGTERM after SIGCONT");
    // SIGCHLD si_codes seen by the handler: CLD_STOPPED(5), CLD_CONTINUED(6), ...
    let codes = CODES.load(SeqCst);
    let mut v = Vec::new();
    for i in (0..16).rev() {
        let x = codes >> (4 * i) & 0xf;
        if x != 0 {
            v.push(x);
        }
    }
    assert!(v.windows(2).any(|w| w == [5, 6]), "CLD_STOPPED then CLD_CONTINUED: {v:?}");
}

fn nocldstop() {
    set(SIGCHLD, on_chld as *const () as usize, 4 | 1); // SA_SIGINFO | SA_NOCLDSTOP
    let pid = spawn(|| loop {
        sleep_ms(10);
    });
    sleep_ms(200);
    let n = NCHLD.load(SeqCst);
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGSTOP) };
    assert_eq!(wait(pid, WUNTRACED).0, pid);
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGCONT) };
    assert_eq!(wait(pid, WCONTINUED).0, pid);
    sleep_ms(200);
    assert_eq!(NCHLD.load(SeqCst), n, "SA_NOCLDSTOP still delivered SIGCHLD for stop/cont");
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGKILL) };
    assert_eq!(wait(pid, 0).1 & 0x7f, SIGKILL);
}

static TSTP: AtomicI32 = AtomicI32::new(0);
extern "C" fn on_tstp(_: i32) {
    TSTP.store(1, SeqCst);
}

fn tstp_handler_and_read_restart() {
    let mut fds = [0i32; 2];
    // SAFETY: valid array of 2.
    assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
    let pid = spawn(move || {
        set(SIGTSTP, on_tstp as *const () as usize, 0x1000_0000); // SA_RESTART
        let mut b = [0u8; 8];
        // A stop/continue during this read must not end it with EINTR.
        // SAFETY: valid buffer.
        let n = unsafe { read(fds[0], b.as_mut_ptr().cast(), 8) };
        if n != 3 || &b[..3] != b"abc" {
            return 10;
        }
        // SIGTSTP with a handler: handler runs, the process does not stop
        loop {
            if TSTP.load(SeqCst) == 1 {
                return 42;
            }
            sleep_ms(5);
        }
    });
    sleep_ms(300);
    // SAFETY: plain kills.
    unsafe { kill(pid, SIGSTOP) };
    assert_eq!(wait(pid, WUNTRACED).1, SIGSTOP << 8 | 0x7f);
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGCONT) };
    sleep_ms(100);
    // SAFETY: 3 bytes from a static string.
    assert_eq!(unsafe { write(fds[1], b"abc".as_ptr().cast(), 3) }, 3);
    sleep_ms(200);
    // SAFETY: plain kill.
    unsafe { kill(pid, SIGTSTP) };
    let (r, st) = wait(pid, WUNTRACED);
    assert_eq!((r, st), (pid, 42 << 8), "read restart + SIGTSTP handler (status {st:#x})");
}

/// A stopped job that has nobody left to continue it gets SIGHUP and SIGCONT: here the shell ends,
/// or the job's own first process does.
fn abandoned() {
    // whoever still has the pipe lives
    let ended = |r: i32| {
        let mut p = [[r, 1]]; // POLLIN
        let mut b = 0u8;
        // SAFETY: one pollfd and one byte.
        unsafe { poll(p.as_mut_ptr(), 1, 5000) == 1 && read(r, (&raw mut b).cast(), 1) == 0 }
    };
    for shell_first in [true, false] {
        let mut fds = [0i32; 2];
        // SAFETY: valid array of 2.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        let shell = spawn(|| {
            // SAFETY: plain calls.
            unsafe { setsid() };
            let job = spawn(|| {
                // SAFETY: plain calls.
                unsafe { setpgid(0, 0) };
                if shell_first {
                    // SAFETY: plain call.
                    unsafe { raise(SIGSTOP) };
                    return 1;
                }
                let second = spawn(|| {
                    // SAFETY: plain call.
                    unsafe { raise(SIGSTOP) };
                    1
                });
                (wait(second, WUNTRACED) != (second, SIGSTOP << 8 | 0x7f)) as i32
            });
            let want = if shell_first { SIGSTOP << 8 | 0x7f } else { 0 };
            (wait(job, WUNTRACED) != (job, want)) as i32
        });
        // SAFETY: closing our end.
        unsafe { close(fds[1]) };
        assert_eq!(wait(shell, 0), (shell, 0));
        assert!(ended(fds[0]), "a stopped job was left behind (shell first: {shell_first})");
        // SAFETY: closing our end.
        unsafe { close(fds[0]) };
    }
}

fn main() {
    set(SIGCHLD, on_chld as *const () as usize, 4); // SA_SIGINFO
    stop_cont_threads();
    nocldstop();
    set(SIGCHLD, 0, 0);
    tstp_handler_and_read_restart();
    abandoned();
    println!("jobctl OK");
}
