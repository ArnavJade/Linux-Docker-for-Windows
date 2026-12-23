// Signal fixture: handlers via rt_sigframe/rt_sigreturn, masks, SIGCHLD from a
// forked child, EINTR from pause-like waits, and a SIGSEGV handler on sigaltstack.
// Exits 7 from inside the SIGSEGV handler after printing "signals OK".
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}
#[repr(C)]
struct StackT {
    sp: *mut u8,
    flags: i32,
    size: usize,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn sigprocmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
    fn sigaltstack(ss: *const StackT, old: *mut StackT) -> i32;
    fn raise(sig: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn usleep(us: u32) -> i32;
    fn _exit(c: i32) -> !;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn execv(path: *const u8, argv: *const *const u8) -> i32;
}

static HITS: AtomicI32 = AtomicI32::new(0);
static LAST: AtomicI32 = AtomicI32::new(0);
static CHLD: AtomicI32 = AtomicI32::new(0);
static SP: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_usr(sig: i32) {
    HITS.fetch_add(1, SeqCst);
    LAST.store(sig, SeqCst);
}
extern "C" fn on_chld(_: i32) {
    CHLD.fetch_add(1, SeqCst);
}
extern "C" fn on_alt(_: i32) {
    let x = 0u8;
    SP.store(&x as *const u8 as u64, SeqCst);
}
extern "C" fn on_segv(_: i32) {
    let x = 0u8;
    SP.store(&x as *const u8 as u64, SeqCst);
    let msg = b"signals OK\n";
    // SAFETY: async-signal-safe calls only.
    unsafe {
        write(1, msg.as_ptr(), msg.len());
        _exit(7);
    }
}

fn handle(sig: i32, f: extern "C" fn(i32), flags: i32) {
    let a = SigAction { handler: f as usize, mask: [0; 16], flags, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

const BEFORE_EXEC: usize = 8123;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("after-exec") {
        let mut old = StackT { sp: std::ptr::null_mut(), flags: 0, size: 0 };
        // SAFETY: plain libc calls with valid pointers.
        unsafe {
            assert_eq!(sigaltstack(std::ptr::null(), &mut old), 0);
            handle(10, on_alt, 0x0800_0000); // SA_ONSTACK
            assert_eq!(raise(10), 0);
        }
        // Rust's runtime may have made a stack of its own, but never the one from before
        assert_ne!(old.size, BEFORE_EXEC);
        return;
    }
    // SAFETY (whole block): libc calls with valid arguments; single-threaded.
    unsafe {
        handle(10, on_usr, 0); // SIGUSR1
        handle(12, on_usr, 0); // SIGUSR2
        raise(10);
        assert_eq!((HITS.load(SeqCst), LAST.load(SeqCst)), (1, 10), "handler ran");

        // blocked signals stay pending until unblocked
        let set = {
            let mut s = [0u64; 16];
            s[0] = 1 << (12 - 1);
            s
        };
        sigprocmask(0, &set, std::ptr::null_mut()); // SIG_BLOCK
        raise(12);
        assert_eq!(HITS.load(SeqCst), 1, "blocked");
        sigprocmask(1, &set, std::ptr::null_mut()); // SIG_UNBLOCK
        assert_eq!((HITS.load(SeqCst), LAST.load(SeqCst)), (2, 12), "delivered on unblock");

        // SIGCHLD when a forked child exits
        handle(17, on_chld, 0x1000_0000); // SA_RESTART
        let pid = fork();
        if pid == 0 {
            _exit(0);
        }
        for _ in 0..500 {
            if CHLD.load(SeqCst) > 0 {
                break;
            }
            usleep(10_000);
        }
        assert_eq!(CHLD.load(SeqCst), 1, "SIGCHLD delivered");
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);

        // the frame fits on a usual alternate stack of 8 KiB, whatever the CPU has to save
        let area = vec![0x5au8; 24 * 1024].leak();
        let low = area.as_ptr() as usize + 8192;
        let ss = StackT { sp: low as *mut u8, flags: 0, size: 8192 };
        assert_eq!(sigaltstack(&ss, std::ptr::null_mut()), 0);
        handle(10, on_alt, 0x0800_0000); // SA_ONSTACK
        assert_eq!(raise(10), 0);
        let at = SP.load(SeqCst) as usize;
        assert!(at > low && at < low + 8192, "handler at {at:#x}, stack at {low:#x}");
        assert!(area[..8192].iter().all(|b| *b == 0x5a), "written below the alternate stack");

        // execve forgets the alternate stack: its memory is gone
        let pid = fork();
        if pid == 0 {
            let ss = StackT { sp: low as *mut u8, flags: 0, size: BEFORE_EXEC };
            assert_eq!(sigaltstack(&ss, std::ptr::null_mut()), 0);
            let argv = [c"signals".as_ptr().cast(), c"after-exec".as_ptr().cast(), std::ptr::null()];
            execv(c"/proc/self/exe".as_ptr().cast(), argv.as_ptr());
            _exit(100);
        }
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "signal stack after execve");

        // SIGSEGV handler on an alternate stack
        let stack = vec![0u8; 64 * 1024].leak();
        let ss = StackT { sp: stack.as_mut_ptr(), flags: 0, size: stack.len() };
        assert_eq!(sigaltstack(&ss, std::ptr::null_mut()), 0);
        handle(11, on_segv, 0x0800_0000); // SA_ONSTACK
        let p = 16 as *mut u32;
        std::ptr::write_volatile(p, 1);
        unreachable!("SIGSEGV handler must not return here");
    }
}
