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
    fn getpid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn syscall(n: i64, ...) -> i64;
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
static ASKED: AtomicI32 = AtomicI32::new(0);
/// The flags of the stack it runs on, and the error when it asks for another.
extern "C" fn on_alt_asks(_: i32) {
    let mut old = StackT { sp: std::ptr::null_mut(), flags: 0, size: 0 };
    // SAFETY: a valid place for the answer.
    unsafe { sigaltstack(std::ptr::null(), &mut old) };
    ASKED.store(old.flags << 8 | altstack(old.sp as usize, 8192).unwrap_or(0), SeqCst);
}

/// The error of the raw call: the C library has a least size of its own.
fn altstack(sp: usize, size: usize) -> Option<i32> {
    let ss = StackT { sp: sp as *mut u8, flags: 0, size };
    let nr = if cfg!(target_arch = "aarch64") { 132 } else { 131 };
    // SAFETY: a valid stack_t; the callers own the memory it names.
    let r = unsafe { syscall(nr, &ss, 0i64) };
    (r != 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap())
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

/// Syscall numbers: gettid, tgkill, futex.
const ARM: bool = cfg!(target_arch = "aarch64");
const GETTID: i64 = if ARM { 178 } else { 186 };
const TGKILL: i64 = if ARM { 131 } else { 234 };
const FUTEX: i64 = if ARM { 98 } else { 202 };
static WHO: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_who(_: i32) {
    // SAFETY: gettid; musl's own would tell the tid of the thread-local storage.
    WHO.store(unsafe { syscall(GETTID) as i32 }, SeqCst);
}

/// A signal for the process goes to the main thread while that does not block it.
fn main_thread_first() {
    // SAFETY: valid signal numbers and a handler that only stores.
    unsafe {
        handle(10, on_who, 0);
        let me = getpid();
        let send = move || assert_eq!(kill(me, 10), 0);
        static STOP: AtomicI32 = AtomicI32::new(0);
        let idle: Vec<_> = (0..3)
            .map(|_| {
                std::thread::spawn(|| {
                    while STOP.load(SeqCst) == 0 {
                        usleep(1000);
                    }
                })
            })
            .collect();
        for i in 0..60 {
            WHO.store(0, SeqCst);
            // by a thread while we sleep, by a thread while we run, by ourselves
            let t = (i % 3 < 2).then(|| {
                std::thread::spawn(move || {
                    usleep(2000);
                    send();
                })
            });
            if t.is_none() {
                send();
            }
            while WHO.load(SeqCst) == 0 {
                if i % 3 == 0 {
                    usleep(20_000);
                }
                std::hint::spin_loop();
            }
            assert_eq!(WHO.load(SeqCst), me, "round {i}");
            if let Some(t) = t {
                t.join().unwrap();
            }
        }
        // blocked here: one of the others takes it
        let mut set = [0u64; 16];
        set[0] = 1 << (10 - 1);
        WHO.store(0, SeqCst);
        sigprocmask(0, &set, std::ptr::null_mut());
        send();
        while WHO.load(SeqCst) == 0 {
            usleep(1000);
        }
        assert_ne!(WHO.load(SeqCst), me);
        sigprocmask(1, &set, std::ptr::null_mut());
        STOP.store(1, SeqCst);
        idle.into_iter().for_each(|t| t.join().unwrap());
    }
}

static NEW: AtomicI32 = AtomicI32::new(0);
static LET_GO: AtomicI32 = AtomicI32::new(0);

#[cfg(target_arch = "x86_64")] // its assembly
extern "C" fn new_thread() -> ! {
    // raw calls only: it has no thread-local storage of its own
    while LET_GO.load(SeqCst) == 0 {
        std::hint::spin_loop();
    }
    // SAFETY: exit(2) of this thread.
    unsafe { std::arch::asm!("syscall", in("rax") 60, in("rdi") 0, options(noreturn)) }
}

/// A thread is there as soon as clone returns: in /proc, and for tgkill, whose signal it
/// gets however early it comes.
#[cfg(target_arch = "x86_64")] // its assembly
fn threads_from_the_start() {
    let mut stack = vec![0u8; 65536];
    // SAFETY: a stack of its own that outlives the thread (joined by its cleared tid);
    // the thread and the handler make no libc calls but gettid.
    unsafe {
        handle(10, on_who, 0);
        let top = ((stack.as_mut_ptr().add(65536 - 64)) as usize & !15) as *mut u8;
        for i in 0..200 {
            WHO.store(0, SeqCst);
            LET_GO.store(0, SeqCst);
            NEW.store(-1, SeqCst);
            // VM FS FILES SIGHAND THREAD SYSVSEM CHILD_CLEARTID
            let flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x200000;
            let t: i64; // (musl's clone makes no threads)
            std::arch::asm!(
                "syscall", "test eax, eax", "jnz 2f", "xor ebp, ebp", "call {f}", "2:",
                f = in(reg) new_thread as extern "C" fn() -> !,
                inout("rax") 56i64 => t, in("rdi") flags as i64, in("rsi") top, in("rdx") 0,
                in("r10") NEW.as_ptr(), in("r8") 0, out("rcx") _, out("r11") _,
            );
            let t = t as i32;
            assert!(t > 0);
            assert_eq!(syscall(TGKILL, getpid() as i64, t as i64, 10i64), 0, "tgkill, round {i}");
            assert!(std::fs::metadata(format!("/proc/self/task/{t}")).is_ok(), "task, round {i}");
            let t0 = std::time::Instant::now();
            while WHO.load(SeqCst) == 0 {
                assert!(t0.elapsed().as_secs() < 5, "round {i}: the signal is lost");
                std::hint::spin_loop();
            }
            assert_eq!(WHO.load(SeqCst), t);
            LET_GO.store(1, SeqCst);
            while NEW.load(SeqCst) != 0 {
                syscall(FUTEX, NEW.as_ptr(), 0i64, -1i64, 0usize);
            }
        }
    }
}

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

        #[cfg(target_arch = "x86_64")]
        threads_from_the_start();
        main_thread_first();
        handle(10, on_usr, 0);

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

        // MINSIGSTKSZ is the least; a handler that runs on the stack cannot replace it
        const MIN: usize = if cfg!(target_arch = "aarch64") { 5120 } else { 2048 };
        assert_eq!(altstack(low, MIN - 1), Some(12)); // ENOMEM
        assert_eq!(altstack(low, MIN), None);
        assert_eq!(altstack(low, 8192), None);
        handle(10, on_alt_asks, 0x0800_0000); // SA_ONSTACK
        assert_eq!(raise(10), 0);
        assert_eq!(ASKED.load(SeqCst), 1 << 8 | 1, "SS_ONSTACK, EPERM");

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
