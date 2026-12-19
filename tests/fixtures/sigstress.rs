// D-G24 stress: a thread spins in `fs:`-relative code (rewritten into stubs that keep
// a guest register in a TEB scratch slot) holding a magic value in r11, while the
// main thread tgkills it thousands of times. The handler runs its own fs: access with
// a different r11, so a signal that lands inside a stub would corrupt r11.
// Prints "sigstress OK" (exit 0).
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn syscall(nr: i64, ...) -> i64;
    fn getpid() -> i32;
}

static HITS: AtomicU64 = AtomicU64::new(0);
static BAD: AtomicU64 = AtomicU64::new(0);
static TID: AtomicI32 = AtomicI32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
const MAGIC: u64 = 0x5151_7272;

extern "C" fn on_usr(_: i32) {
    // SAFETY: reads this thread's TCB self pointer at fs:[0] (always mapped).
    unsafe {
        std::arch::asm!("mov r11, 0xdead", "mov rax, qword ptr fs:[0]",
            out("rax") _, out("r11") _, options(nostack));
    }
    HITS.fetch_add(1, SeqCst);
}

fn spin() {
    // SAFETY: gettid has no arguments.
    TID.store(unsafe { syscall(186) } as i32, SeqCst);
    while !STOP.load(SeqCst) {
        let bad: u64;
        // SAFETY: fs:[0] is the TCB self pointer; registers are declared clobbered.
        unsafe {
            std::arch::asm!(
                "mov r11, {m}",
                "xor {b}, {b}",
                "mov ecx, 100000",
                "2:",
                "mov rax, qword ptr fs:[0]",
                "cmp r11, {m}",
                "je 3f",
                "inc {b}",
                "mov r11, {m}",
                "3:",
                "dec ecx",
                "jnz 2b",
                m = const MAGIC,
                b = out(reg) bad,
                out("rax") _, out("rcx") _, out("r11") _,
                options(nostack),
            );
        }
        BAD.fetch_add(bad, SeqCst);
    }
}

fn main() {
    let a = SigAction { handler: on_usr as *const () as usize, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(10, &a, std::ptr::null_mut()) }, 0);
    let t = std::thread::spawn(spin);
    while TID.load(SeqCst) == 0 {
        std::thread::yield_now();
    }
    // SAFETY: plain syscalls with integer args.
    let pid = unsafe { getpid() };
    let tid = TID.load(SeqCst);
    let n = 3000;
    for _ in 0..n {
        let h = HITS.load(SeqCst);
        // SAFETY: tgkill(pid, tid, SIGUSR1).
        assert_eq!(unsafe { syscall(234, pid as i64, tid as i64, 10i64) }, 0);
        for _ in 0..2_000_000 {
            if HITS.load(SeqCst) != h {
                break;
            }
            std::hint::spin_loop();
        }
    }
    STOP.store(true, SeqCst);
    t.join().unwrap();
    let (hits, bad) = (HITS.load(SeqCst), BAD.load(SeqCst));
    if bad == 0 && hits > n / 2 {
        println!("sigstress OK");
    } else {
        println!("sigstress FAIL hits={hits} corrupted={bad}");
        std::process::exit(1);
    }
}
