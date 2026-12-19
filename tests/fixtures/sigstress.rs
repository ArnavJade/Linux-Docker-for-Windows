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

static PAGE: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_segv(_: i32) {
    // The handler's own fs: stub overwrites the TEB scratch slot (r11 = 0xdead).
    on_usr(0);
    // SAFETY: mprotect(PAGE, 4096, PROT_READ|PROT_WRITE) of our own mapping.
    unsafe { syscall(10, PAGE.load(SeqCst) as i64, 4096i64, 3i64) };
}

/// D56: a synchronous fault on the memory operand inside an fs: stub, whose handler
/// returns: the faulting instruction re-runs and the stub restores r11 from the
/// scratch slot, which the signal frame must have saved across the handler.
fn sync_fault_in_stub() {
    // SAFETY: mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0).
    let page = unsafe { syscall(9, 0i64, 4096i64, 0i64, 0x22i64, -1i64, 0i64) } as u64;
    PAGE.store(page, SeqCst);
    let a = SigAction { handler: on_segv as *const () as usize, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(11, &a, std::ptr::null_mut()) }, 0);
    let fsbase: u64;
    // SAFETY: fs:[0] is the TCB self pointer.
    unsafe { std::arch::asm!("mov {f}, qword ptr fs:[0]", f = out(reg) fsbase, options(nostack)) };
    let r11: u64;
    // SAFETY: fs:[rcx] = PAGE, made readable by the SIGSEGV handler.
    unsafe {
        std::arch::asm!(
            "mov r11, {m}",
            "mov rax, qword ptr fs:[rcx]",
            "mov {o}, r11",
            m = in(reg) MAGIC, o = out(reg) r11,
            in("rcx") page.wrapping_sub(fsbase), out("rax") _, out("r11") _,
            options(nostack),
        );
    }
    assert_eq!(r11, MAGIC, "fs: stub register clobbered across a returning SIGSEGV handler");
}

fn main() {
    sync_fault_in_stub();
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
