// A stack that is used up: the SIGSEGV handler on the alternate stack runs, on the main thread,
// on a thread, on a stack made by hand and in a fork child. A MAP_GROWSDOWN mapping grows, on
// use as a stack too, down to 1 MiB above the mapping below it. Prints "overflow OK".
use std::arch::asm;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn sigaltstack(new: *const [usize; 3], old: *mut [usize; 3]) -> i32;
    fn setrlimit(res: i32, lim: *const [u64; 2]) -> i32;
    fn mmap(addr: usize, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    fn mprotect(addr: usize, len: usize, prot: i32) -> i32;
    fn munmap(addr: usize, len: usize) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const ALT: usize = 64 << 10;

/// Where the handler sends the thread: stack pointer, instruction.
static BACK: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static HITS: AtomicU32 = AtomicU32::new(0);
static ADDR: AtomicU64 = AtomicU64::new(0);
static HANDLER_SP: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_segv(_: i32, info: *const u64, uc: *mut c_void) {
    let here = 0u8;
    HANDLER_SP.store(&raw const here as u64, SeqCst);
    HITS.fetch_add(1, SeqCst);
    // SAFETY: a siginfo (si_addr at byte 16) and a ucontext (gregs from byte 40; RSP, RIP
    // are the 16th and 17th).
    unsafe {
        ADDR.store(*info.add(2), SeqCst);
        let regs = uc.cast::<u64>().add(5);
        *regs.add(15) = BACK[0].load(SeqCst);
        *regs.add(16) = BACK[1].load(SeqCst);
    }
}

/// Fills the stack from `sp` (0: the own one) downwards, `step` bytes at a time.
#[inline(never)]
fn overflow(sp: usize, step: usize) {
    // SAFETY: the handler brings the stack pointer back and goes on at label 3.
    unsafe {
        asm!(
            "mov [{back}], rsp",
            "lea rax, [rip + 3f]",
            "mov [{back} + 8], rax",
            "test {sp}, {sp}",
            "jz 2f",
            "mov rsp, {sp}",
            "2:",
            "sub rsp, {step}",
            "mov [rsp], rax",
            "jmp 2b",
            "3:",
            back = in(reg) BACK.as_ptr(), sp = in(reg) sp, step = in(reg) step, out("rax") _,
        );
    }
}

fn alt_stack() -> usize {
    let alt: &'static mut [u8] = vec![0u8; ALT].leak();
    let base = alt.as_mut_ptr() as usize;
    // SAFETY: the stack is never freed.
    assert_eq!(unsafe { sigaltstack(&[base, 0, ALT], std::ptr::null_mut()) }, 0);
    base
}

/// Overflows twice with each step; `floor` < si_addr < `top`.
fn check(what: &str, alt: usize, sp: usize, floor: usize, top: usize) {
    for step in [8, 8, 4096, 4096] {
        let before = HITS.load(SeqCst);
        overflow(sp, step);
        assert_eq!(HITS.load(SeqCst), before + 1, "{what}, step {step}");
        let (on, addr) = (HANDLER_SP.load(SeqCst) as usize, ADDR.load(SeqCst) as usize);
        assert!((alt..alt + ALT).contains(&on), "{what}: handler at {on:#x}");
        assert!(floor < addr && addr < top, "{what}: fault at {addr:#x}, {floor:#x}..{top:#x}");
    }
}

/// MAP_GROWSDOWN: 16 pages of it, 1 MiB and more of free room below, then a page.
fn growsdown(alt: usize) {
    let (gap, len) = (256 * 4096, 1 << 20);
    // SAFETY: plain calls; we map within the range that was free a moment ago.
    let (floor, top) = unsafe {
        let base = mmap(0, gap + len, 3, 0x22, -1, 0);
        assert_ne!(base, usize::MAX);
        assert_eq!(munmap(base, gap + len), 0);
        let top = base + gap + len;
        let low = top - (64 << 10);
        assert_eq!(mmap(low, 64 << 10, 3, 0x132, -1, 0), low); // FIXED | GROWSDOWN
        assert_eq!(mmap(base, 4096, 3, 0x32, -1, 0), base);
        // a use below the mapping grows it, in this process and in a fork child
        let at = (low - 3 * 4096) as *mut u64;
        assert_eq!(at.read_volatile(), 0);
        at.write_volatile(7);
        assert_eq!(at.read_volatile(), 7);
        let pid = fork();
        if pid == 0 {
            ((low - 64 * 4096) as *mut u64).write_volatile(8);
            _exit((at.read_volatile() != 7) as i32);
        }
        let mut status = -1;
        assert_eq!(waitpid(pid, &mut status, 0), pid);
        assert_eq!(status, 0, "growth in a fork child");
        (base, top)
    };
    // as a stack it grows until the gap to the page below is reached
    check("growsdown", alt, top, floor, floor + 4096 + gap);
}

fn main() {
    let local = 0u8;
    let here = &raw const local as usize;
    // SAFETY: plain calls with live structures.
    unsafe {
        // Docker's usual limit, whatever the host's is
        assert_eq!(setrlimit(3, &[8 << 20, 8 << 20]), 0);
        let a = SigAction {
            handler: on_segv as *const () as usize,
            mask: [0; 16],
            flags: 0x4 | 0x0800_0000, // SA_SIGINFO | SA_ONSTACK
            restorer: 0,
        };
        assert_eq!(sigaction(11, &a, std::ptr::null_mut()), 0);
    }
    let alt = alt_stack();
    check("main stack", alt, 0, here - (32 << 20), here);

    // a stack made by hand, with a guard page made by mprotect
    let len = 256 << 10;
    // SAFETY: plain calls; the mapping is private to us.
    let base = unsafe { mmap(0, len, 3, 0x22, -1, 0) };
    assert_ne!(base, usize::MAX);
    // SAFETY: the lowest page of it.
    assert_eq!(unsafe { mprotect(base, 4096, 0) }, 0);
    check("guard page", alt, base + len, base - 4096, base + 4096);

    std::thread::spawn(|| {
        let local = 0u8;
        let here = &raw const local as usize;
        check("thread", alt_stack(), 0, here - (64 << 20), here);
    })
    .join()
    .unwrap();

    growsdown(alt);

    // the child inherits the handler and the alternate stack
    // SAFETY: the child only overflows and leaves.
    unsafe {
        let pid = fork();
        if pid == 0 {
            check("fork child", alt, 0, here - (32 << 20), here);
            _exit(0);
        }
        let mut status = -1;
        assert_eq!(waitpid(pid, &mut status, 0), pid);
        assert_eq!(status, 0, "fork child");
    }
    println!("overflow OK");
}
