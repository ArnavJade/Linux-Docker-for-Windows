// Faults on small stacks, as Go has them: with a handler on another stack, neither a fault nor
// a signal that comes with it may write below the stack pointer. The note makes this a "Go
// program" for winlinux, which looks after the faults of those only. Prints "gostack OK".
use std::arch::asm;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};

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
    fn syscall(n: i64, ...) -> i64;
    fn getpid() -> i32;
}

/// The note of Go's linker: name size, size, type 4, "Go", the id.
#[used]
#[unsafe(link_section = ".note.go.buildid")]
static NOTE: [u8; 20] = *b"\x04\0\0\0\x04\0\0\0\x04\0\0\0Go\0\0test";

const SIGUSR1: i32 = 10;
const SIGSEGV: i32 = 11;
const SA_SIGINFO_ONSTACK_RESTART: i32 = 0x4 | 0x0800_0000 | 0x1000_0000;
const ROUNDS: u32 = 3000;

static FAULTS: AtomicU32 = AtomicU32::new(0);
static KICKS: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicBool = AtomicBool::new(false);
static TRAPPED: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_trap(_: i32, _: *mut c_void, uc: *mut c_void) {
    // SAFETY: a ucontext, RIP as below.
    TRAPPED.store(unsafe { *uc.cast::<u64>().add(5 + 16) }, SeqCst);
}

extern "C" fn on_segv(_: i32, _: *mut c_void, uc: *mut c_void) {
    FAULTS.fetch_add(1, SeqCst);
    // SAFETY: a ucontext; gregs start at byte 40, RIP is the 17th. Skips the 3 bytes of the load.
    unsafe { *uc.cast::<u64>().add(5 + 16) += 3 };
}

extern "C" fn on_usr1(_: i32, _: *mut c_void, _: *mut c_void) {
    KICKS.fetch_add(1, SeqCst);
}

/// Loads from address 0 with the stack pointer at `sp` and `mark` + n in xmm n; gives back
/// what is in xmm0 to xmm7 then.
fn fault_at(sp: usize, mark: u64) -> [u64; 8] {
    let marks: [u64; 8] = std::array::from_fn(|n| mark + n as u64);
    let mut after = [0; 8];
    // SAFETY: the handler skips the load; the stack pointer comes back from a saved register.
    unsafe {
        asm!(
            "movq xmm0, [{m}]", "movq xmm1, [{m} + 8]", "movq xmm2, [{m} + 16]", "movq xmm3, [{m} + 24]",
            "movq xmm4, [{m} + 32]", "movq xmm5, [{m} + 40]", "movq xmm6, [{m} + 48]", "movq xmm7, [{m} + 56]",
            "mov r12, rsp",
            "mov rsp, {sp}",
            "mov rax, [rax]",
            "mov rsp, r12",
            "movq [{a}], xmm0", "movq [{a} + 8], xmm1", "movq [{a} + 16], xmm2", "movq [{a} + 24], xmm3",
            "movq [{a} + 32], xmm4", "movq [{a} + 40], xmm5", "movq [{a} + 48], xmm6", "movq [{a} + 56], xmm7",
            m = in(reg) &marks, sp = in(reg) sp, a = in(reg) &mut after,
            inout("rax") 0u64 => _, out("r12") _, out("xmm0") _, out("xmm1") _, out("xmm2") _,
            out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
        );
    }
    after
}

fn main() {
    let alt: &'static mut [u8] = vec![0u8; 256 << 10].leak();
    // SAFETY: plain calls with live structures; the stack is never freed.
    let me = unsafe {
        assert_eq!(sigaltstack(&[alt.as_mut_ptr() as usize, 0, alt.len()], std::ptr::null_mut()), 0);
        for (sig, f) in [(SIGSEGV, on_segv as *const () as usize), (SIGUSR1, on_usr1 as *const () as usize)] {
            let a = SigAction { handler: f, mask: [0; 16], flags: SA_SIGINFO_ONSTACK_RESTART, restorer: 0 };
            assert_eq!(sigaction(sig, &a, std::ptr::null_mut()), 0);
        }
        syscall(186) // gettid
    };
    // int3: the handler is told the address behind it (this fault too goes the supervisor's way)
    let behind: u64;
    // SAFETY: the SIGTRAP handler returns to the next instruction.
    unsafe {
        let a = SigAction { handler: on_trap as *const () as usize, mask: [0; 16], flags: SA_SIGINFO_ONSTACK_RESTART, restorer: 0 };
        assert_eq!(sigaction(5, &a, std::ptr::null_mut()), 0);
        asm!("lea {b}, [rip + 2f]", "int3", "2:", b = out(reg) behind);
    }
    assert_eq!(TRAPPED.load(SeqCst), behind, "RIP of SIGTRAP");
    let kicker = std::thread::spawn(move || {
        while !DONE.load(SeqCst) {
            // SAFETY: tgkill of the main thread, which lives until we are joined.
            unsafe { syscall(234, getpid() as i64, me, SIGUSR1 as i64) };
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    });
    let mut near = vec![0xa5u8; 64 << 10];
    let sp = (near.as_mut_ptr() as usize + near.len() - 64) & !15;
    // a fault keeps the vector registers too, also those Windows calls its own
    for i in 0..200 {
        let mark = 0x0fed_cba9_0000 + i;
        let (low, high): (u64, u64);
        // SAFETY: the handler skips the load; AVX is there on every machine we run on.
        unsafe {
            asm!(
                "vmovq xmm0, {m}", "vmovq xmm5, {m}",
                "vinsertf128 ymm1, ymm1, xmm0, 1",
                "mov rax, [rax]",
                "vextractf128 xmm2, ymm1, 1",
                "vmovq {low}, xmm5", "vmovq {high}, xmm2",
                "vzeroupper",
                m = in(reg) mark, low = out(reg) low, high = out(reg) high,
                inout("rax") 0u64 => _, out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm5") _,
            );
        }
        assert_eq!((low, high), (mark, mark), "vector registers after fault {i}");
    }
    FAULTS.store(0, SeqCst);
    for i in 0..ROUNDS {
        let mark = 0x1234_5678_0000 + ((i as u64) << 4);
        assert_eq!(fault_at(sp, mark), std::array::from_fn(|n| mark + n as u64), "round {i}");
        // SAFETY: reads our own buffer, which the compiler does not know to have a stack in it.
        let changed = near.iter().filter(|b| unsafe { std::ptr::read_volatile(*b) } != 0xa5).count();
        assert_eq!(changed, 0, "bytes below the stack pointer changed in round {i}");
    }
    DONE.store(true, SeqCst);
    kicker.join().unwrap();
    assert_eq!(FAULTS.load(SeqCst), ROUNDS);
    assert!(KICKS.load(SeqCst) > 0);
    println!("gostack OK");
}
