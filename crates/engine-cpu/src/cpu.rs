//! Native guest execution: per-thread context, SysV<->Win64 trampolines and VEH.
//!
//! Flow: `run(ctx)` -> `winlinux_enter_guest` saves host callee-saved state, loads
//! guest state from `ctx` and jumps to guest code. A rewritten `syscall` reaches
//! `winlinux_syscall_entry` (via the runtime entry stub that loads `ctx` into R11
//! from the TEB TLS slot), which saves all guest state and returns from
//! `winlinux_enter_guest` with `stop = STOP_SYSCALL`. Faults in guest code are
//! caught by the VEH, which copies the CPU context into `ctx` and also exits.
//! Linux `syscall` clobbers RCX (= return RIP) and R11 (= RFLAGS), which is why
//! the entry path may use them. The guest red zone (128 bytes below RSP) is never
//! written; the host side runs on the thread's own Windows stack.
use crate::backend::GuestRegs;
use crate::vdso;
use iced_x86::{Decoder, DecoderOptions, Register};
use std::arch::{asm, global_asm};
use std::collections::HashSet;
use std::mem::offset_of;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::{TlsAlloc, TlsGetValue, TlsSetValue};

pub const STOP_SYSCALL: u64 = 1;
pub const STOP_FAULT: u64 = 2;
/// Stopped by `interrupt` (async signal injection) between two guest instructions.
pub const STOP_ASYNC: u64 = 3;
pub const XSAVE_SIZE: usize = 0x3000;

#[repr(C, align(64))]
pub struct ThreadCtx {
    pub regs: GuestRegs,
    pub host_rsp: u64,
    pub in_guest: u64,
    pub stop: u64,
    /// Windows exception code / fault address / access kind (0 read, 1 write, 8 exec).
    pub fault_code: u64,
    pub fault_addr: u64,
    pub fault_access: u64,
    /// Single step: 1 = stop after the next instruction, 2 = that one is running.
    step: u64,
    _pad: [u64; 5],
    pub xsave: [u8; XSAVE_SIZE],
    /// From the supervisor (engine-vfs, faults.rs): the record and context of a fault.
    fault: Fault,
    /// The thread has looked for signals and goes into guest code: `interrupt` tries again.
    pub entering: std::sync::atomic::AtomicBool,
    /// Of an arm64 thread: it is interpreted, and only `regs.rsp` and `regs.rip` of the
    /// above mirror it.
    pub a64: Option<Box<crate::a64::State>>,
}

#[repr(C, align(16))]
struct Fault {
    record: EXCEPTION_RECORD,
    _pad: u64,
    context: CONTEXT,
}
const _: () = assert!(offset_of!(Fault, context) == 160);
// SAFETY: its pointers are addresses in the guest; nobody follows them.
unsafe impl Send for Fault {}
const _: () = assert!(offset_of!(ThreadCtx, xsave) % 64 == 0);

impl ThreadCtx {
    pub fn new() -> Box<ThreadCtx> {
        // SAFETY: all-zero is a valid ThreadCtx (plain integers / byte arrays).
        let mut c: Box<ThreadCtx> = unsafe { Box::new_zeroed().assume_init() };
        c.regs.rflags = 0x202;
        c.reset_fpu();
        c
    }

    /// The FPU state a program and a signal handler start with. XSTATE_BV 0 makes xrstor
    /// load the init state for everything except MXCSR.
    pub fn reset_fpu(&mut self) {
        self.xsave[..576].fill(0);
        // Legacy region: FCW (x87 control) = 0x37F at 0, MXCSR = 0x1F80 at 24.
        self.xsave[0..2].copy_from_slice(&0x37Fu16.to_le_bytes());
        self.xsave[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
    }

    /// What the system call returns.
    pub fn set_ret(&mut self, v: u64) {
        match &mut self.a64 {
            Some(a) => a.regs.x[0] = v,
            None => {
                self.regs.rax = v;
                self.regs.r11 = self.regs.rflags; // as `syscall` leaves it
            }
        }
    }

    /// The next `run` ends after one instruction (a system call counts as one).
    pub fn set_step(&mut self, on: bool) {
        self.step = on as u64;
        if on {
            // r11 differs from it, so `winlinux_enter_guest` takes its general path
            self.regs.rflags |= TRAP_FLAG;
        }
    }

    /// Guest MXCSR from the saved XSAVE area.
    pub fn mxcsr(&self) -> u32 {
        u32::from_le_bytes(self.xsave[24..28].try_into().unwrap())
    }
}

const TRAP_FLAG: u64 = 0x100;

macro_rules! r {
    ($f:ident) => {
        offset_of!(ThreadCtx, regs) + offset_of!(GuestRegs, $f)
    };
}

global_asm!(
    ".globl winlinux_enter_guest",
    "winlinux_enter_guest:",
    "push rbx", "push rbp", "push rdi", "push rsi", "push r12", "push r13", "push r14", "push r15",
    "sub rsp, 168",
    "movdqu [rsp], xmm6", "movdqu [rsp+16], xmm7", "movdqu [rsp+32], xmm8", "movdqu [rsp+48], xmm9",
    "movdqu [rsp+64], xmm10", "movdqu [rsp+80], xmm11", "movdqu [rsp+96], xmm12", "movdqu [rsp+112], xmm13",
    "movdqu [rsp+128], xmm14", "movdqu [rsp+144], xmm15",
    "stmxcsr [rsp+160]", "fnstcw [rsp+164]",
    "mov [rcx + {host_rsp}], rsp",
    "mov r11, rcx",
    ".globl winlinux_resume",
    "winlinux_resume:", // r11 = ctx, rsp = its host_rsp
    "mov qword ptr [r11 + {in_guest}], 1",
    "mov eax, -1", "mov edx, -1",
    "xrstor64 [r11 + {xsave}]",
    "mov rax, [r11 + {fs}]",
    "wrfsbase rax",
    "mov rax, [r11 + {gs}]",
    "mov gs:[{gs_slot}], rax",
    // Touches no guest memory: the stack may be gone (musl __unmapself: munmap(own stack);
    // exit), or end just below, with another goroutine's behind it.
    "mov rax, [r11 + {rip}]",
    "mov gs:[{resume}], rax",
    "push qword ptr [r11 + {rflags}]",
    "popfq",
    "mov rax, [r11 + {rax}]", "mov rbx, [r11 + {rbx}]", "mov rcx, [r11 + {rcx}]", "mov rdx, [r11 + {rdx}]",
    "mov rsi, [r11 + {rsi}]", "mov rdi, [r11 + {rdi}]", "mov rbp, [r11 + {rbp}]", "mov r8, [r11 + {r8}]",
    "mov r9, [r11 + {r9}]", "mov r10, [r11 + {r10}]", "mov r12, [r11 + {r12}]", "mov r13, [r11 + {r13}]",
    "mov r14, [r11 + {r14}]", "mov r15, [r11 + {r15}]",
    "mov rsp, [r11 + {rsp}]",
    "mov r11, [r11 + {r11}]",
    "jmp qword ptr gs:[{resume}]",

    // Entered from guest code with R11 = ctx, RCX = return RIP, everything else guest.
    ".globl winlinux_syscall_entry",
    "winlinux_syscall_entry:",
    "mov [r11 + {rax}], rax", "mov [r11 + {rbx}], rbx", "mov [r11 + {rdx}], rdx", "mov [r11 + {rsi}], rsi",
    "mov [r11 + {rdi}], rdi", "mov [r11 + {rbp}], rbp", "mov [r11 + {r8}], r8", "mov [r11 + {r9}], r9",
    "mov [r11 + {r10}], r10", "mov [r11 + {r12}], r12", "mov [r11 + {r13}], r13", "mov [r11 + {r14}], r14",
    "mov [r11 + {r15}], r15",
    "mov [r11 + {rip}], rcx",
    "mov [r11 + {rcx}], rcx",
    "mov [r11 + {rsp}], rsp",
    // RFLAGS via the host stack: the guest stack may be gone (see above).
    "mov rsp, [r11 + {host_rsp}]",
    "pushfq",
    "pop rax",
    "mov [r11 + {rflags}], rax",
    "mov [r11 + {r11}], rax",
    "mov eax, -1", "mov edx, -1",
    "xsave64 [r11 + {xsave}]",
    "mov qword ptr [r11 + {stop}], 1",
    // Return from winlinux_enter_guest to the host.
    ".globl winlinux_exit_to_host",
    "winlinux_exit_to_host:",
    "mov qword ptr [r11 + {in_guest}], 0",
    "mov rsp, [r11 + {host_rsp}]",
    "movdqu xmm6, [rsp]", "movdqu xmm7, [rsp+16]", "movdqu xmm8, [rsp+32]", "movdqu xmm9, [rsp+48]",
    "movdqu xmm10, [rsp+64]", "movdqu xmm11, [rsp+80]", "movdqu xmm12, [rsp+96]", "movdqu xmm13, [rsp+112]",
    "movdqu xmm14, [rsp+128]", "movdqu xmm15, [rsp+144]",
    // fnclex: fldcw would report an x87 exception that the guest left pending
    "ldmxcsr [rsp+160]", "fnclex", "fldcw [rsp+164]",
    "add rsp, 168",
    "pop r15", "pop r14", "pop r13", "pop r12", "pop rsi", "pop rdi", "pop rbp", "pop rbx",
    "ret",

    // Entered by `interrupt` redirecting a suspended guest thread: R11 = ctx, and the
    // guest RIP and R11 were already stored in ctx. Touches no guest memory.
    ".globl winlinux_async_entry",
    "winlinux_async_entry:",
    "mov [r11 + {rax}], rax", "mov [r11 + {rbx}], rbx", "mov [r11 + {rcx}], rcx", "mov [r11 + {rdx}], rdx",
    "mov [r11 + {rsi}], rsi", "mov [r11 + {rdi}], rdi", "mov [r11 + {rbp}], rbp", "mov [r11 + {r8}], r8",
    "mov [r11 + {r9}], r9", "mov [r11 + {r10}], r10", "mov [r11 + {r12}], r12", "mov [r11 + {r13}], r13",
    "mov [r11 + {r14}], r14", "mov [r11 + {r15}], r15",
    "mov [r11 + {rsp}], rsp",
    "mov rsp, [r11 + {host_rsp}]",
    "pushfq",
    "pop rax",
    "mov [r11 + {rflags}], rax",
    "mov eax, -1", "mov edx, -1",
    "xsave64 [r11 + {xsave}]",
    "mov qword ptr [r11 + {stop}], 3",
    "jmp winlinux_exit_to_host",

    // Host copy to/from guest memory that survives a concurrent munmap/mprotect
    // (D-G13): win64 (dst, src, n) -> 0, or 1 if `rep movsb` faulted (the VEH moves
    // RIP from copy_insn to copy_fixup).
    ".globl winlinux_copy_guest",
    "winlinux_copy_guest:",
    "push rdi", "push rsi",
    "mov rdi, rcx", "mov rsi, rdx", "mov rcx, r8",
    "cld",
    ".globl winlinux_copy_insn",
    "winlinux_copy_insn:",
    "rep movsb",
    "xor eax, eax",
    "pop rsi", "pop rdi",
    "ret",
    ".globl winlinux_copy_fixup",
    "winlinux_copy_fixup:",
    "mov eax, 1",
    "pop rsi", "pop rdi",
    "ret",

    // Entered via VEH redirect after a guest fault; GPRs already copied by the VEH.
    ".globl winlinux_fault_entry",
    "winlinux_fault_entry:",
    "mov eax, -1", "mov edx, -1",
    "xsave64 [r11 + {xsave}]",
    "jmp winlinux_exit_to_host",

    // Where the supervisor puts a thread whose guest code faulted (engine-vfs, faults.rs):
    // rcx = where in the board it left what it knows, rdx = where the TEB has our ctx, all
    // else as the guest left it: its stack must not be touched.
    // Asks the VEH as Windows would, then goes on as it says. Not with NtContinue: without
    // floating point state in the context it loads xmm0 to xmm5 with what is on the kernel stack.
    ".globl winlinux_debug_entry",
    "winlinux_debug_entry:",
    "mov rbx, gs:[rdx]",
    "test rbx, rbx",
    "jz 2f",
    "cmp qword ptr [rbx + {in_guest}], 0",
    "je 2f",
    "mov rsp, [rbx + {host_rsp}]",
    "mov rsi, rcx",
    "mov eax, -1", "mov edx, -1",
    "xsave64 [rbx + {xsave}]",
    "ldmxcsr [rsp+160]", "fnclex", "fldcw [rsp+164]",
    "sub rsp, 32",
    "mov rcx, rbx", "mov rdx, rsi",
    "call {told}",
    "add rsp, 32",
    "mov r11, rbx",
    "test al, al",
    "jnz winlinux_resume",
    "jmp winlinux_exit_to_host",
    "2:", // a fault of host code outside of all images: there is none that we know of
    "ud2",
    told = sym debugged,
    resume = const 0x1480 + RESUME_SLOT * 8,
    host_rsp = const offset_of!(ThreadCtx, host_rsp),
    in_guest = const offset_of!(ThreadCtx, in_guest),
    stop = const offset_of!(ThreadCtx, stop),
    xsave = const offset_of!(ThreadCtx, xsave),
    gs_slot = const 0x1480 + GS_SLOT * 8,
    gs = const r!(gs_base),
    fs = const r!(fs_base),
    rsp = const r!(rsp), rip = const r!(rip), rflags = const r!(rflags),
    rax = const r!(rax), rbx = const r!(rbx), rcx = const r!(rcx), rdx = const r!(rdx),
    rsi = const r!(rsi), rdi = const r!(rdi), rbp = const r!(rbp), r8 = const r!(r8),
    r9 = const r!(r9), r10 = const r!(r10), r11 = const r!(r11), r12 = const r!(r12),
    r13 = const r!(r13), r14 = const r!(r14), r15 = const r!(r15),
);

#[allow(improper_ctypes)] // the asm knows ThreadCtx by offsets
unsafe extern "win64" {
    fn winlinux_enter_guest(ctx: *mut ThreadCtx);
    fn winlinux_syscall_entry();
    fn winlinux_fault_entry();
    fn winlinux_async_entry();
    fn winlinux_copy_guest(dst: *mut u8, src: *const u8, n: usize) -> u32;
    fn winlinux_copy_insn();
    fn winlinux_copy_fixup();
    fn winlinux_debug_entry();
}

/// See `winlinux_debug_entry`: does the thread go on where the VEH says (with `ctx.regs`)? Or
/// is it a stop for the host?
unsafe extern "win64" fn debugged(ctx: *mut ThreadCtx, place: usize) -> bool {
    // SAFETY: the running thread's context; the supervisor has filled the place, and gives it
    // to nobody else before the word behind the fault is 0.
    let handled = unsafe {
        let from = (BOARD.load(Ordering::SeqCst) + place) as *const Fault;
        (&raw mut (*ctx).fault).write(from.read());
        (*from.add(1).cast::<AtomicU64>()).store(0, Ordering::SeqCst);
        let f = &raw mut (*ctx).fault;
        let mut info = EXCEPTION_POINTERS {
            ExceptionRecord: &raw mut (*f).record,
            ContextRecord: &raw mut (*f).context,
        };
        veh(&mut info)
    };
    if handled == 0 {
        eprintln!("winlinux: a fault that nobody handles");
        std::process::abort();
    }
    // SAFETY: as above.
    let ctx = unsafe { &mut *ctx };
    if ctx.fault.context.Rip == winlinux_fault_entry as *const () as u64 {
        return false;
    }
    ctx.regs.load(&ctx.fault.context);
    true
}

/// Where the supervisor tells of faults (engine-vfs, faults.rs `Board`), set before it does.
pub static BOARD: AtomicUsize = AtomicUsize::new(0);

/// What the supervisor needs to know of us: engine-vfs, faults.rs `Entry`.
pub fn fault_entry() -> [u64; 3] {
    [
        0x1480 + g().tls_index as u64 * 8,
        winlinux_debug_entry as *const () as u64,
        winlinux_async_entry as *const () as u64,
    ]
}

/// Copies `n` bytes from `src` to `dst`, either of which may be guest memory that
/// another guest thread unmaps or protects meanwhile: returns false instead of
/// crashing the process if an access faults (the bytes before it are copied).
/// # Safety
/// The ranges must not overlap and must not cover host memory other than plain
/// buffers owned by the caller (a fault there is also turned into `false`).
pub unsafe fn copy_guest(dst: *mut u8, src: *const u8, n: usize) -> bool {
    let _ = g(); // the VEH that does the fix-up
    // SAFETY: per the contract; faults are caught by the VEH (see winlinux_copy_insn).
    n == 0 || unsafe { winlinux_copy_guest(dst, src, n) } == 0
}

/// The number of the system call that the vsyscall page has at `at`.
fn vsyscall(at: u64) -> Option<u64> {
    match at {
        0xffff_ffff_ff60_0000 => Some(96),  // gettimeofday
        0xffff_ffff_ff60_0400 => Some(201), // time
        0xffff_ffff_ff60_0800 => Some(309), // getcpu
        _ => None,
    }
}

struct Globals {
    tls_index: u32,
    /// TEB TLS slots read by rewritten `fs:` instructions: guest FS base, scratch.
    fs_index: u32,
    scratch_index: u32,
    /// Runtime stub: `mov r11, gs:[TlsSlots+idx*8]; jmp winlinux_syscall_entry`.
    entry_stub: u64,
    ud2_sites: RwLock<HashSet<u64>>,
}

static G: OnceLock<Globals> = OnceLock::new();

/// Address the entry stub page must live at (a forked child inherits the parent's
/// patched code, which jumps to the parent's stub address). 0 = not a forked child.
static ENTRY_STUB_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where every process puts the page if it can: just below the guest arena. Windows places
/// heaps and stacks at random in the first 3 TiB or so and DLLs at the top, so at an
/// address it chose for the parent the child can already have something else.
const ENTRY_STUB_HOME: u64 = 0x0FFF_0000_0000;

/// Must be called before any other engine-cpu use in a forked child.
pub fn set_entry_stub_address(addr: u64) {
    ENTRY_STUB_AT.store(addr, std::sync::atomic::Ordering::Relaxed);
}

/// Registered ud2 syscall sites (for fork snapshots).
pub fn ud2_sites() -> Vec<u64> {
    g().ud2_sites.read().unwrap().iter().copied().collect()
}

/// Number of FS_BASE repairs done by the VEH (diagnostics).
pub static FS_REPAIRS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn g() -> &'static Globals {
    G.get_or_init(|| {
        // SAFETY: plain Win32 calls; results checked.
        let idx = unsafe { TlsAlloc() };
        assert!(
            idx < 64,
            "TLS index {idx} >= 64 needs TlsExpansionSlots (not supported)"
        );
        let want = ENTRY_STUB_AT.load(std::sync::atomic::Ordering::Relaxed);
        // SAFETY: new allocations; the result is checked.
        let alloc = |at: u64| unsafe {
            VirtualAlloc(at as _, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) as *mut u8
        };
        let mut page = alloc(if want == 0 { ENTRY_STUB_HOME } else { want });
        if page.is_null() && want == 0 {
            page = alloc(0);
        }
        assert!(
            !page.is_null(),
            "cannot allocate the syscall entry page at {want:#x}"
        );
        let disp = 0x1480u32 + idx * 8; // TEB.TlsSlots on x64
        let mut code = vec![0x65, 0x4C, 0x8B, 0x1C, 0x25];
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0xFF, 0x25, 0, 0, 0, 0]);
        code.extend_from_slice(&(winlinux_syscall_entry as *const () as u64).to_le_bytes());
        code.resize(vdso::CLOCK_AT, 0xCC);
        code.extend_from_slice(&(vdso::clock as *const () as u64).to_le_bytes());
        // SAFETY: page is a fresh 4 KiB RW allocation; code is < 100 bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
            let mut old = 0;
            VirtualProtect(page as _, 4096, PAGE_EXECUTE_READ, &mut old);
            AddVectoredExceptionHandler(1, Some(veh));
        }
        VEH_TRACE.store(
            std::env::var_os("WINLINUX_VEH_TRACE").is_some(),
            std::sync::atomic::Ordering::Relaxed,
        );
        reserve_slot(GS_SLOT);
        reserve_slot(RESUME_SLOT);
        Globals {
            tls_index: idx,
            fs_index: reserve_slot(FS_SLOT),
            scratch_index: reserve_slot(SCRATCH_SLOT),
            entry_stub: page as u64,
            ud2_sites: RwLock::new(HashSet::new()),
        }
    })
}

/// Fixed TEB TLS slots for rewritten `fs:` instructions. Fixed, not TlsAlloc'd:
/// the rewritten code is copied into fork children, which must agree on them.
const FS_SLOT: u32 = 62;
/// The same for `gs:`, which is Windows' own TEB for the processor. Nobody but programs that bring
/// a Windows userland along use it on Linux: SQL Server, Wine.
const GS_SLOT: u32 = 60;
/// Where `winlinux_enter_guest` jumps to: no register is free for it.
const RESUME_SLOT: u32 = 61;
const SCRATCH_SLOT: u32 = 63;

/// Claims TLS index `want` (TlsAlloc hands out the lowest free index, so take and
/// release the ones below it).
fn reserve_slot(want: u32) -> u32 {
    use windows_sys::Win32::System::Threading::TlsFree;
    let mut below = Vec::new();
    let got = loop {
        // SAFETY: plain Win32 TLS calls.
        let i = unsafe { TlsAlloc() };
        if i >= want {
            break i;
        }
        below.push(i);
    };
    for i in below {
        // SAFETY: indices allocated just above and never used.
        unsafe { TlsFree(i) };
    }
    assert_eq!(
        got, want,
        "TLS slot {want} is already taken in this process"
    );
    got
}

/// gs: displacement of the TEB slot holding the running guest thread's FS base.
pub fn fs_slot_disp() -> u32 {
    0x1480 + g().fs_index * 8
}

/// The same for its GS base.
pub fn gs_slot_disp() -> u32 {
    0x1480 + GS_SLOT * 8
}

/// gs: displacement of a per-thread scratch slot for rewritten `fs:` instructions.
pub fn scratch_slot_disp() -> u32 {
    0x1480 + g().scratch_index * 8
}

/// The calling thread's `fs:` stub scratch slot. A signal frame saves it so a handler
/// interrupting a stub (synchronous fault on its memory operand) cannot clobber the
/// guest register parked there (D56).
pub fn scratch_get() -> u64 {
    // SAFETY: reads this thread's reserved TLS slot.
    unsafe { TlsGetValue(g().scratch_index) as u64 }
}

pub fn scratch_set(v: u64) {
    // SAFETY: writes this thread's reserved TLS slot.
    unsafe { TlsSetValue(g().scratch_index, v as _) };
}

/// A real handle to the calling thread (for `interrupt` from another thread).
pub fn current_thread_handle() -> HANDLE {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: duplicates the pseudo-handle of this thread into a real handle.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &mut h,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
    }
    h
}

/// One-time init; returns the address guest patch stubs jump to.
pub fn syscall_entry_stub() -> u64 {
    g().entry_stub
}

/// `65 48` and `65 4C` of a `mov reg, gs:[disp32]` become 0F with one of these: two more
/// instructions that a processor refuses. The rest stays and says what to do.
pub const GS_MOV: u8 = 0xB9;
pub const GS_MOV_HIGH: u8 = 0xFF;

pub fn register_ud2_site(rip: u64) {
    g().ud2_sites.write().unwrap().insert(rip);
}

/// Forgets the ud2 sites that start in [lo, hi) and returns them.
pub fn take_ud2_sites(lo: u64, hi: u64) -> Vec<u64> {
    let here = |a: &u64| (lo..hi).contains(a);
    let sites = &g().ud2_sites;
    let found: Vec<u64> = sites.read().unwrap().iter().copied().filter(here).collect();
    if !found.is_empty() {
        sites.write().unwrap().retain(|a| !here(a));
    }
    found
}

/// Name of the VMAs holding rewriter stubs (see `mem.rs`, which registers them here).
pub const STUB_VMA: &str = "[syscall stubs]";

/// `[lo, hi)` pairs of stub code that `interrupt` must not stop a thread in: an `fs:`
/// stub keeps a live guest register in the single TEB scratch slot, which a signal
/// handler's own stubs would overwrite (D-G24). Lock-free for `interrupt`, whose
/// target thread is suspended and may hold any lock. Free slots are (0, 0).
const MAX_STUB_RANGES: usize = 4096;
static STUB_RANGES: [AtomicU64; 2 * MAX_STUB_RANGES] =
    [const { AtomicU64::new(0) }; 2 * MAX_STUB_RANGES];
static STUB_USED: AtomicUsize = AtomicUsize::new(0);
static STUB_LOCK: Mutex<()> = Mutex::new(());

pub fn register_stub_range(lo: u64, hi: u64) {
    let _g = STUB_LOCK.lock().unwrap();
    let n = STUB_USED.load(Ordering::Relaxed);
    let slot = (0..n).find(|&i| STUB_RANGES[2 * i + 1].load(Ordering::Relaxed) == 0);
    if (0..n).any(|i| {
        STUB_RANGES[2 * i].load(Ordering::Relaxed) == lo
            && STUB_RANGES[2 * i + 1].load(Ordering::Relaxed) == hi
    }) {
        return;
    }
    let i = match slot {
        Some(i) => i,
        None if n < MAX_STUB_RANGES => n,
        // shortcut: past 4096 live stub regions async signals may again land in a stub
        // (D-G24); grow the table if dlopen-heavy images ever get here.
        None => return,
    };
    // lo first, hi (Release) last: a reader that sees hi also sees lo.
    STUB_RANGES[2 * i].store(lo, Ordering::Relaxed);
    STUB_RANGES[2 * i + 1].store(hi, Ordering::Release);
    if i == n {
        STUB_USED.store(n + 1, Ordering::Release);
    }
}

/// Forgets stub ranges wholly inside [lo, hi) (the VMA was unmapped). A partly
/// unmapped range stays registered: a spurious Retry only delays a signal.
pub fn unregister_stub_range(lo: u64, hi: u64) {
    let _g = STUB_LOCK.lock().unwrap();
    for i in 0..STUB_USED.load(Ordering::Relaxed) {
        let (a, b) = (
            STUB_RANGES[2 * i].load(Ordering::Relaxed),
            STUB_RANGES[2 * i + 1].load(Ordering::Relaxed),
        );
        if b != 0 && a >= lo && b <= hi {
            STUB_RANGES[2 * i + 1].store(0, Ordering::Release);
            STUB_RANGES[2 * i].store(0, Ordering::Relaxed);
        }
    }
}

/// Bytes in a stub from the end of a system call to where the thread goes on, if that is in the
/// stub: `mov rcx, there; jmp [rip]; entry; address of the same place in the program`.
pub(crate) const CONT: usize = 10 + 14 + 8;

/// The stubs around `rip`.
fn stubs_at(rip: u64) -> Option<(u64, u64)> {
    let n = STUB_USED.load(Ordering::Acquire);
    (0..n).find_map(|i| {
        let hi = STUB_RANGES[2 * i + 1].load(Ordering::Acquire);
        let lo = STUB_RANGES[2 * i].load(Ordering::Relaxed);
        (lo <= rip && rip < hi).then_some((lo, hi))
    })
}

/// If a thread goes on at `rip` in a stub after a system call: that place in the program.
fn behind_a_call(rip: u64) -> Option<u64> {
    let (lo, _) = stubs_at(rip)?;
    let from = rip.checked_sub(CONT as u64).filter(|a| *a >= lo)?;
    // SAFETY: stubs are readable as long as they are registered.
    let b: [u8; CONT] = unsafe { std::ptr::read_unaligned(from as *const _) };
    let is = b[..2] == [0x48, 0xB9]
        && b[2..10] == rip.to_le_bytes()
        && b[10..16] == [0xFF, 0x25, 0, 0, 0, 0];
    is.then(|| u64::from_le_bytes(b[24..].try_into().unwrap()))
}

/// What the program is told of `rip`: it looks up addresses in its own code, and keeps them
/// longer than our stubs live (CRaC saves the threads of a process).
pub fn shown_rip(rip: u64) -> u64 {
    behind_a_call(rip).unwrap_or(rip)
}

/// How much code `real_rip` looks at before the address (no `syscall` ends further behind the
/// start of its patch), and in all.
pub const PATCH_BEFORE: usize = 24;
pub const PATCH_AROUND: usize = PATCH_BEFORE + 4;

/// The other way round: at `rip` there may be the inside of a patch now. `code`: the bytes from
/// `PATCH_BEFORE` before it on.
pub fn real_rip(rip: u64, code: &[u8; PATCH_AROUND]) -> u64 {
    let from = rip.wrapping_sub(PATCH_BEFORE as u64);
    let jump = |at: usize| {
        let b = code[at..].first_chunk::<5>().filter(|b| b[0] == 0xE9)?;
        let by = i32::from_le_bytes(b[1..].try_into().unwrap());
        let to = from.wrapping_add_signed(at as i64 + 5 + by as i64);
        let (_, hi) = stubs_at(to)?;
        let end = hi.min(to + crate::rewrite::STUB_MAX as u64 + 1);
        (to..end).find(|&a| behind_a_call(a) == Some(rip))
    };
    // the shortest way back is a `syscall` of 2 bytes
    (0..=PATCH_BEFORE - 2).find_map(jump).unwrap_or(rip)
}

/// True if `rip` is inside rewriter stub code or the syscall entry stub page.
pub fn in_stub(rip: u64) -> bool {
    let entry = G.get().map(|g| g.entry_stub);
    entry.is_some_and(|e| rip.wrapping_sub(e) < 4096) || stubs_at(rip).is_some()
}

/// True if the CPU and OS allow user-mode WRFSBASE (CPUID.7.0:EBX[0]).
pub fn has_fsgsbase() -> bool {
    let r = std::arch::x86_64::__cpuid_count(7, 0);
    r.ebx & 1 != 0
}

/// Bytes needed by XSAVE for the features enabled in XCR0 (CPUID.0xD.0:EBX).
pub fn xsave_size() -> usize {
    std::arch::x86_64::__cpuid_count(0xD, 0).ebx as usize
}

/// Bytes of XSAVE state in a signal frame: without AMX (components 17 and 18), as on Linux
/// for a program that did not ask for it. Its 8 KiB would not fit on a usual alternate stack.
pub fn frame_xsave_size() -> usize {
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        let known = std::arch::x86_64::__cpuid_count(0xD, 0).eax;
        (2..17)
            .filter(|i| known >> i & 1 != 0)
            .map(|i| std::arch::x86_64::__cpuid_count(0xD, i))
            .map(|c| (c.ebx + c.eax) as usize) // offset + size
            .fold(576, usize::max)
            .min(xsave_size())
    })
}

/// Runs the guest thread described by `ctx` until it issues a syscall or faults.
/// Returns `ctx.stop` (STOP_SYSCALL / STOP_FAULT). `ctx` must stay at a fixed
/// address while the thread runs guest code (it is reachable from TLS).
pub fn run(ctx: &mut ThreadCtx) -> u64 {
    let gl = g();
    assert!(
        xsave_size() <= XSAVE_SIZE,
        "XSAVE area {} > {}",
        xsave_size(),
        XSAVE_SIZE
    );
    // SAFETY: binds this OS thread to ctx; enter_guest only returns via exit_to_host.
    unsafe {
        TlsSetValue(gl.tls_index, ctx as *mut ThreadCtx as _);
        TlsSetValue(gl.fs_index, ctx.regs.fs_base as _);
        ctx.stop = 0;
        winlinux_enter_guest(ctx);
    }
    ctx.stop
}

fn rdfsbase() -> u64 {
    let v: u64;
    // SAFETY: FSGSBASE is checked at startup (has_fsgsbase).
    unsafe { asm!("rdfsbase {}", out(reg) v, options(nomem, nostack)) };
    v
}

fn wrfsbase(v: u64) {
    // SAFETY: as above; writes only this thread's FS base.
    unsafe { asm!("wrfsbase {}", in(reg) v, options(nomem, nostack)) };
}

fn uses_fs_segment(rip: u64) -> bool {
    // SAFETY: rip is the faulting guest instruction; the 15 bytes are inside a code mapping
    // (an instruction that faults on data access has been fetched successfully).
    let bytes = unsafe { std::slice::from_raw_parts(rip as *const u8, 15) };
    let ins = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE).decode();
    ins.segment_prefix() == Register::FS || ins.memory_segment() == Register::FS
}

/// Code of a loaded PE image (winlinux.exe, ntdll, ...). Guest code is never
/// image-backed (private or section memory), so this tells host from guest RIP.
fn is_host_code(rip: u64) -> bool {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: VirtualQuery only reads the address-space map into a local.
    let n = unsafe { VirtualQuery(rip as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) };
    n == 0 || mbi.Type == MEM_IMAGE
}

/// Outcome of `interrupt`.
#[derive(Debug, PartialEq, Eq)]
pub enum Kick {
    /// Redirected: the thread stops with STOP_ASYNC before its next guest instruction.
    Armed,
    /// The thread is in host code for a syscall (or not running guest code): it
    /// delivers pending signals itself when that syscall returns.
    InHost,
    /// Caught in a host/guest transition; try again shortly.
    Retry,
}

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

/// Installs the exception handler (guest code of an arm64 thread needs nothing else).
pub fn install_handler() {
    let _ = g();
}

/// Async signal injection: stops `thread` (whose guest context is `ctx`) before its
/// next guest instruction, making `run` return STOP_ASYNC. The thread is redirected
/// (SetThreadContext) to `winlinux_async_entry` rather than trapped, because a
/// Windows exception would be dispatched on the guest stack (fatal for Go's small
/// goroutine stacks).
/// # Safety
/// `thread` must be a live thread handle with SUSPEND_RESUME | GET_CONTEXT |
/// SET_CONTEXT access, and `ctx` the ThreadCtx it runs (or null if none yet).
pub unsafe fn interrupt(thread: HANDLE, ctx: *mut ThreadCtx) -> Kick {
    use windows_sys::Win32::System::Threading::{
        SetThreadPriority, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_NORMAL,
    };
    if ctx.is_null() {
        return Kick::InHost;
    }
    // SAFETY: per the contract; only atomics of it are touched.
    if let Some(a) = unsafe { (*ctx).a64.as_deref() } {
        return a.interrupt();
    }
    // SAFETY: the contract of both.
    unsafe {
        // Windows suspends a thread that waits for a processor only once it runs again: with
        // more busy threads than processors that took 11 ms of the one who asks.
        SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST);
        let mut tries = 0;
        let r = loop {
            let r = stop_at_guest_code(thread, ctx);
            tries += 1;
            if r != Kick::Retry || tries == 50 {
                break r;
            }
            // It is out of a stub after a few instructions. With its normal priority it might
            // not come to run them for a long time, and the caller gives up at some point.
            for _ in 0..500 {
                std::hint::spin_loop();
            }
        };
        // guest threads have no other; what we read could be from another `interrupt`
        SetThreadPriority(thread, THREAD_PRIORITY_NORMAL);
        r
    }
}

/// Moves `rip` out of a rewriter stub if the thread there has only the jump back left to do.
/// A loop whose hot path has a stub is found at that jump nearly every time: without this only
/// 1 of 40 `interrupt`s succeeded. False if `rip` is not in guest code then.
fn out_of_stub(rip: &mut u64) -> bool {
    if in_stub(*rip) {
        // SAFETY: the thread is about to run what is there, and every stub ends with a jump of
        // these 14 bytes (`jmp_abs`): at least that much follows.
        let b = unsafe { std::ptr::read_unaligned(*rip as *const [u8; 14]) };
        if b[..6] == [0xFF, 0x25, 0, 0, 0, 0] {
            *rip = u64::from_le_bytes(b[6..].try_into().unwrap());
        }
    }
    // (the target may be the system call entry)
    !in_stub(*rip) && !is_host_code(*rip)
}

/// One attempt of `interrupt`.
/// # Safety
/// As for `interrupt`; `ctx` is not null.
unsafe fn stop_at_guest_code(thread: HANDLE, ctx: *mut ThreadCtx) -> Kick {
    use windows_sys::Win32::System::Threading::{ResumeThread, SuspendThread};
    // SAFETY: per the contract; the thread is suspended between Suspend and Resume,
    // and GetThreadContext waits until the suspension has taken effect. While a
    // thread runs guest code the host never touches its ctx.regs, so writing rip/r11
    // there is race-free.
    unsafe {
        if SuspendThread(thread) == u32::MAX {
            return Kick::InHost;
        }
        let mut c: AlignedContext = std::mem::zeroed();
        c.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
        let r = if GetThreadContext(thread, &mut c.0) == 0 {
            Kick::Retry
        } else if std::ptr::read_volatile(&(*ctx).in_guest) == 0 {
            // about to enter, after it has looked for signals?
            match (*ctx).entering.load(std::sync::atomic::Ordering::SeqCst) {
                true => Kick::Retry,
                false => Kick::InHost,
            }
        } else if !out_of_stub(&mut c.0.Rip) {
            // enter/exit asm, the VEH, an exception dispatch, or a rewriter stub that may
            // hold a guest register in the TEB scratch slot (D-G24)
            Kick::Retry
        } else {
            let (rip, r11) = (c.0.Rip, c.0.R11);
            c.0.Rip = winlinux_async_entry as *const () as u64;
            c.0.R11 = ctx as u64;
            (*ctx).regs.rip = rip;
            (*ctx).regs.r11 = r11;
            if SetThreadContext(thread, &c.0) == 0 {
                Kick::Retry
            } else {
                Kick::Armed
            }
        };
        ResumeThread(thread);
        r
    }
}

/// Debug aid (`WINLINUX_VEH_TRACE=1`): print every exception the VEH sees.
static VEH_TRACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl GuestRegs {
    fn load(&mut self, c: &CONTEXT) {
        let r = self;
        (r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp) =
            (c.Rax, c.Rbx, c.Rcx, c.Rdx, c.Rsi, c.Rdi, c.Rbp, c.Rsp);
        (r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15) =
            (c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15);
        (r.rip, r.rflags) = (c.Rip, c.EFlags as u64);
    }
}

unsafe extern "system" fn veh(info: *mut EXCEPTION_POINTERS) -> i32 {
    const CONTINUE_EXECUTION: i32 = -1;
    const CONTINUE_SEARCH: i32 = 0;
    let Some(gl) = G.get() else {
        return CONTINUE_SEARCH;
    };
    if VEH_TRACE.load(std::sync::atomic::Ordering::Relaxed) {
        // SAFETY: the OS passes valid pointers.
        let (r, c) = unsafe { (&*(*info).ExceptionRecord, &*(*info).ContextRecord) };
        eprintln!(
            "[veh] code {:#x} rip {:#x} rsp {:#x} info [{:#x}, {:#x}]",
            r.ExceptionCode, c.Rip, c.Rsp, r.ExceptionInformation[0], r.ExceptionInformation[1]
        );
    }
    // 0. A host copy of guest memory faulted (D-G13): make it return the error.
    // SAFETY: the OS passes valid pointers.
    let (rec0, c0) = unsafe { (&*(*info).ExceptionRecord, &mut *(*info).ContextRecord) };
    if matches!(
        rec0.ExceptionCode,
        EXCEPTION_ACCESS_VIOLATION | EXCEPTION_IN_PAGE_ERROR
    ) && c0.Rip == winlinux_copy_insn as *const () as u64
    {
        c0.Rip = winlinux_copy_fixup as *const () as u64;
        return CONTINUE_EXECUTION;
    }
    // 0a. A load or store of the arm64 interpreter faulted: it gets the address.
    if crate::a64::active() && crate::a64::fixup(rec0, c0) {
        return CONTINUE_EXECUTION;
    }
    // SAFETY: TlsGetValue on our own slot; null for non-guest threads.
    let ctxp = unsafe { TlsGetValue(gl.tls_index) } as *mut ThreadCtx;
    if ctxp.is_null() {
        return CONTINUE_SEARCH;
    }
    // SAFETY: the OS passes valid pointers; ctxp was set by `run` on this thread.
    let (rec, c, ctx) = unsafe {
        (
            &*(*info).ExceptionRecord,
            &mut *(*info).ContextRecord,
            &mut *ctxp,
        )
    };
    if ctx.in_guest == 0 {
        return CONTINUE_SEARCH;
    }
    let code = rec.ExceptionCode;
    // 0b. `interrupt` came between the fault and us and has moved the thread: it goes there,
    // and comes back to the same fault. (The record may name either place; the entry's own
    // first instruction cannot fault.)
    if code != EXCEPTION_SINGLE_STEP && c.Rip == winlinux_async_entry as *const () as u64 {
        return CONTINUE_EXECUTION;
    }
    // 1. Windows reset FS_BASE on a context switch: restore and retry (design §2.4).
    if code == EXCEPTION_ACCESS_VIOLATION
        && ctx.regs.fs_base != 0
        && rdfsbase() != ctx.regs.fs_base
        // not after a jump to nowhere: there are no instructions to look at
        && rec.ExceptionInformation[1] as u64 != c.Rip
        && uses_fs_segment(c.Rip)
    {
        wrfsbase(ctx.regs.fs_base);
        FS_REPAIRS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return CONTINUE_EXECUTION;
    }
    // 2. ud2 placed over a `syscall` that had no room for a jmp patch, or over the start of a
    // `mov reg, gs:[n]` that the program has written itself.
    if code == EXCEPTION_ILLEGAL_INSTRUCTION && gl.ud2_sites.read().unwrap().contains(&c.Rip) {
        // SAFETY: `mem/jit.rs` has patched this instruction, which the thread has just fetched.
        let ins = unsafe { (c.Rip as *const [u8; 9]).read_unaligned() };
        if ins[1] != 0x0B {
            // mov reg, gs:[disp32]
            let at = ctx.regs.gs_base + u32::from_le_bytes(ins[5..].try_into().unwrap()) as u64;
            let mut v = 0u64;
            // SAFETY: `v` has 8 bytes; a bad address is an error.
            if unsafe { copy_guest(&mut v as *mut u64 as _, at as _, 8) } {
                let high = (ins[1] == GS_MOV_HIGH) as usize;
                let n = (high << 3) | (ins[3] >> 3 & 7) as usize;
                *[
                    &mut c.Rax, &mut c.Rcx, &mut c.Rdx, &mut c.Rbx, &mut c.Rsp, &mut c.Rbp,
                    &mut c.Rsi, &mut c.Rdi, &mut c.R8, &mut c.R9, &mut c.R10, &mut c.R11,
                    &mut c.R12, &mut c.R13, &mut c.R14, &mut c.R15,
                ][n] = v;
                c.Rip += 9;
                return CONTINUE_EXECUTION;
            }
        } else {
            c.Rcx = c.Rip + 2;
            c.R11 = ctxp as u64;
            c.Rip = winlinux_syscall_entry as *const () as u64;
            return CONTINUE_EXECUTION;
        }
    }
    // 2b. The three calls at fixed addresses that programs made before there was a vDSO (glibc
    // up to 2.13): nobody can map anything there, so they are done as system calls.
    if code == EXCEPTION_ACCESS_VIOLATION
        && let Some(nr) = vsyscall(c.Rip)
    {
        let mut back = 0u64;
        // SAFETY: `back` has 8 bytes; a bad address is an error.
        if unsafe { copy_guest(&mut back as *mut u64 as _, c.Rsp as _, 8) } {
            c.Rax = nr;
            c.Rsp += 8;
            c.Rcx = back;
            c.R11 = ctxp as u64;
            c.Rip = winlinux_syscall_entry as *const () as u64;
            return CONTINUE_EXECUTION;
        }
    }
    // 3. Single step: one instruction of the guest may be many here.
    if code == EXCEPTION_SINGLE_STEP && ctx.step != 0 {
        c.EFlags &= !TRAP_FLAG as u32;
        // the vDSO calls us, not a system call: all of it is part of the call instruction
        if c.Rip == vdso::clock as *const () as u64 {
            c.Rax = vdso::clock(c.Rdi);
            // SAFETY: the return address that the call has just written.
            c.Rip = unsafe { *(c.Rsp as *const u64) };
            c.Rsp += 8;
        }
        let enter = winlinux_enter_guest as *const () as u64;
        let entry = winlinux_syscall_entry as *const () as u64;
        if is_host_code(c.Rip) {
            if (enter..entry).contains(&c.Rip) {
                c.EFlags |= TRAP_FLAG as u32;
            } // else it is a system call
            return CONTINUE_EXECUTION;
        }
        if in_stub(c.Rip) || c.Rip & !0xfff == gl.entry_stub & !0xfff || ctx.step == 1 {
            // (the first trap comes before the instruction, from the jump to it)
            ctx.step = 2;
            c.EFlags |= TRAP_FLAG as u32;
            return CONTINUE_EXECUTION;
        }
    }
    // 4. Genuine guest fault: capture state and leave guest execution.
    ctx.regs.load(c);
    if code == EXCEPTION_BREAKPOINT {
        ctx.regs.rip += 1; // Linux says where to go on, Windows where the int3 is
    }
    ctx.stop = STOP_FAULT;
    ctx.fault_code = code as u32 as u64;
    ctx.fault_access = rec.ExceptionInformation[0] as u64;
    ctx.fault_addr = if code == EXCEPTION_ACCESS_VIOLATION {
        rec.ExceptionInformation[1] as u64
    } else {
        c.Rip
    };
    c.R11 = ctxp as u64;
    c.Rip = winlinux_fault_entry as *const () as u64;
    CONTINUE_EXECUTION
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_page_is_at_its_fixed_address() {
        assert_eq!(super::syscall_entry_stub(), super::ENTRY_STUB_HOME);
    }
}
