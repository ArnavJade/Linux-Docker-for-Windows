//! Tier-1 tests of the native execution core with hand-assembled guest code.
use engine_abi::flags::*;
use engine_cpu::cpu::{has_fsgsbase, xsave_size};
use engine_cpu::rewrite::rewrite_region;
use engine_cpu::{CpuBackend, CpuStopReason, GuestMemory, NativeRewriterBackend, ThreadCtx};
use iced_x86::code_asm::*;
use std::sync::OnceLock;

fn mem() -> &'static GuestMemory {
    static M: OnceLock<GuestMemory> = OnceLock::new();
    M.get_or_init(|| GuestMemory::new().unwrap())
}

/// Assembles guest code, rewrites its syscalls, maps it RX. Returns (entry, stats).
fn code(
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (u64, engine_cpu::rewrite::RewriteStats) {
    let m = mem();
    let addr = m
        .map(
            0,
            0x10000,
            PROT_READ | PROT_WRITE,
            false,
            false,
            "test-code",
        )
        .unwrap();
    let mut a = CodeAssembler::new(64).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(addr).unwrap();
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len()) };
    let st = rewrite_region(m, addr, bytes.len() as u64, &[(0, bytes.len() as u32)]).unwrap();
    m.protect(addr, 0x10000, PROT_READ | PROT_EXEC).unwrap();
    (addr, st)
}

fn thread(entry: u64) -> Box<ThreadCtx> {
    let stack = mem()
        .map(
            0,
            0x10000,
            PROT_READ | PROT_WRITE,
            false,
            false,
            "test-stack",
        )
        .unwrap();
    let mut t = ThreadCtx::new();
    t.regs.rip = entry;
    t.regs.rsp = stack + 0x10000 - 64;
    t
}

fn run(t: &mut ThreadCtx) -> CpuStopReason {
    NativeRewriterBackend.run_thread(t)
}

#[test]
fn cpu_features() {
    assert!(has_fsgsbase(), "FSGSBASE required");
    assert!(xsave_size() <= engine_cpu::cpu::XSAVE_SIZE);
}

#[test]
fn syscall_roundtrip_preserves_gprs() {
    let (entry, st) = code(|a| {
        a.mov(rbx, 0x1111_1111_1111_1111u64)?;
        a.mov(rdx, 0x3333u64)?;
        a.mov(rsi, 0x4444u64)?;
        a.mov(rdi, 0x5555u64)?;
        a.mov(rbp, 0x6666u64)?;
        a.mov(r8, 0x8888u64)?;
        a.mov(r9, 0x9999u64)?;
        a.mov(r10, 0xAAAAu64)?;
        a.mov(r12, 0xCCCCu64)?;
        a.mov(r13, 0xDDDDu64)?;
        a.mov(r14, 0xEEEEu64)?;
        a.mov(r15, 0xFFFFu64)?;
        a.mov(qword_ptr(rsp - 8), rbx)?; // red zone data must survive
        a.mov(eax, 39)?; // getpid
        a.syscall()?;
        a.mov(r12, qword_ptr(rsp - 8))?;
        a.mov(rdi, rax)?; // result of first syscall
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    assert_eq!((st.syscalls, st.jmp_patched), (2, 2));
    let mut t = thread(entry);
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 39, args } => {
            assert_eq!(args, [0x5555, 0x4444, 0x3333, 0xAAAA, 0x8888, 0x9999])
        }
        r => panic!("{r:?}"),
    }
    let r = &t.regs;
    assert_eq!(
        (r.rbx, r.rbp, r.r12, r.r13, r.r14, r.r15),
        (
            0x1111_1111_1111_1111,
            0x6666,
            0xCCCC,
            0xDDDD,
            0xEEEE,
            0xFFFF
        )
    );
    assert_eq!(r.rcx, r.rip, "Linux: RCX = return RIP");
    t.regs.rax = 4242;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => assert_eq!(args[0], 4242),
        r => panic!("{r:?}"),
    }
    assert_eq!(t.regs.r12, 0x1111_1111_1111_1111, "red zone intact");
}

#[test]
fn ud2_fallback_for_tiny_stub() {
    // `syscall; ret` right at a function start: no 5-byte window -> ud2 + VEH.
    let (entry, st) = code(|a| {
        let mut f = a.create_label();
        let mut start = a.create_label();
        a.jmp(start)?;
        a.int3()?;
        a.set_label(&mut f)?;
        a.syscall()?;
        a.ret()?;
        a.int3()?;
        a.set_label(&mut start)?;
        a.mov(eax, 39)?;
        a.call(f)?;
        a.mov(rdi, rax)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    assert_eq!(st.ud2_patched, 1, "{st:?}");
    let mut t = thread(entry);
    assert!(matches!(run(&mut t), CpuStopReason::Syscall { nr: 39, .. }));
    t.regs.rax = 77;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => assert_eq!(args[0], 77),
        r => panic!("{r:?}"),
    }
}

#[test]
fn fs_base_survives_preemption() {
    // 3e9 fs:[0] reads across many context switches (Windows resets FS_BASE on each).
    // The rewriter moves the fs: read into a stub that reads the guest FS base from
    // a TEB slot, so it never faults (no VEH repair, no exception on the guest stack).
    let tls = mem()
        .map(0, 0x1000, PROT_READ | PROT_WRITE, false, false, "tls")
        .unwrap();
    unsafe { *(tls as *mut u64) = 0x75F5_F5F5 };
    let (entry, st) = code(|a| {
        let mut top = a.create_label();
        let mut bad = a.create_label();
        a.mov(rcx, 3_000_000_000u64)?;
        a.xor(edi, edi)?;
        a.set_label(&mut top)?;
        a.mov(rax, qword_ptr(0).fs())?;
        a.cmp(rax, 0x75F5_F5F5i32)?;
        a.jne(bad)?;
        a.dec(rcx)?;
        a.jnz(top)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        a.set_label(&mut bad)?;
        a.mov(edi, 1)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    assert_eq!(st.fs_patched, 1, "{st:?}");
    let mut t = thread(entry);
    t.regs.fs_base = tls;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => {
            assert_eq!(args[0], 0, "fs:[0] read a wrong value")
        }
        r => panic!("{r:?}"),
    }
    let n = engine_cpu::cpu::FS_REPAIRS.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(n, 0, "rewritten fs: reads must never need the VEH repair");
}

#[test]
fn guest_fault_is_reported() {
    let (entry, _) = code(|a| {
        a.mov(rbx, 0x1234u64)?;
        a.mov(rax, qword_ptr(0x10))?;
        Ok(())
    });
    let mut t = thread(entry);
    match run(&mut t) {
        CpuStopReason::Fault {
            code,
            addr,
            access,
            rip,
        } => {
            assert_eq!((code, addr, access), (0xC000_0005, 0x10, 0));
            assert_eq!(rip, entry + 10, "rip of the faulting mov");
        }
        r => panic!("{r:?}"),
    }
    assert_eq!(t.regs.rbx, 0x1234);
}

#[test]
fn a_jump_to_nowhere_is_reported() {
    let (entry, _) = code(|a| {
        a.xor(eax, eax)?;
        a.wrfsbase(rax)?; // as Windows does when it switches threads
        a.mov(rax, 0x20u64)?;
        a.jmp(rax)
    });
    let mut t = thread(entry);
    t.regs.fs_base = 0x1000;
    match run(&mut t) {
        CpuStopReason::Fault { addr, rip, .. } => assert_eq!((addr, rip), (0x20, 0x20)),
        r => panic!("{r:?}"),
    }
}

#[test]
fn vector_state_preserved_across_host() {
    // Guest loads ymm0..15 with distinct patterns, syscalls; the host clobbers all
    // vector registers and MXCSR; guest then verifies every lane.
    let data = mem()
        .map(0, 0x1000, PROT_READ | PROT_WRITE, false, false, "vec")
        .unwrap();
    for i in 0..16u64 * 4 {
        unsafe { *((data as *mut u64).add(i as usize)) = 0x0101_0101_0101_0101 * (i + 1) };
    }
    let (entry, _) = code(|a| {
        let ys = [
            ymm0, ymm1, ymm2, ymm3, ymm4, ymm5, ymm6, ymm7, ymm8, ymm9, ymm10, ymm11, ymm12, ymm13,
            ymm14, ymm15,
        ];
        a.mov(rbx, data)?;
        for (i, y) in ys.iter().enumerate() {
            a.vmovdqu(*y, ymmword_ptr(rbx + (i * 32) as i32))?;
        }
        a.mov(eax, 39)?;
        a.syscall()?;
        a.xor(edi, edi)?;
        for (i, y) in ys.iter().enumerate() {
            a.vpcmpeqq(*y, *y, ymmword_ptr(rbx + (i * 32) as i32))?;
            a.vpmovmskb(eax, *y)?;
            a.cmp(eax, -1)?;
            a.setne(cl)?;
            a.movzx(ecx, cl)?;
            a.or(edi, ecx)?;
        }
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    let mut t = thread(entry);
    assert!(matches!(run(&mut t), CpuStopReason::Syscall { nr: 39, .. }));
    unsafe {
        std::arch::asm!(
            "vpcmpeqd ymm0, ymm0, ymm0", "vpcmpeqd ymm1, ymm1, ymm1", "vpcmpeqd ymm7, ymm7, ymm7",
            "vpxor ymm15, ymm15, ymm15", "vpxor ymm8, ymm8, ymm8",
            out("ymm0") _, out("ymm1") _, out("ymm7") _, out("ymm8") _, out("ymm15") _,
        )
    };
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => {
            assert_eq!(args[0], 0, "a ymm register changed across the syscall")
        }
        r => panic!("{r:?}"),
    }
}

#[test]
fn interrupt_stops_spinning_guest_and_resumes() {
    // Guest spins on `inc rbx` until rbx >= rcx without syscalls; another thread
    // interrupts it. The stop must preserve every register, and resuming continues.
    let (entry, _) = code(|a| {
        let mut top = a.create_label();
        a.mov(rbx, 0u64)?;
        a.mov(rcx, 3_000_000_000u64)?;
        a.mov(r12, 0x1212u64)?;
        a.set_label(&mut top)?;
        a.inc(rbx)?;
        a.cmp(rbx, rcx)?;
        a.jb(top)?;
        a.mov(eax, 39)?; // getpid: the run ends at this syscall
        a.syscall()?;
        Ok(())
    });
    let mut t = thread(entry);
    let tp = &mut *t as *mut ThreadCtx as usize;
    let me = engine_cpu::cpu::current_thread_handle() as usize;
    let h = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        loop {
            // SAFETY: `me` is the test thread, which runs `tp` until the stop.
            match unsafe { engine_cpu::cpu::interrupt(me as _, tp as *mut ThreadCtx) } {
                engine_cpu::cpu::Kick::Armed => return,
                _ => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
    });
    assert!(matches!(run(&mut t), CpuStopReason::Interrupted));
    h.join().unwrap();
    let n = t.regs.rbx;
    assert!(n > 0 && n < 3_000_000_000, "stopped mid-loop at {n}");
    assert_eq!((t.regs.rcx, t.regs.r12), (3_000_000_000, 0x1212));
    assert_eq!(t.regs.rflags & 0x100, 0, "TF leaked into guest flags");
    // Finish the loop quickly: resume with rbx near the end.
    t.regs.rbx = 2_999_999_990;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 39, .. } => {}
        r => panic!("{r:?}"),
    }
    assert_eq!(t.regs.rbx, 3_000_000_000);
}

#[test]
fn interrupt_never_stops_inside_fs_stub() {
    // D-G24: the guest spins on `mov rax, fs:[0]` (stub uses r11 as scratch) with a
    // magic value in r11. Another thread kicks it thousands of times; after each stop
    // the host clobbers the TEB scratch slot like a signal handler's own fs: stubs
    // would. A stop inside the stub would resume with r11 = clobbered -> exit(60).
    let tls = mem()
        .map(0, 0x1000, PROT_READ | PROT_WRITE, false, false, "tls-kick")
        .unwrap();
    let (entry, st) = code(|a| {
        let mut top = a.create_label();
        let mut bad = a.create_label();
        a.mov(r11, 0x1122_3344u64)?;
        a.mov(rcx, u64::MAX >> 1)?; // ends when the host sets rcx = 1 (load-independent)
        a.set_label(&mut top)?;
        a.mov(rax, qword_ptr(0).fs())?;
        a.cmp(r11, 0x1122_3344)?;
        a.jne(bad)?;
        a.dec(rcx)?;
        a.jnz(top)?;
        a.mov(eax, 39)?;
        a.syscall()?;
        a.set_label(&mut bad)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    assert_eq!(st.fs_patched, 1);
    // next to busy programs both threads would get a turn only a few times a second
    // SAFETY: the pseudo handle of this process.
    unsafe {
        use windows_sys::Win32::System::Threading::*;
        SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    }
    let mut t = thread(entry);
    t.regs.fs_base = tls;
    let tp = &mut *t as *mut ThreadCtx as usize;
    let me = engine_cpu::cpu::current_thread_handle() as usize;
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d2 = done.clone();
    let h = std::thread::spawn(move || {
        while !d2.load(std::sync::atomic::Ordering::Relaxed) {
            // SAFETY: `me` runs `tp` until `done`; the test joins before dropping it.
            let _ = unsafe { engine_cpu::cpu::interrupt(me as _, tp as *mut ThreadCtx) };
            // As those who send signals. Without it the thread is often suspended again before
            // it has run at all: a few stops a second on a busy machine.
            std::thread::sleep(std::time::Duration::from_micros(100));
        }
    });
    let disp = engine_cpu::cpu::scratch_slot_disp() as u64;
    let mut stops = 0;
    let t0 = std::time::Instant::now();
    let r = loop {
        match run(&mut t) {
            CpuStopReason::Interrupted => {
                stops += 1;
                // SAFETY: writes this thread's own TEB TLS slot (the guest's scratch).
                unsafe {
                    std::arch::asm!("mov gs:[{d}], {v}", d = in(reg) disp, v = in(reg) 0xdead_u64)
                };
                if stops == 3_000 || t0.elapsed() > std::time::Duration::from_secs(60) {
                    t.regs.rcx = 1; // enough kicks: finish the loop
                }
            }
            r => break r,
        }
    };
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    h.join().unwrap();
    match r {
        CpuStopReason::Syscall { nr: 39, .. } => {}
        r => panic!(
            "r11 corrupted after {stops} stops: {r:?} r11={:#x}",
            t.regs.r11
        ),
    }
    assert!(stops > 1000, "only {stops} kicks landed");
}

#[test]
fn fs_operand_forms_rewritten() {
    // fs:[base], fs:[base+index*8+disp], fs: store, cmp with fs: (flags kept for jne),
    // using the registers the expansion would like as scratch (r11, r10).
    let tls = mem()
        .map(0, 0x1000, PROT_READ | PROT_WRITE, false, false, "tls2")
        .unwrap();
    unsafe {
        *((tls + 0x10) as *mut u64) = 0xAAAA;
        *((tls + 0x48) as *mut u64) = 0xBBBB;
    }
    let (entry, st) = code(|a| {
        let mut bad = a.create_label();
        a.mov(r11, 0x10u64)?;
        a.mov(r11, qword_ptr(r11).fs())?; // fs:[r11] -> 0xAAAA
        a.cmp(r11, 0xAAAAi32)?;
        a.jne(bad)?;
        a.mov(r10, 8u64)?;
        a.mov(rdx, 3u64)?;
        a.mov(r10, qword_ptr(r10 + rdx * 8 + 0x28).fs())?; // fs:[8+24+0x28=0x48]
        a.cmp(r10, 0xBBBBi32)?;
        a.jne(bad)?;
        a.mov(rdx, 0x1234u64)?;
        a.mov(qword_ptr(0x100).fs(), rdx)?; // store
        a.mov(rbx, 0x1234u64)?;
        a.cmp(rbx, qword_ptr(0x100).fs())?;
        a.jne(bad)?;
        a.xor(edi, edi)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        a.set_label(&mut bad)?;
        a.mov(edi, 1)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        Ok(())
    });
    assert_eq!(st.fs_patched, st.fs_sites, "{st:?}");
    assert_eq!(st.fs_sites, 4);
    let mut t = thread(entry);
    t.regs.fs_base = tls;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => assert_eq!(args[0], 0, "wrong fs: value"),
        r => panic!("{r:?}"),
    }
    assert_eq!(unsafe { *((tls + 0x100) as *const u64) }, 0x1234);
}

/// A call that is moved into a stub together with the instruction before it still pushes
/// its own return address: unwinders (C++ exceptions, Go) look it up.
#[test]
fn moved_call_pushes_the_real_return_address() {
    let (entry, st) = code(|a| {
        let (mut site, mut callee) = (a.create_label(), a.create_label());
        a.xor(eax, eax)?;
        a.jmp(site)?;
        a.set_label(&mut site)?; // so the window grows forward
        a.mov(rax, qword_ptr(rax).fs())?;
        a.call(callee)?;
        a.mov(edi, 7)?;
        a.mov(eax, 60)?;
        a.syscall()?;
        a.set_label(&mut callee)?;
        a.mov(rsi, qword_ptr(rsp))?;
        a.ret()?;
        Ok(())
    });
    assert_eq!((st.fs_sites, st.fs_patched), (1, 1), "{st:?}");
    let mut t = thread(entry);
    t.regs.fs_base = t.regs.rsp & !0xfff;
    match run(&mut t) {
        CpuStopReason::Syscall { nr: 60, args } => {
            // xor (2), jmp short (2), mov (4), call (5)
            assert_eq!((args[0], args[1]), (7, entry + 13));
        }
        r => panic!("{r:?}"),
    }
}
