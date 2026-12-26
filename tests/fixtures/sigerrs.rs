// Signal edge cases: the core-dump bit of the wait status, SA_RESETHAND keeps the flags,
// a handler frame that cannot be written turns into SIGSEGV, argument checks of
// sigaltstack / rt_sigaction / rt_sigprocmask / pidfd_send_signal / rt_sigqueueinfo,
// the payload and sender uid of a queued signal, trapno, err, cr2 and si_code of a fault,
// and the address behind a system call. Prints "sigerrs OK".
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};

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
    fn getpid() -> i32;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn prctl(op: i32, ...) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn mmap(a: usize, l: usize, p: i32, f: i32, fd: i32, off: i64) -> *mut u8;
}

const EPERM: i32 = 1;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const SA_SIGINFO: i32 = 4;
const SA_ONSTACK: i32 = 0x0800_0000;
const SA_RESETHAND: i32 = 0x8000_0000u32 as i32;

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn status_of(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and _exits; st is a valid out-pointer.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            _exit(f());
        }
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        st
    }
}

fn set(sig: i32, handler: usize, flags: i32) {
    let a = SigAction { handler, mask: [0; 16], flags, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn core_bits() {
    // The bit says that a core was written. Only a `core` file pattern makes that certain:
    // a host that pipes cores (CI) ignores RLIMIT_CORE and may not write one at all.
    let file_core = std::fs::read_to_string("/proc/sys/kernel/core_pattern")
        .is_ok_and(|s| s.trim() == "core");
    let mut limit = [0u64; 2];
    // SAFETY: getrlimit(RLIMIT_CORE) fills two words.
    assert_eq!(unsafe { syscall(97, 4, limit.as_mut_ptr()) }, 0);
    for (sig, core) in [(3, true), (6, true), (11, true), (9, false), (15, false)] {
        let st = status_of(move || {
            if sig == 11 {
                set(sig, 0, 0); // Rust's own stack-overflow handler is there
            }
            // SAFETY: the child signals itself.
            unsafe { syscall(62, getpid(), sig) as i32 }
        });
        if core && !(file_core && limit[0] != 0) {
            assert_eq!(st & !0x80, sig, "signal {sig}");
        } else {
            assert_eq!(st, sig | if core { 0x80 } else { 0 }, "signal {sig}");
        }
    }
    // not dumpable: no core
    let st = status_of(|| {
        // SAFETY: plain syscalls.
        unsafe {
            prctl(4, 0u64);
            assert_eq!(status_of(|| prctl(3)), 0, "a fork child is not dumpable either");
            syscall(62, getpid(), 3) as i32
        }
    });
    assert_eq!(st, 3);
    // RLIMIT_CORE 0: none either
    let st = status_of(|| {
        let zero = [0u64; 2];
        // SAFETY: setrlimit(RLIMIT_CORE, {0, 0}).
        unsafe {
            assert_eq!(syscall(160, 4, zero.as_ptr()), 0);
            syscall(62, getpid(), 6) as i32
        }
    });
    assert_eq!(if file_core { st } else { st & !0x80 }, 6);
}

static GOT: AtomicU32 = AtomicU32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static VALUE: AtomicU32 = AtomicU32::new(0);
static UID: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_info(sig: i32, info: *const [u32; 32], _: usize) {
    // SAFETY: SA_SIGINFO gives a 128-byte siginfo.
    let w = unsafe { &*info };
    CODE.store(w[2] as i32, SeqCst);
    UID.store(w[5], SeqCst);
    VALUE.store(w[6], SeqCst);
    GOT.store(sig as u32, SeqCst);
}

extern "C" fn on_sig(sig: i32) {
    GOT.store(sig as u32, SeqCst);
}

fn resethand() {
    set(10, on_info as *const () as usize, SA_RESETHAND | SA_SIGINFO);
    // SAFETY: plain syscall on ourselves.
    unsafe { syscall(62, getpid(), 10) };
    assert_eq!(GOT.swap(0, SeqCst), 10);
    let mut old = SigAction { handler: 1, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: valid out-pointer.
    assert_eq!(unsafe { sigaction(10, std::ptr::null(), &mut old) }, 0);
    assert_eq!(old.handler, 0, "reset to SIG_DFL");
    assert_eq!(old.flags & SA_SIGINFO, SA_SIGINFO, "the flags stay");
}

/// The frame of SIGHUP cannot be written (a read-only alternate stack): SIGSEGV instead.
fn unwritable_stack() {
    let st = status_of(|| {
        const LEN: usize = 65536;
        // SAFETY: a fresh read-only mapping, then given to sigaltstack as raw words.
        unsafe {
            let m = mmap(0, LEN, 1, 0x22, -1, 0);
            let ss = [m as u64, 0, LEN as u64];
            assert_eq!(syscall(131, ss.as_ptr(), 0), 0);
        }
        set(1, on_sig as *const () as usize, SA_ONSTACK);
        set(11, on_sig as *const () as usize, 0);
        // SAFETY: plain syscall on ourselves.
        unsafe { syscall(62, getpid(), 1) };
        assert_eq!(GOT.load(SeqCst), 11);
        0
    });
    assert_eq!(st, 0);
}

static SEEN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Notes trapno, err and cr2 (QEMU looks there whether it was a write) and lets it go on.
extern "C" fn on_fault(sig: i32, _: *const u8, uc: *mut u64) {
    // SAFETY: the kernel's ucontext; uc_mcontext begins at its 6th word. mprotect of a page that
    // `fault_words` has mapped.
    unsafe {
        let mc = uc.add(5);
        for (s, k) in SEEN.iter().zip([20, 19, 22]) {
            s.store(*mc.add(k), SeqCst);
        }
        match sig {
            8 => *mc.add(16) += 2, // behind `div ecx`
            _ => assert_eq!(syscall(10, SEEN[2].load(SeqCst) & !4095, 4096, if *mc.add(19) & 16 != 0 { 5 } else { 3 }), 0),
        }
    }
}

fn fault_words() {
    set(11, on_fault as *const () as usize, SA_SIGINFO);
    set(8, on_fault as *const () as usize, SA_SIGINFO);
    let seen = || [0, 1, 2].map(|k| SEEN[k].load(SeqCst));
    // SAFETY: one fresh page; every fault on it is repaired by `on_fault`, as is the division.
    unsafe {
        let p = mmap(0, 4096, 3, 0x22, -1, 0);
        let at = p as u64;
        p.write_volatile(0xC3); // ret
        for (prot, write, err) in [(1i64, true, 7), (0, true, 6), (0, false, 4)] {
            assert_eq!(syscall(10, p, 4096i64, prot), 0);
            if write { p.add(8).write_volatile(1) } else { _ = p.add(8).read_volatile() }
            assert_eq!(seen(), [14, err, at + 8]);
        }
        assert_eq!(syscall(10, p, 4096i64, 1i64), 0);
        std::mem::transmute::<*mut u8, extern "C" fn()>(p)();
        assert_eq!(seen(), [14, 0x15, at]);
        std::arch::asm!("xor edx, edx", "mov eax, 1", "xor ecx, ecx", "div ecx",
            out("eax") _, out("edx") _, out("ecx") _);
        assert_eq!(seen()[..2], [0, 0]);
    }
    set(11, 0, 0);
    set(8, 0, 0);
}

/// Exits with the si_code.
extern "C" fn on_segv(_: i32, si: *const i32, _: *const u8) {
    // SAFETY: the kernel's siginfo_t; the process ends here.
    unsafe {
        syscall(231, *si.add(2) as i64);
    }
}

/// SEGV_MAPERR (1) where nothing is mapped, SEGV_ACCERR (2) where the protection is in the way.
fn fault_codes() {
    // SAFETY: two fresh pages of our own, the second one is given back; each child dies of its
    // one access.
    unsafe {
        let p = mmap(0, 8192, 1, 0x22, -1, 0);
        assert_eq!(syscall(11, p.add(4096), 4096i64), 0);
        for (at, code) in [(p, 2), (p.add(4096), 1)] {
            let write = || at.write_volatile(1);
            let run = || std::mem::transmute::<*mut u8, extern "C" fn()>(at)();
            for access in [&write as &dyn Fn(), &run] {
                let st = status_of(|| {
                    set(11, on_segv as *const () as usize, SA_SIGINFO);
                    access();
                    99
                });
                assert_eq!(st, code << 8, "{at:p}: {st:#x}");
            }
        }
        assert_eq!(syscall(11, p, 4096i64), 0);
    }
}

/// The handler sees where the program goes on behind its system call, in the code of the program
/// (our patch may cover that place), and from there it goes on.
fn interrupted_at() {
    static RIP: AtomicU64 = AtomicU64::new(0);
    static TIMES: AtomicU64 = AtomicU64::new(0);
    extern "C" fn look(_: i32, _: *mut u8, uc: *mut u64) {
        // SAFETY: gregs[REG_RIP] of the ucontext.
        RIP.store(unsafe { *uc.add(5 + 16) }, SeqCst);
        TIMES.fetch_add(1, SeqCst);
    }
    set(10, look as *const () as usize, SA_SIGINFO);
    for i in 1..=3u64 {
        let (at, got, copy): (u64, i64, u64);
        // SAFETY: kill(getpid(), SIGUSR1); the call is jumped to, so that a patch has to take what
        // comes behind it.
        unsafe {
            std::arch::asm!(
                "lea {at}, [rip + 3f]",
                "test eax, eax",
                "jnz 2f",
                "nop",
                "2: syscall",
                "3: mov r8, rax",
                "mov r9, r10",
                at = out(reg) at,
                inout("rax") 62i64 => got,
                in("rdi") getpid() as i64, in("rsi") 10i64, in("r10") i * 7,
                out("rcx") _, out("r11") _, out("r8") _, out("r9") copy,
            );
        }
        assert_eq!((got, copy, TIMES.load(SeqCst)), (0, i * 7, i));
        assert_eq!(RIP.load(SeqCst), at, "{i}");
    }
    set(10, 0, 0);
}

fn argument_checks() {
    let stack = vec![0u8; 16384];
    let at = stack.as_ptr() as u64;
    let act = [0u64; 4];
    let set_ = 0u64;
    // SAFETY: pointers to locals, or deliberately bad ones that the kernel only reads.
    unsafe {
        assert_eq!((syscall(131, [at, 9999, 16384].as_ptr(), 0), errno()), (-1, EINVAL));
        assert_eq!((syscall(131, [at, 0, 2047].as_ptr(), 0), errno()), (-1, ENOMEM));
        // rt_sigaction / rt_sigprocmask: the sigset size must be 8
        assert_eq!((syscall(13, 40, act.as_ptr(), 0, -1i64), errno()), (-1, EINVAL));
        assert_eq!((syscall(14, 0, &set_, 0, 1), errno()), (-1, EINVAL));
        assert_eq!((syscall(14, 0, &set_, -1i64, 8), errno()), (-1, EFAULT));
    }
}

fn queued() {
    set(10, on_info as *const () as usize, SA_SIGINFO);
    // siginfo: signo, errno, code SI_QUEUE, pad, pid, uid, value
    let mut info = [0u32; 32];
    // SAFETY: plain syscalls with a 128-byte siginfo.
    unsafe {
        let me = getpid();
        (info[0], info[2], info[4], info[5], info[6]) = (10, -1i32 as u32, me as u32, 123, 777);
        let at = info.as_ptr();
        for n in [129i64, 297] {
            GOT.store(0, SeqCst);
            let r = if n == 129 {
                syscall(n, me, 10, at)
            } else {
                syscall(n, me, syscall(186), 10, at)
            };
            assert_eq!(r, 0, "syscall {n}");
            assert_eq!(GOT.load(SeqCst), 10);
            assert_eq!(
                (CODE.load(SeqCst), VALUE.load(SeqCst), UID.load(SeqCst)),
                (-1, 777, 123)
            );
        }
        // nobody may fake the kernel's codes towards another process
        info[2] = 0;
        assert_eq!((syscall(129, 999_999, 10, info.as_ptr()), errno()), (-1, EPERM));
        info[2] = -1i32 as u32;

        // pidfd_send_signal: /proc/self is a pidfd too; a plain file is not
        let dir = std::fs::File::open("/proc/self").unwrap();
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        let fd = |f: &std::fs::File| std::os::fd::AsRawFd::as_raw_fd(f) as i64;
        GOT.store(0, SeqCst);
        assert_eq!(syscall(424, fd(&dir), 10, info.as_ptr(), 0), 0);
        assert_eq!((GOT.load(SeqCst), VALUE.load(SeqCst)), (10, 777));
        assert_eq!((syscall(424, fd(&file), 10, 0, 0), errno()), (-1, EBADF));
        assert_eq!((syscall(424, fd(&dir), 10, 0, 99999), errno()), (-1, EINVAL));
        // the signal must be the one the siginfo names
        assert_eq!((syscall(424, fd(&dir), 12, info.as_ptr(), 0), errno()), (-1, EINVAL));
    }
    // si_uid of kill(2) and of SIGCHLD is the sender's real uid
    let st = status_of(|| {
        // SAFETY: setresuid(1000), then a signal to ourselves.
        unsafe {
            assert_eq!(syscall(117, 1000, 1000, 1000), 0);
            UID.store(0, SeqCst);
            syscall(62, getpid(), 10);
        }
        (UID.load(SeqCst) != 1000) as i32
    });
    assert_eq!(st, 0, "si_uid of kill");
}

fn main() {
    core_bits();
    resethand();
    unwritable_stack();
    argument_checks();
    fault_words();
    fault_codes();
    interrupted_at();
    queued();
    println!("sigerrs OK");
}
