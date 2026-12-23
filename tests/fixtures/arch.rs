// What differs between x86-64 and arm64 at the system call border, checked through libc on
// both: uname, struct stat and semid_ds, open flags, struct epoll_event, the signal context (registers
// and vector state), async signals and code that is written while the program runs.
use std::arch::asm;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

const ARM: bool = cfg!(target_arch = "aarch64");
const O_DIRECTORY: i32 = if ARM { 0o40000 } else { 0o200000 };
const O_NOFOLLOW: i32 = if ARM { 0o100000 } else { 0o400000 };
const ARCH: &str = if ARM { "aarch64" } else { "x86_64" };

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy)]
struct Event {
    events: u32,
    data: u64,
}

unsafe extern "C" {
    fn uname(buf: *mut [u8; 390]) -> i32;
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn fstat(fd: i32, buf: *mut [u64; 18]) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *const Event) -> i32;
    fn epoll_wait(ep: i32, ev: *mut Event, n: i32, ms: i32) -> i32;
    fn pipe(fds: *mut [i32; 2]) -> i32;
    fn semget(key: i32, n: i32, flags: i32) -> i32;
    fn semctl(id: i32, num: i32, cmd: i32, ...) -> i32;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn setitimer(which: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
    fn getauxval(kind: u64) -> *const u8;
    fn mmap(at: usize, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u32;
    fn __errno_location() -> *mut i32;
    fn mprotect(at: *mut u32, len: usize, prot: i32) -> i32;
    fn munmap(at: *mut u32, len: usize) -> i32;
}

fn errno() -> i32 {
    // SAFETY: the calling thread's errno.
    unsafe { *__errno_location() }
}

fn handle(sig: i32, f: usize) {
    let a = SigAction {
        handler: f,
        mask: [0; 16],
        flags: 4, // SA_SIGINFO
        restorer: 0,
    };
    // SAFETY: a matches libc's struct sigaction.
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn names() {
    let mut u = [0; 390];
    // SAFETY: struct utsname is six fields of 65 bytes.
    assert_eq!(unsafe { uname(&mut u) }, 0);
    assert!(u[260..].starts_with(format!("{ARCH}\0").as_bytes()));
    // SAFETY: AT_PLATFORM is a C string.
    let plat = unsafe { std::ffi::CStr::from_ptr(getauxval(15).cast()) };
    assert_eq!(plat.to_str(), Ok(ARCH));
    let cpus = std::fs::read_to_string("/proc/cpuinfo").unwrap();
    assert!(cpus.starts_with("processor"));
}

fn files() {
    std::fs::write("/tmp/arch-file", [7u8; 1234]).unwrap();
    let _ = std::fs::remove_file("/tmp/arch-link");
    std::os::unix::fs::symlink("arch-file", "/tmp/arch-link").unwrap();
    // SAFETY: NUL-terminated paths; the stat buffer is large enough for both layouts.
    unsafe {
        let fd = open(c"/tmp/arch-file".as_ptr().cast(), 0);
        assert!(fd >= 0);
        let mut st = [0u64; 18];
        assert_eq!(fstat(fd, &mut st), 0);
        let (mode, nlink) = if ARM {
            (st[2] as u32, (st[2] >> 32) as u32)
        } else {
            (st[3] as u32, st[2] as u32)
        };
        assert_eq!((mode & 0o170000, nlink, st[6]), (0o100000, 1, 1234));
        assert_eq!(open(c"/tmp/arch-file".as_ptr().cast(), O_DIRECTORY), -1);
        assert_eq!(errno(), 20); // ENOTDIR
        assert_eq!(open(c"/tmp/arch-link".as_ptr().cast(), O_NOFOLLOW), -1);
        assert_eq!(errno(), 40); // ELOOP
        let dir = open(c"/tmp".as_ptr().cast(), O_DIRECTORY);
        assert!(dir >= 0);
        assert_eq!(fcntl(dir, 3) & (O_DIRECTORY | O_NOFOLLOW), O_DIRECTORY); // F_GETFL
    }
}

fn events() {
    let (mut a, mut b) = ([0; 2], [0; 2]);
    // SAFETY: locals of the sizes the calls write.
    unsafe {
        let ep = epoll_create1(0);
        assert!(ep >= 0 && pipe(&mut a) == 0 && pipe(&mut b) == 0);
        for (fd, data) in [(a[0], 0x1122_3344_5566_7788), (b[0], 0x99aa_bbcc_ddee_ff00)] {
            assert_eq!(epoll_ctl(ep, 1, fd, &Event { events: 1, data }), 0);
        }
        assert_eq!(write(a[1], b"a".as_ptr(), 1), 1);
        assert_eq!(write(b[1], b"b".as_ptr(), 1), 1);
        let mut out = [Event { events: 0, data: 0 }; 4];
        assert_eq!(epoll_wait(ep, out.as_mut_ptr(), 4, 1000), 2);
        let mut got: Vec<(u32, u64)> = out[..2].iter().map(|e| (e.events, e.data)).collect();
        got.sort_by_key(|g| g.1);
        assert_eq!(
            got,
            [(1, 0x1122_3344_5566_7788), (1, 0x99aa_bbcc_ddee_ff00)]
        );
    }
}

fn semaphores() {
    // SAFETY: the buffer is larger than struct semid_ds of either arch.
    unsafe {
        let id = semget(0, 3, 0o1600);
        assert!(id >= 0);
        let mut ds = [!0u64; 16];
        assert_eq!(semctl(id, 0, 2, ds.as_mut_ptr()), 0); // IPC_STAT
        let (nsems, words) = if ARM { (8, 11) } else { (10, 13) };
        assert_eq!(ds[nsems], 3);
        assert!(ds[words..].iter().all(|&w| w == !0), "written past the struct");
        assert_eq!(semctl(id, 0, 0), 0); // IPC_RMID
    }
}

static FAULT_ADDR: AtomicU64 = AtomicU64::new(0);

/// Skips the faulting load, gives its destination register 42 and spoils a vector register.
extern "C" fn on_segv(_: i32, info: *const u64, uc: *mut u8) {
    // SAFETY: the kernel's siginfo and ucontext; the offsets are those of each arch.
    unsafe {
        FAULT_ADDR.store(*info.add(2), SeqCst);
        #[cfg(target_arch = "aarch64")]
        {
            *uc.add(184 + 8 * 9).cast::<u64>() = 42; // x9
            *uc.add(440).cast::<u64>() += 4; // pc
            asm!("movi v17.16b, #0", out("v17") _);
        }
        #[cfg(target_arch = "x86_64")]
        {
            *uc.add(40 + 8 * 13).cast::<u64>() = 42; // rax
            *uc.add(40 + 8 * 16).cast::<u64>() += 3; // rip
            asm!("pxor xmm5, xmm5", out("xmm5") _);
        }
    }
}

fn fault() {
    handle(11, on_segv as *const () as usize);
    let (got, vector): (u64, u64);
    let kept = 0x0123_4567_89ab_cdefu64;
    // SAFETY: the load faults and the handler steps over it.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        asm!("fmov d17, {kept}", "ldr x9, [x10]", "fmov {v}, d17", kept = in(reg) kept,
             v = out(reg) vector, out("x9") got, in("x10") 16u64, out("v17") _);
        #[cfg(target_arch = "x86_64")]
        asm!("movq xmm5, {kept}", "mov rax, [rcx]", "movq {v}, xmm5", kept = in(reg) kept,
             v = out(reg) vector, out("rax") got, in("rcx") 16u64, out("xmm5") _);
    }
    assert_eq!((got, vector, FAULT_ADDR.load(SeqCst)), (42, kept, 16));
}

static ALARMS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_alarm(_: i32) {
    ALARMS.fetch_add(1, SeqCst);
}

/// A signal reaches a thread that makes no system call.
fn busy() {
    handle(14, on_alarm as *const () as usize);
    // SAFETY: struct itimerval is four longs.
    unsafe { setitimer(0, &[0, 2000, 0, 2000], std::ptr::null_mut()) };
    while ALARMS.load(SeqCst) < 5 {
        std::hint::spin_loop();
    }
    // SAFETY: as above.
    unsafe { setitimer(0, &[0; 4], std::ptr::null_mut()) };
}

/// Without SA_RESTORER the kernel itself supplies the way back (arm64 only).
#[cfg(target_arch = "aarch64")]
fn no_restorer() {
    unsafe extern "C" {
        fn syscall(nr: i64, ...) -> i64;
        fn raise(sig: i32) -> i32;
    }
    let act = [on_alarm as *const () as u64, 0, 0, 0]; // handler, flags, restorer, mask
    let before = ALARMS.load(SeqCst);
    // SAFETY: rt_sigaction with the kernel's struct.
    unsafe {
        assert_eq!(syscall(134, 10i64, act.as_ptr(), 0i64, 8i64), 0);
        assert_eq!(raise(10), 0);
    }
    assert_eq!(ALARMS.load(SeqCst), before + 1);
}

/// `return value;`
fn code(value: u32) -> [u32; 2] {
    if ARM {
        [0x5280_0000 | value << 5, 0xd65f_03c0]
    } else {
        // mov eax, imm32; ret
        [0xb8 | value << 8, 0x9090_c300 | value >> 24]
    }
}

/// What a JIT does: write code, run it, write over it, run it again.
fn jit() {
    // SAFETY: a fresh RWX page holding a function of no arguments.
    unsafe {
        let p = mmap(0, 4096, 7, 0x22, -1, 0);
        assert!(p as isize > 0);
        for value in [11u32, 22, 33] {
            p.cast::<[u32; 2]>().write_volatile(code(value));
            #[cfg(target_arch = "aarch64")]
            asm!("dc cvau, {p}", "dsb ish", "ic ivau, {p}", "dsb ish", "isb", p = in(reg) p);
            let f: extern "C" fn() -> u32 = std::mem::transmute(p);
            assert_eq!(f(), value);
        }
    }
}

/// Code that changes where an emulator has already joined it up: a callee in another page
/// (patched, replaced by a new mapping, made executable again) and the next instructions.
#[cfg(target_arch = "aarch64")]
fn patched_code() {
    /// What a program must do after it wrote code.
    unsafe fn sync(p: *mut u32) {
        // SAFETY: cache maintenance on a mapped address.
        unsafe {
            asm!("dc cvau, {p}", "dsb ish", "ic ivau, {p}", "dsb ish", "isb", p = in(reg) p)
        };
    }
    unsafe fn put(p: *mut u32, value: u32) {
        // SAFETY: the caller's writable page.
        unsafe {
            p.cast::<[u32; 2]>().write_volatile(code(value));
            sync(p);
        }
    }
    // SAFETY: two pages of our own; every word that is run was written and synced.
    unsafe {
        let a = mmap(0, 8192, 7, 0x22, -1, 0);
        assert!(a as isize > 0);
        let b = a.add(1024);
        a.write_volatile(0x1400_0400); // b .+4096
        sync(a);
        let call: extern "C" fn() -> u32 = std::mem::transmute(a);
        put(b, 1);
        for _ in 0..100 {
            assert_eq!(call(), 1);
        }
        put(b, 2);
        assert_eq!(call(), 2);
        // gone, and other code at the same address
        assert_eq!(munmap(b, 4096), 0);
        assert_eq!(mmap(b as usize, 4096, 3, 0x32, -1, 0), b); // MAP_FIXED
        put(b, 3);
        assert_eq!(mprotect(b, 4096, 5), 0);
        assert_eq!(call(), 3);
        assert_eq!(mprotect(b, 4096, 3), 0);
        put(b, 4);
        assert_eq!(mprotect(b, 4096, 5), 0);
        assert_eq!(call(), 4);
        // the instructions after the store, in the same straight run of code
        let f = a.add(16);
        // str w1, [x0, #28]; add x2, x0, #28; dc cvau, x2; dsb ish; ic ivau, x2; dsb ish;
        // isb; mov w0, #1 (w1 is written over it); ret
        let own = [
            0xb900_1c01u32,
            0x9100_7002,
            0xd50b_7b22,
            0xd503_3b9f,
            0xd50b_7522,
            0xd503_3b9f,
            0xd503_3fdf,
            0x5280_0020,
            0xd65f_03c0,
        ];
        for (k, w) in own.iter().enumerate() {
            f.add(k).write_volatile(*w);
        }
        sync(f);
        let patch: extern "C" fn(*mut u32, u32) -> u32 = std::mem::transmute(f);
        for value in [7u32, 8, 9] {
            assert_eq!(patch(f, code(value)[0]), value);
        }
        assert_eq!(munmap(a, 8192), 0);
    }
}

fn main() {
    names();
    files();
    events();
    semaphores();
    fault();
    busy();
    #[cfg(target_arch = "aarch64")]
    no_restorer();
    jit();
    #[cfg(target_arch = "aarch64")]
    patched_code();
    println!("arch OK");
}
