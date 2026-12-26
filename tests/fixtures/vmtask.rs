// clone with CLONE_VM but not CLONE_THREAD: a process of its own in the memory of its parent,
// which LeakSanitizer stops the program with at its end. Prints "vmtask OK".
// Its code makes its system calls itself: errno and the rest of musl's thread is the parent's.
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicU64, Ordering::SeqCst};

const VM: i64 = 0x100;
const FS: i64 = 0x200;
const FILES: i64 = 0x400;
const SIGHAND: i64 = 0x800;
const PIDFD: i64 = 0x1000;
const UNTRACED: i64 = 0x80_0000;
const PARENT_SETTID: i64 = 0x10_0000;
const CHILD_CLEARTID: i64 = 0x20_0000;
/// What LeakSanitizer and gperftools' heap checker pass.
const LSAN: i64 = VM | FS | FILES | UNTRACED;
const WALL: i64 = 0x4000_0000;
const WNOHANG: i64 = 1;
const CHLD: i64 = 17;

fn sys(n: i64, a: [i64; 6]) -> i64 {
    let r;
    // SAFETY: callers pass what the call expects.
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") n => r, in("rdi") a[0], in("rsi") a[1],
            in("rdx") a[2], in("r10") a[3], in("r8") a[4], in("r9") a[5],
            out("rcx") _, out("r11") _);
    }
    r
}

macro_rules! sys {
    ($n:expr $(, $a:expr)*) => {{
        let v = [$($a as i64),*];
        let mut a = [0i64; 6];
        a[..v.len()].copy_from_slice(&v);
        sys($n, a)
    }};
}

unsafe extern "C" {
    fn fork() -> i32;
    fn _exit(c: i32) -> !;
}

/// clone, and in the child `exit(f(arg))`; `top` is 16-aligned.
/// # Safety
/// A stack that nobody else uses, and what `flags` make of `ptid` and `ctid`.
unsafe fn clone(f: extern "C" fn(usize) -> i32, top: usize, flags: i64, arg: usize, ptid: *mut i32, ctid: *mut i32) -> i64 {
    let r;
    // SAFETY: the child touches no register or stack of ours that the compiler counts on.
    unsafe {
        std::arch::asm!(
            "syscall", "test rax, rax", "jnz 2f",
            "xor ebp, ebp", "mov rdi, r13", "call r12", "mov edi, eax", "mov eax, 60", "syscall",
            "2:",
            inlateout("rax") 56i64 => r, in("rdi") flags, in("rsi") top, in("rdx") ptid,
            in("r10") ctid, in("r8") 0, in("r12") f, in("r13") arg, out("rcx") _, out("r11") _);
    }
    r
}

static OUT: [AtomicI64; 24] = [const { AtomicI64::new(-1) }; 24];
static GO: AtomicI32 = AtomicI32::new(0);
static DONE: AtomicI32 = AtomicI32::new(0);
static TID: AtomicI32 = AtomicI32::new(0);
static FD: AtomicI32 = AtomicI32::new(-1);
static COUNT: AtomicU64 = AtomicU64::new(0);

fn out(i: usize) -> i64 {
    OUT[i].load(SeqCst)
}

fn task(flags: i64, f: extern "C" fn(usize) -> i32, arg: usize) -> i64 {
    for o in &OUT {
        o.store(-1, SeqCst);
    }
    DONE.store(0, SeqCst);
    TID.store(-1, SeqCst);
    let stack = Box::leak(vec![0u8; 256 << 10].into_boxed_slice());
    let top = stack.as_mut_ptr_range().end as usize & !15;
    let ptid = if flags & PIDFD != 0 { FD.as_ptr() } else { TID.as_ptr() };
    // SAFETY: a stack of its own, and pointers to statics.
    let pid = unsafe { clone(f, top, flags, arg, ptid, TID.as_ptr()) };
    assert!(pid > 0, "clone {flags:#x}: {pid}");
    pid
}

/// Until the task says so. No sleep: its tracing must reach a thread that calls all the time.
fn done() {
    while DONE.load(SeqCst) == 0 {
        sys!(24);
    }
}

fn wait(pid: i64, opt: i64) -> (i64, i32) {
    let mut st = 0i32;
    let r = sys!(61, pid, &raw mut st, opt, 0);
    (r, st)
}

#[track_caller]
fn ends(pid: i64, want: i32) {
    let (r, st) = wait(pid, WALL);
    assert_eq!((r, st & !0x80), (pid, want), "how the task ended");
    assert_eq!(sys!(62, pid, 0), -3, "reaped, and still there");
}

#[repr(C)]
struct Act {
    h: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

fn action(sig: i64, new: Option<usize>) -> usize {
    let mut old = Act { h: 0, flags: 0, restorer: 0, mask: 0 };
    let new = new.map(|h| Act { h, flags: 0x400_0000, restorer: restore as *const () as usize, mask: 0 });
    let p = new.as_ref().map_or(std::ptr::null(), |n| n as *const Act);
    assert_eq!(sys!(13, sig, p, &raw mut old, 8), 0);
    old.h
}

#[unsafe(naked)]
extern "C" fn restore() {
    std::arch::naked_asm!("mov eax, 15", "syscall")
}

/// The numbers in directory `path`.
fn numbers(path: &[u8], v: &mut [i64; 16]) -> usize {
    let fd = sys!(257, -100, path.as_ptr(), 0x10000);
    let mut b = [0u8; 2048];
    let mut n = 0;
    loop {
        let got = sys!(217, fd, b.as_mut_ptr(), b.len());
        if got <= 0 {
            break;
        }
        let mut at = 0;
        while at < got as usize {
            let len = u16::from_le_bytes([b[at + 16], b[at + 17]]) as usize;
            let name = &b[at + 19..at + len];
            if name[0].is_ascii_digit() {
                v[n] = name.iter().take_while(|c| **c != 0).fold(0, |a, c| a * 10 + (c - b'0') as i64);
                n += 1;
            }
            at += len;
        }
    }
    sys!(3, fd);
    n
}

/// "/proc/PID/" + rest + "\0"
fn proc_path(pid: i64, rest: &[u8], b: &mut [u8; 64]) {
    let mut digits = [0u8; 20];
    let (mut n, mut v) = (0, pid);
    while v > 0 {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    b[..6].copy_from_slice(b"/proc/");
    for i in 0..n {
        b[6 + i] = digits[n - 1 - i];
    }
    b[6 + n] = b'/';
    b[7 + n..7 + n + rest.len()].copy_from_slice(rest);
}

/// What LeakSanitizer's task does: looks who it is, attaches to every thread of its parent,
/// reads their registers and the memory, and lets them go.
extern "C" fn tracer(parent: usize) -> i32 {
    let set = |i: usize, v: i64| OUT[i].store(v, SeqCst);
    while GO.load(SeqCst) == 0 {}
    set(0, sys!(39));
    set(1, sys!(186));
    set(2, sys!(110));
    let page = sys!(9, 0, 4096, 3, 0x22, -1, 0);
    // SAFETY: a page just mapped.
    unsafe { *(page as *mut u8) = 7 };
    set(3, page);
    set(4, sys!(257, -100, c"/dev/null".as_ptr(), 0));
    sys!(80, c"/usr".as_ptr());
    set(5, sys!(95, 0o27));
    action(10, Some(1));
    let mut link = [0u8; 32];
    let n = sys!(89, c"/proc/self".as_ptr(), link.as_mut_ptr(), 32);
    let me = link[..n.max(0) as usize].iter().fold(0, |a, c| a * 10 + (c - b'0') as i64);
    set(6, me);
    set(7, sys!(62, parent, 0));

    let mut path = [0u8; 64];
    proc_path(parent as i64, b"task\0", &mut path);
    let mut tids = [0i64; 16];
    let n = numbers(&path, &mut tids);
    set(8, n as i64);
    let tids = &tids[..n];
    let mut good = 0;
    for &t in tids {
        let mut st = 0i32;
        let a = sys!(101, 16, t, 0, 0) == 0;
        let w = sys!(61, t, &raw mut st, WALL, 0) == t;
        good += (a && w && st == 19 << 8 | 0x7f) as i64;
    }
    set(9, good);
    // all stand still now
    let c = COUNT.load(SeqCst);
    let nap = [0i64, 20_000_000];
    sys!(35, nap.as_ptr(), 0);
    set(10, (COUNT.load(SeqCst) - c) as i64);
    let mut read = 0;
    for &t in tids {
        let mut regs = [0u64; 27];
        let iov = [&raw mut regs as u64, 216];
        let r = sys!(101, 0x4204, t, 1, iov.as_ptr());
        // SAFETY: the stack of a thread that stands still, in the memory we share.
        read += (r == 0 && regs[19] != 0 && unsafe { std::ptr::read_volatile(regs[19] as *const u64) } != 1) as i64;
    }
    set(11, read);
    set(12, sys!(101, 7, 1 << 21, 0, 0)); // of a thread that there is not
    if OUT[23].load(SeqCst) == 1 {
        DONE.store(1, SeqCst);
        return 0; // its end lets them go
    }
    set(13, tids.iter().filter(|t| sys!(101, 17, **t, 0, 0) == 0).count() as i64);
    DONE.store(1, SeqCst);
    sys!(231, 5);
    0
}

fn lsan() {
    let me = sys!(39);
    for i in 0..4 {
        std::thread::spawn(move || {
            while i % 2 == 0 {
                COUNT.fetch_add(1, SeqCst);
            }
            sys!(34) // pause
        });
    }
    let old = sys!(95, 0o22);
    sys!(95, old);
    for round in 0..2 {
        sys!(80, c"/".as_ptr());
        GO.store(0, SeqCst);
        let pid = task(LSAN, tracer, me as usize);
        OUT[23].store(round, SeqCst);
        GO.store(1, SeqCst);
        done();
        assert!(pid != me);
        assert_eq!([out(0), out(1), out(2)], [pid, pid, me], "getpid, gettid, getppid");
        // SAFETY: the page that the task made in our memory.
        assert_eq!(unsafe { *(out(3) as *const u8) }, 7);
        assert_eq!(sys!(72, out(4), 1), 0, "its descriptor is ours");
        assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/usr"));
        assert_eq!((out(5), sys!(95, old)), (old, 0o27), "umask");
        assert_eq!(action(10, None), 0, "its handlers are its own");
        assert_eq!((out(6), out(7)), (pid, 0), "/proc/self, kill 0");
        assert_eq!([out(8), out(9)], [5, 5], "threads, of them attached to");
        assert_eq!([out(10), out(11), out(12)], [0, 5, -3], "steps, registers, no such thread");
        assert_eq!(out(13), if round == 0 { 5 } else { -1 });
        assert_eq!(wait(-1, WNOHANG).0, -10, "a wait without __WALL sees it");
        ends(pid, if round == 0 { 5 << 8 } else { 0 });
        let c = COUNT.load(SeqCst);
        while COUNT.load(SeqCst) < c + 1000 {} // they run again
        println!("lsan {round}");
    }
}

static HITS: AtomicI64 = AtomicI64::new(0);

extern "C" fn hit(_: i32) {
    HITS.store(sys!(39), SeqCst);
}

extern "C" fn quick(code: usize) -> i32 {
    code as i32
}

extern "C" fn sleeper(spin: usize) -> i32 {
    DONE.store(1, SeqCst);
    while spin == 1 {}
    loop {
        sys!(34);
        if HITS.load(SeqCst) != 0 {
            return 3;
        }
    }
}

extern "C" fn faulty(_: usize) -> i32 {
    // SAFETY: none: it is to fault.
    unsafe { std::ptr::write_volatile(8 as *mut u8, 1) };
    0
}

extern "C" fn handlers(_: usize) -> i32 {
    action(12, Some(1));
    0
}

extern "C" fn maker(_: usize) -> i32 {
    // fork without musl, whose thread is the parent's
    let kid = sys!(57);
    if kid == 0 {
        sys!(231, 9);
    }
    let mut st = 0i32;
    OUT[0].store((sys!(61, kid, &raw mut st, 0, 0) == kid) as i64, SeqCst);
    OUT[1].store(st as i64, SeqCst);
    4
}

fn ends_of_all_kinds() {
    let pid = task(LSAN | CHLD, quick, 6);
    ends(pid, 6 << 8);
    assert_eq!(wait(-1, WNOHANG | WALL).0, -10, "no children left");

    action(CHLD, Some(hit as *const () as usize));
    let pid = task(VM | FS | FILES | CHLD, quick, 7);
    let mut st = 0;
    while { st = 0; sys!(61, pid, &raw mut st, 0, 0) } == -4 {}
    assert_eq!((st, HITS.swap(0, SeqCst)), (7 << 8, sys!(39)), "SIGCHLD");
    action(CHLD, Some(0));

    for (spin, sig) in [(0, 9), (1, 9), (0, 15), (1, 15)] {
        let pid = task(LSAN, sleeper, spin);
        done();
        assert_eq!(sys!(62, pid, sig), 0);
        ends(pid, sig);
    }
    // a handler for its own signal
    action(10, Some(hit as *const () as usize));
    let pid = task(LSAN, sleeper, 0);
    done();
    sys!(35, [0i64, 50_000_000].as_ptr(), 0);
    assert_eq!(sys!(62, pid, 10), 0);
    ends(pid, 3 << 8);
    assert_eq!(HITS.swap(0, SeqCst), pid, "who ran the handler");
    action(10, Some(0));

    ends(task(LSAN, faulty, 0), 11);
    println!("ends");
}

fn flags() {
    let pid = task(LSAN | PARENT_SETTID | CHILD_CLEARTID, sleeper, 0);
    done();
    assert_eq!(TID.load(SeqCst) as i64, pid);
    sys!(62, pid, 9);
    ends(pid, 9);
    assert_eq!(TID.load(SeqCst), 0, "CLONE_CHILD_CLEARTID");

    let pid = task(LSAN | PIDFD, sleeper, 0);
    done();
    let mut poll = [FD.load(SeqCst) as u32 as u64 | 1 << 32];
    assert_eq!(sys!(7, poll.as_mut_ptr(), 1, 0), 0, "pidfd of a task that runs");
    assert_eq!(sys!(424, FD.load(SeqCst), 9, 0, 0), 0);
    assert_eq!(sys!(7, poll.as_mut_ptr(), 1, 5000), 1, "pidfd");
    ends(pid, 9);

    ends(task(LSAN, handlers, 0), 0);
    assert_eq!(action(12, None), 0);
    ends(task(LSAN | SIGHAND, handlers, 0), 0);
    assert_eq!(action(12, None), 1, "CLONE_SIGHAND");
    println!("flags");
}

fn processes() {
    let pid = task(LSAN, maker, 0);
    ends(pid, 4 << 8);
    assert_eq!([out(0), out(1)], [1, 9 << 8], "a child of the task");
    // and of the parent, with a task of its own
    // SAFETY: the child makes system calls only.
    let kid = unsafe { fork() } as i64;
    if kid == 0 {
        let pid = task(LSAN, quick, 1);
        let ok = wait(pid, WALL) == (pid, 1 << 8);
        // SAFETY: as above.
        unsafe { _exit(if ok { 2 } else { 1 }) };
    }
    assert_eq!(wait(kid, 0), (kid, 2 << 8));
    for i in 0..20 {
        ends(task(LSAN, quick, i), (i as i32) << 8);
    }
    let echo = std::process::Command::new("/proc/self/exe").arg("exec").output().unwrap();
    assert_eq!(echo.stdout, b"exec\n");
    println!("processes");
}

fn main() {
    if std::env::args().len() > 1 {
        println!("exec");
        return;
    }
    ends_of_all_kinds();
    flags();
    processes();
    lsan();
    println!("vmtask OK");
}
