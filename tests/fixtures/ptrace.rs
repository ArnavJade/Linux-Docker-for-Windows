// ptrace: what strace and gdb do. Prints "ptrace OK".
use std::ptr::null_mut;

unsafe extern "C" {
    fn fork() -> i32;
    fn vfork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn kill(pid: i32, sig: i32) -> i32;
    fn raise(sig: i32) -> i32;
    fn __errno_location() -> *mut i32;
    fn syscall(n: i64, ...) -> i64;
    fn execve(p: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
    fn signal(sig: i32, h: usize) -> usize;
    fn pipe2(fd: *mut i32, flags: i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
}

const TRACEME: i32 = 0;
const PEEK: i32 = 1;
const PEEKUSER: i32 = 3;
const POKE: i32 = 4;
const CONT: i32 = 7;
const STEP: i32 = 9;
const GETREGS: i32 = 12;
const SETREGS: i32 = 13;
const ATTACH: i32 = 16;
const DETACH: i32 = 17;
const SYSCALL: i32 = 24;
const SETOPTIONS: i32 = 0x4200;
const GETEVENTMSG: i32 = 0x4201;
const GETSIGINFO: i32 = 0x4202;
const GETREGSET: i32 = 0x4204;
const SEIZE: i32 = 0x4206;
const INTERRUPT: i32 = 0x4207;
const LISTEN: i32 = 0x4208;
const SYSCALL_INFO: i32 = 0x420e;

const WNOHANG: i32 = 1;
const WUNTRACED: i32 = 2;
const WCONTINUED: i32 = 8;
const WALL: i32 = 0x4000_0000;
const TRAP: i32 = 5;
const STOP: i32 = 19;
const RAX: usize = 10;
const RSI: usize = 13;
const ORIG_RAX: usize = 15;
const RIP: usize = 16;

fn pt(req: i32, pid: i32, addr: usize, data: usize) -> Result<i64, i32> {
    // SAFETY: every caller passes what the request expects, or what it must refuse.
    let r = unsafe { syscall(101, req as i64, pid as i64, addr, data) };
    // SAFETY: musl's thread-local errno.
    if r == -1 { Err(unsafe { *__errno_location() }) } else { Ok(r) }
}

fn regs(pid: i32) -> [u64; 27] {
    let mut r = [0; 27];
    pt(GETREGS, pid, 0, &mut r as *mut _ as usize).unwrap();
    r
}

fn peek(pid: i32, at: usize) -> u64 {
    let mut v = 0u64;
    pt(PEEK, pid, at, &mut v as *mut _ as usize).unwrap();
    v
}

#[track_caller]
fn wait(pid: i32) -> (i32, i32) {
    let mut st = 0;
    // SAFETY: valid pointer.
    let p = unsafe { waitpid(pid, &mut st, WALL) };
    assert!(p > 0, "wait for {pid}: {}", std::io::Error::last_os_error());
    (p, st)
}

/// The next stop of `pid`: signal | event << 8.
fn stop(pid: i32) -> i32 {
    let (p, st) = wait(pid);
    assert!(p == pid && st & 0xff == 0x7f, "{pid}: {p} {st:#x}");
    st >> 8
}

fn child(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and exits.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            _exit(f());
        }
        pid
    }
}

/// A child that is traced and has stopped itself.
fn tracee(f: impl FnOnce() -> i32) -> i32 {
    let pid = child(|| {
        pt(TRACEME, 0, 0, 0).unwrap();
        // SAFETY: plain call.
        unsafe { raise(STOP) };
        f()
    });
    assert_eq!(stop(pid), STOP);
    pid
}

fn getpid() -> i64 {
    // SAFETY: no arguments.
    unsafe { syscall(39) }
}

/// The stops of an `strace`: entry and end of each call, arguments, changed results.
fn calls() {
    let text = *b"hello ptrace\0\0\0\0";
    let pid = tracee(move || {
        let mut st = 0u8;
        // SAFETY: a write to a bad descriptor from a buffer of our own.
        let r = unsafe { syscall(1, 99i64, text.as_ptr(), 12i64) };
        st |= (r != 777) as u8;
        st |= ((getpid() == 4242) as u8 ^ 1) << 1;
        // the tracer writes here
        let b = [7u64; 2];
        // SAFETY: as above.
        unsafe { syscall(1, 99i64, &b, 16i64) };
        // SAFETY: our own variable.
        st |= (unsafe { std::ptr::read_volatile(&b[1]) } != 0x1122) as u8 * 4;
        st as i32
    });
    pt(SETOPTIONS, pid, 0, 1).unwrap(); // SYSGOOD
    assert_eq!(pt(SETOPTIONS, pid, 0, 1 << 30), Err(22));
    let mut writes = 0;
    pt(SYSCALL, pid, 0, 0).unwrap();
    let end = loop {
        let (_, st) = wait(pid);
        if st & 0xff != 0x7f {
            break st;
        }
        assert_eq!(st >> 8, TRAP | 0x80);
        let mut r = regs(pid);
        let mut i = [0u64; 11];
        assert!(pt(SYSCALL_INFO, pid, 88, &mut i as *mut _ as usize).unwrap() >= 24);
        assert_eq!((i[0] as u8, i[1]), (1, r[RIP]));
        assert_eq!(r[RAX] as i64, -38);
        let nr = r[ORIG_RAX];
        if nr == 1 && writes == 0 {
            assert_eq!(i[3..7], [1, 99, r[RSI], 12]);
            assert_eq!(peek(pid, r[RSI] as usize), u64::from_le_bytes(*b"hello pt"));
        } else if nr == 1 {
            pt(POKE, pid, r[RSI] as usize + 8, 0x1122).unwrap();
        } else if nr == 39 {
            r[ORIG_RAX] = u64::MAX; // no call at all
            r[RAX] = 4242;
            pt(SETREGS, pid, 0, &r as *const _ as usize).unwrap();
        }
        pt(SYSCALL, pid, 0, 0).unwrap();
        let (_, st) = wait(pid);
        if st & 0xff != 0x7f {
            break st;
        }
        assert_eq!(st >> 8, TRAP | 0x80);
        let mut r = regs(pid);
        assert!(pt(SYSCALL_INFO, pid, 88, &mut i as *mut _ as usize).unwrap() >= 24);
        assert_eq!(i[0] as u8, 2);
        if nr == 1 {
            assert_eq!(r[RAX] as i64, -9);
            let mut v = 0u64;
            pt(PEEKUSER, pid, ORIG_RAX * 8, &mut v as *mut _ as usize).unwrap();
            assert_eq!(v, 1);
            if writes == 0 {
                r[RAX] = 777;
                pt(SETREGS, pid, 0, &r as *const _ as usize).unwrap();
            }
            writes += 1;
        }
        pt(SYSCALL, pid, 0, 0).unwrap();
    };
    assert_eq!((writes, end), (2, 0));
    assert_eq!(pt(CONT, pid, 0, 0), Err(3));
}

extern "C" fn handler(_: i32) {
    // SAFETY: plain call.
    unsafe { syscall(1, 98i64, 0i64, 0i64) };
}

/// Signals: seen first by the tracer, who drops, replaces or delivers them.
fn signals() {
    let pid = tracee(|| {
        // SAFETY: plain calls.
        unsafe {
            signal(12, handler as usize);
            raise(10); // dropped, else this kills
            raise(10); // becomes SIGUSR2, which has a handler
            signal(15, 1);
            raise(15); // ignored, but the tracer sees it
            raise(9);
        }
        1
    });
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), 10);
    let mut si = [0i32; 32];
    pt(GETSIGINFO, pid, 0, &mut si as *mut _ as usize).unwrap();
    assert_eq!((si[0], si[4]), (10, pid));
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), 10);
    pt(SYSCALL, pid, 0, 12).unwrap();
    // the write of the handler
    assert_eq!(stop(pid), TRAP);
    let r = regs(pid);
    assert_eq!((r[ORIG_RAX], r[14]), (1, 98));
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), 15);
    pt(CONT, pid, 0, 15).unwrap();
    assert_eq!(wait(pid), (pid, 9));
}

/// PTRACE_O_TRACEFORK, VFORK, VFORKDONE, CLONE, EXEC, EXIT.
fn events() {
    let pid = tracee(|| {
        let c = child(|| 3);
        // SAFETY: valid pointer.
        unsafe { waitpid(c, null_mut(), 0) };
        // SAFETY: the child only exits.
        unsafe {
            if vfork() == 0 {
                _exit(4);
            }
        }
        std::thread::spawn(|| getpid()).join().unwrap();
        let argv = [b"/proc/self/exe\0".as_ptr(), b"exec\0".as_ptr(), std::ptr::null()];
        // SAFETY: valid strings; the last pointers are null.
        unsafe { execve(argv[0], argv.as_ptr(), argv[2..].as_ptr()) };
        1
    });
    pt(SETOPTIONS, pid, 0, 0x7e).unwrap();
    pt(CONT, pid, 0, 0).unwrap();
    let mut seen = vec![];
    let mut new = vec![]; // children that have not stopped yet
    let mut early = vec![]; // children that stopped before we knew them
    let mut vforked = 0;
    // who has ended, also before its event 2 told who it is
    let mut ended = vec![];
    loop {
        let (p, st) = wait(-1);
        if st & 0xff != 0x7f {
            if p == pid {
                assert_eq!(st, 7 << 8);
                break;
            }
            ended.push(p);
            continue;
        }
        let event = st >> 16;
        let mut sig = st >> 8 & 0xff;
        let mut msg = 0u64;
        if event != 0 {
            assert_eq!(sig, TRAP);
            pt(GETEVENTMSG, p, 0, &mut msg as *mut _ as usize).unwrap();
            sig = 0;
            if p == pid {
                seen.push(event);
            }
        }
        if event == 2 {
            vforked = msg as i32;
        }
        if (1..=3).contains(&event) {
            match early.iter().position(|e| *e == msg as i32) {
                Some(i) => _ = early.remove(i),
                None => new.push(msg as i32),
            }
        } else if sig == STOP {
            sig = 0;
            match new.iter().position(|e| *e == p) {
                Some(i) => _ = new.remove(i),
                None => early.push(p),
            }
        } else if event == 6 {
            assert!([0, 3 << 8, 4 << 8, 7 << 8].contains(&msg), "{msg:#x}");
        }
        pt(CONT, p, 0, sig as usize).unwrap();
    }
    assert_eq!(seen, [1, 2, 5, 3, 4, 6]);
    assert!(new.is_empty() && early.is_empty());
    // The end of the vfork child is told to the tracer. A tracer that is init as well is told
    // again, as nobody waited for the child, if it had the first report before the parent of the
    // child ended: two reports if it saw one before that end, else one in all. Either way one is
    // still to come for init, and for another tracer if it has had none.
    let ends = ended.iter().filter(|&&e| e == vforked).count();
    // shortcut: Linux never has two before the parent's end; winlinux can
    assert!(ends <= 2, "{ended:?}");
    if ends == 0 || (ends == 1 && getpid() == 1) {
        assert_eq!(wait(-1), (vforked, 4 << 8));
    }
    // SAFETY: a null pointer is allowed.
    let more = unsafe { waitpid(-1, null_mut(), WALL) };
    // SAFETY: musl's thread-local errno.
    assert_eq!((more, unsafe { *__errno_location() }), (-1, 10), "ECHILD");
}


/// The end of a process is told after those of its threads.
fn threads() {
    let pid = tracee(|| {
        std::thread::spawn(|| loop {
            std::thread::park()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        5
    });
    pt(SETOPTIONS, pid, 0, 8).unwrap();
    pt(CONT, pid, 0, 0).unwrap();
    let mut ends = vec![];
    while ends.len() < 2 {
        let (p, st) = wait(-1);
        if st & 0xff == 0x7f {
            pt(CONT, p, 0, 0).unwrap();
        } else {
            ends.push((p, st));
        }
    }
    assert!(ends[0].0 != pid && ends[1] == (pid, 5 << 8), "{ends:?}");
}

/// Attaching to a program that runs: `strace -p`, `gdb -p`.
fn attach() {
    let sleeper = || loop {
        // SAFETY: plain call.
        unsafe { syscall(34) };
    };
    let pid = child(sleeper);
    pt(ATTACH, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), STOP);
    assert_eq!(pt(ATTACH, pid, 0, 0), Err(1));
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(s.contains(&format!("TracerPid:\t{}\n", getpid())));
    // what only the process itself knows
    let own = |f: &str| std::fs::read(format!("/proc/self/{f}")).unwrap();
    let its = |f: &str| std::fs::read(format!("/proc/{pid}/{f}")).unwrap();
    assert_eq!(own("auxv"), its("auxv"));
    let maps = String::from_utf8(its("maps")).unwrap();
    assert!(maps.contains(" r-xp ") && maps.contains("[stack]"), "{maps}");
    let one = |f: &str| std::fs::read_link(format!("/proc/{pid}/fd/{f}")).unwrap();
    assert_eq!(one("1"), std::fs::read_link("/proc/self/fd/1").unwrap());
    let list = |d: &str| std::fs::read_dir(format!("/proc/{pid}/{d}")).unwrap().count();
    assert!(list("fd") >= 3 && list("task") == 1);
    assert!(String::from_utf8(its("fdinfo/1")).unwrap().contains("flags:\t0"));
    let mut b = [0u64; 27];
    let mut iov = [&mut b as *mut _ as usize, 1000];
    pt(GETREGSET, pid, 1, &mut iov as *mut _ as usize).unwrap();
    assert_eq!((iov[1], b[17]), (216, 0x33));
    assert_eq!(pt(LISTEN, pid, 0, 0), Err(5));
    pt(DETACH, pid, 0, 0).unwrap();
    assert_eq!(pt(CONT, pid, 0, 0), Err(3));
    // seized: does not stop until it is told to
    pt(SEIZE, pid, 0, 1).unwrap();
    // SAFETY: a null pointer is allowed.
    assert_eq!(unsafe { waitpid(pid, null_mut(), WNOHANG | WALL) }, 0);
    assert_eq!(pt(CONT, pid, 0, 0), Err(3));
    pt(INTERRUPT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), TRAP | 128 << 8);
    pt(SYSCALL, pid, 0, 0).unwrap();
    // pause() is done again
    assert_eq!(stop(pid), TRAP | 0x80);
    pt(CONT, pid, 0, 0).unwrap();
    // a group stop that lasts, with a tracer
    // SAFETY: plain call.
    unsafe { kill(pid, STOP) };
    assert_eq!(stop(pid), STOP);
    pt(CONT, pid, 0, STOP as usize).unwrap();
    assert_eq!(stop(pid), STOP | 128 << 8);
    pt(LISTEN, pid, 0, 0).unwrap();
    // SAFETY: plain call.
    unsafe { kill(pid, 18) };
    assert_eq!(stop(pid), TRAP | 128 << 8);
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), 18);
    pt(CONT, pid, 0, 18).unwrap();
    // SAFETY: plain call.
    unsafe { kill(pid, 9) };
    assert_eq!(wait(pid), (pid, 9));
    assert_eq!(pt(ATTACH, pid, 0, 0), Err(3));
    // a program that only computes
    let pid = child(|| loop {
        std::hint::black_box(0);
    });
    pt(SEIZE, pid, 0, 0).unwrap();
    pt(INTERRUPT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), TRAP | 128 << 8);
    // SAFETY: plain call.
    unsafe { kill(pid, 9) };
    assert_eq!(wait(pid), (pid, 9));
}

/// Waits for `f` to give something; a hang is how the engine fails here.
#[track_caller]
fn soon<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(std::time::Instant::now() < end, "timed out: {what}");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// The next byte of a pipe that does not block, if there is one.
fn byte(fd: i32) -> Option<u8> {
    let mut b = 0u8;
    // SAFETY: room for one byte.
    (unsafe { read(fd, &mut b, 1) } == 1).then_some(b)
}

static TOLD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn tell(_: i32) {
    // SAFETY: one byte into our own pipe.
    unsafe { write(TOLD.load(std::sync::atomic::Ordering::SeqCst), b"u".as_ptr(), 1) };
}

/// Attaching to a process that is stopped already and sleeps in a call: the tracer is told of a
/// stop, and after it lets go, the process is as stopped as before.
fn stopped() {
    for (attach, want) in [(ATTACH, STOP), (SEIZE, STOP | 128 << 8)] {
        let mut p = [0i32; 2];
        // SAFETY: two ints; O_NONBLOCK.
        assert_eq!(unsafe { pipe2(p.as_mut_ptr(), 0o4000) }, 0);
        let pid = child(|| {
            TOLD.store(p[1], std::sync::atomic::Ordering::SeqCst);
            // SAFETY: a handler that only writes; one byte into our own pipe; pause.
            unsafe {
                signal(10, tell as *const () as usize);
                write(p[1], b"r".as_ptr(), 1);
                loop {
                    syscall(34);
                }
            }
        });
        let state = || {
            let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            s.rsplit_once(") ").unwrap().1.chars().next().unwrap()
        };
        let report = |flags: i32| {
            let mut st = 0;
            // SAFETY: valid pointer.
            let r = unsafe { waitpid(pid, &mut st, flags | WNOHANG) };
            (r == pid).then_some(st)
        };
        assert_eq!(soon("ready", || byte(p[0])), b'r');
        soon("asleep", || (state() == 'S').then_some(()));
        // SAFETY: plain call.
        unsafe { kill(pid, STOP) };
        assert_eq!(soon("the stop", || report(WUNTRACED)), STOP << 8 | 0x7f);
        pt(attach, pid, 0, 0).unwrap();
        assert_eq!(soon("the stop for the tracer", || report(WALL)), want << 8 | 0x7f);
        pt(DETACH, pid, 0, 0).unwrap();
        // still stopped: the handler of a signal does not run
        soon("stopped again", || (state() == 'T').then_some(()));
        // SAFETY: plain call.
        unsafe { kill(pid, 10) };
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(byte(p[0]), None, "it runs though it is stopped");
        // SAFETY: plain call.
        unsafe { kill(pid, 18) };
        assert_eq!(soon("continued", || report(WCONTINUED)), 0xffff);
        assert_eq!(soon("the handler", || byte(p[0])), b'u');
        soon("asleep again", || (state() == 'S').then_some(()));
        // SAFETY: plain calls; our own descriptors.
        unsafe {
            kill(pid, 9);
            close(p[0]);
            close(p[1]);
        }
        assert_eq!(wait(pid), (pid, 9));
    }
}

/// Breakpoints and single steps.
fn steps() {
    let pid = tracee(|| {
        let mut x = 5u64;
        // SAFETY: changes only registers that it names.
        unsafe {
            std::arch::asm!("int3", "inc {0}", "add {0}, 10", "mov eax, 39", "syscall", "nop", "nop",
                inout(reg) x, out("rax") _, out("rcx") _, out("r11") _);
        }
        x as i32
    });
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), TRAP);
    let at = regs(pid)[RIP];
    // inc, add, mov, syscall, nop; winlinux does the mov with the call
    let mut ends = vec![];
    while ends.last() != Some(&15) {
        pt(STEP, pid, 0, 0).unwrap();
        assert_eq!(stop(pid), TRAP);
        let r = regs(pid);
        ends.push(r[RIP] - at);
        if ends.last() == Some(&14) {
            assert_eq!(r[RAX], pid as u64);
        }
        let mut si = [0i32; 32];
        pt(GETSIGINFO, pid, 0, &mut si as *mut _ as usize).unwrap();
        // TRAP_TRACE, or TRAP_BRKPT behind a system call
        assert_eq!((si[0], si[2]), (5, if ends.last() == Some(&14) { 1 } else { 2 }));
    }
    ends.retain(|e| *e != 12);
    assert_eq!(ends, [3, 7, 14, 15]);
    // a breakpoint in code that is only readable
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(wait(pid), (pid, 16 << 8));
    let pid = tracee(|| getpid_plus(1) as i32 & 1);
    let f = getpid_plus as *const () as usize;
    let old = peek(pid, f);
    pt(POKE, pid, f, (old & !0xff | 0xcc) as usize).unwrap();
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(stop(pid), TRAP);
    let mut r = regs(pid);
    assert_eq!(r[RIP] as usize, f + 1);
    pt(POKE, pid, f, old as usize).unwrap();
    r[RIP] = f as u64;
    pt(SETREGS, pid, 0, &r as *const _ as usize).unwrap();
    pt(CONT, pid, 0, 0).unwrap();
    assert_eq!(wait(pid), (pid, 1 << 8));
}

#[inline(never)]
extern "C" fn getpid_plus(x: i64) -> i64 {
    std::hint::black_box(x * 3)
}

/// A tracer that ends leaves its tracees alone, or takes them with it (EXITKILL).
fn orphans() {
    for (options, ends) in [(0usize, 0), (1 << 20, 9)] {
        let ms = std::time::Duration::from_millis;
        let pid = child(|| {
            // where Yama (ptrace_scope 1) lets only ancestors trace: anybody may trace this one
            // SAFETY: prctl with numbers only; EINVAL without Yama.
            unsafe { syscall(157, 0x59616d61i64, -1i64, 0i64, 0i64, 0i64) };
            // long enough for a slow machine, where the tracer is to end it
            std::thread::sleep(ms(if options == 0 { 700 } else { 30_000 }));
            0
        });
        let tracer = child(|| {
            for _ in 0..30 {
                match pt(SEIZE, pid, 0, options) {
                    Err(1) => std::thread::sleep(ms(10)), // it has not said so yet
                    r => {
                        r.unwrap();
                        return 0;
                    }
                }
            }
            1
        });
        assert_eq!(wait(tracer), (tracer, 0));
        assert_eq!(wait(pid), (pid, ends));
    }
}

fn main() {
    if std::env::args().next().is_some_and(|a| a == "/proc/self/exe") {
        std::process::exit(if std::env::args().nth(1).is_some() { 7 } else { 8 });
    }
    assert_eq!(pt(ATTACH, getpid() as i32, 0, 0), Err(1));
    assert_eq!(pt(CONT, 0x3fff_fff0, 0, 0), Err(3));
    let only = std::env::var("ONLY").unwrap_or_default();
    for (name, f) in [
        ("calls", calls as fn()),
        ("signals", signals),
        ("events", events),
        ("attach", attach),
        ("stopped", stopped),
        ("threads", threads),
        ("steps", steps),
        ("orphans", orphans),
    ] {
        if only.is_empty() || only == name {
            f();
            println!("{name} ok");
        }
    }
    println!("ptrace OK");
}
