// Exact results of open, exec, clone, wait, futex, poll/select and faults that gVisor's
// syscall tests look at. Prints "conform OK".
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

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
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn syscall(n: i64, ...) -> i64;
    fn clone(f: extern "C" fn(usize) -> i32, stack: *mut u8, flags: i32, arg: usize, ...) -> i32;
    fn sigaltstack(new: *const [usize; 3], old: *mut [usize; 3]) -> i32;
}

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const ECHILD: i32 = 10;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const ENOMSG: i32 = 42;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const ELOOP: i32 = 40;
const ENOMEM: i32 = 12;
const ENODEV: i32 = 19;
const EFAULT: i32 = 14;
const EOVERFLOW: i32 = 75;
const CWD: usize = -100isize as usize;

/// A raw system call: its result, or the errno.
fn sc(n: i64, a: &[usize]) -> Result<i64, i32> {
    let g = |i: usize| a.get(i).copied().unwrap_or(0);
    // SAFETY: every caller passes what the call expects, or what it must refuse.
    let r = unsafe { syscall(n, g(0), g(1), g(2), g(3), g(4), g(5)) };
    // SAFETY: musl's thread-local errno.
    if r == -1 { Err(unsafe { *__errno_location() }) } else { Ok(r) }
}

fn open(path: &str, flags: usize) -> Result<File, i32> {
    let p = format!("{path}\0");
    // SAFETY: a new descriptor that nothing else owns.
    sc(257, &[CWD, p.as_ptr() as usize, flags, 0o644]).map(|f| unsafe { File::from_raw_fd(f as i32) })
}

/// Runs `f` in a child; its wait status.
fn child(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit.
        unsafe { _exit(c) }
    }
    let mut st = 0;
    // SAFETY: valid pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}

fn opens() {
    const DIR: usize = 0o200000;
    const NOFOLLOW: usize = 0o400000;
    const TRUNC: usize = 0o1000;
    const DIRECT: usize = 0o40000;
    std::fs::create_dir_all("/tmp/c/d").unwrap();
    std::fs::write("/tmp/c/f", b"twelve bytes").unwrap();
    let _ = std::fs::remove_file("/tmp/c/l");
    std::os::unix::fs::symlink("/tmp/c/d", "/tmp/c/l").unwrap();
    for fl in [0o100, TRUNC, TRUNC | 0o100, 1, 2] {
        assert_eq!(open("/tmp/c/d", fl).err(), Some(EISDIR), "{fl:o}");
    }
    assert_eq!(open("/tmp/c/l", DIR | NOFOLLOW).err(), Some(ENOTDIR));
    assert_eq!(open("/tmp/c/l", NOFOLLOW).err(), Some(ELOOP));
    let _ = DIRECT;
    // access mode 3: neither read nor write
    let mut f = open("/tmp/c/f", 3).unwrap();
    assert_eq!(f.write(b"x").unwrap_err().raw_os_error(), Some(EBADF));
    assert_eq!(f.read(&mut [0]).unwrap_err().raw_os_error(), Some(EBADF));
    // F_GETFL shows O_LARGEFILE of an open(2); F_SETFL changes O_APPEND, O_DIRECT ...
    let fd = f.as_raw_fd() as usize;
    assert_eq!(sc(72, &[fd, 3]), Ok(0o100003));
    assert_eq!(sc(72, &[fd, 4, 0o2000 | 0o4000 | 0o100]), Ok(0));
    assert_eq!(sc(72, &[fd, 3]), Ok(0o106003));
    // /proc/self/fd/N opens the file anew: own position, own mode, also when it is unlinked
    let mut r = open("/tmp/c/f", 0).unwrap();
    r.read_exact(&mut [0; 4]).unwrap();
    let link = format!("/proc/self/fd/{}", r.as_raw_fd());
    assert_eq!(open(&link, DIR).err(), Some(ENOTDIR));
    std::fs::remove_file("/tmp/c/f").unwrap();
    let mut w = open(&link, 2).unwrap();
    w.write_all(b"TWE").unwrap();
    let mut s = String::new();
    r.read_to_string(&mut s).unwrap();
    assert_eq!(s, "ve bytes");
    r.rewind().unwrap();
    s.clear();
    r.read_to_string(&mut s).unwrap();
    assert_eq!(s, "TWElve bytes");
    // O_TRUNC works for a descriptor that can only read
    drop(open(&link, TRUNC).unwrap());
    assert_eq!(r.metadata().unwrap().len(), 0);
}

fn execs() {
    let sh = |body: &str| {
        std::fs::write("/tmp/c/s", body).unwrap();
        std::process::Command::new("/bin/chmod").args(["755", "/tmp/c/s"]).status().unwrap();
    };
    sh("#!/bin/sh\necho $0 > /tmp/c/out\nexit 7\n");
    let argv = [c"x".as_ptr(), std::ptr::null()];
    let at = |fd: usize, path: &str, flags: usize| {
        let p = format!("{path}\0");
        let n = argv.as_ptr() as usize;
        child(|| 100 + sc(322, &[fd, p.as_ptr() as usize, n, n + 8, flags]).unwrap_err()) >> 8
    };
    let _ = std::fs::remove_file("/tmp/c/sl");
    std::os::unix::fs::symlink("/bin/busybox", "/tmp/c/sl").unwrap();
    assert_eq!(at(CWD, "/bin/busybox", 1), 100 + EINVAL);
    assert_eq!(at(CWD, "/tmp/c/sl", 0x100), 100 + ELOOP);
    assert_eq!(at(CWD, "", 0), 100 + ENOENT);
    let dir = open("/tmp/c", 0o200000).unwrap();
    let d = dir.as_raw_fd() as usize;
    assert_eq!(at(d, "sl", 0x100), 100 + ELOOP);
    assert_eq!(at(d, "", 0x1000), 100 + EACCES);
    // fexecve: a script gets /dev/fd/N as its name, so the descriptor must stay open
    let s = open("/tmp/c/s", 0).unwrap();
    let fd = s.as_raw_fd() as usize;
    assert_eq!(at(fd, "", 0x1000), 7);
    let out = std::fs::read_to_string("/tmp/c/out").unwrap();
    assert_eq!(out, format!("/dev/fd/{fd}\n"));
    assert_eq!(at(d, "s", 0), 7);
    let out = std::fs::read_to_string("/tmp/c/out").unwrap();
    assert_eq!(out, format!("/dev/fd/{d}/s\n"));
    sc(72, &[fd, 2, 1]).unwrap();
    assert_eq!(at(fd, "", 0x1000), 100 + ENOENT);
    // five scripts, each the interpreter of the next, run; a sixth is one too many
    let mut last = "/bin/true".to_string();
    for n in 1..=6 {
        let path = format!("/tmp/c/n{n}");
        std::fs::write(&path, format!("#!{last}\n")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&path, mode).unwrap();
        let p = format!("{path}\0");
        let run = || 100 + sc(59, &[p.as_ptr() as usize, argv.as_ptr() as usize, 0]).unwrap_err();
        let want = if n <= 5 { 0 } else { 100 + ELOOP };
        assert_eq!(child(run) >> 8, want, "{n} scripts");
        last = path;
    }
    // bad segments are found after the old program is gone
    let mut elf = vec![0u8; 256];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    // ET_EXEC, x86-64, version, phoff, ehsize, phentsize, phnum; PT_LOAD r-x, p_vaddr,
    // p_filesz, and a p_memsz that is smaller
    for (at, v) in [(16, 2u32 | 62 << 16), (20, 1), (32, 64), (52, 64 | 56 << 16), (56, 1),
        (64, 1), (68, 5), (80, 0x40_0000), (96, 256), (104, 1)]
    {
        elf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let _ = std::fs::remove_file("/tmp/c/elf");
    std::fs::write("/tmp/c/elf", &elf).unwrap();
    std::process::Command::new("/bin/chmod").args(["755", "/tmp/c/elf"]).status().unwrap();
    let p = c"/tmp/c/elf".as_ptr() as usize;
    let run = || child(|| 100 + sc(59, &[p, argv.as_ptr() as usize, 0]).unwrap_err());
    let st = run();
    assert_eq!(st & 0x7f, 11, "{st:x}");
    // a second PT_LOAD (rw-) with nothing from the file: its p_offset does not have to fit.
    // The program writes there and exits with what it reads back.
    let code = b"\xc6\x04\x25\x10\x10\x40\x00\x05\x0f\xb6\x3c\x25\x10\x10\x40\x00\xb8\x3c\0\0\0\x0f\x05";
    elf[200..200 + code.len()].copy_from_slice(code);
    for (at, v) in [(24, 0x40_0000u32 + 200), (56, 2), (104, 256), (120, 1), (124, 6), (128, 0x123),
        (136, 0x40_1010), (160, 0x100)]
    {
        elf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    std::fs::write("/tmp/c/elf", &elf).unwrap();
    let st = run();
    assert_eq!(st, 5 << 8, "{st:x}");
}

extern "C" fn exit3(_: usize) -> i32 {
    3
}

static USR1: AtomicI32 = AtomicI32::new(0);
extern "C" fn on_usr1(_: i32) {
    USR1.fetch_add(1, SeqCst);
}

fn clones() {
    const WNOHANG: usize = 1;
    const WCLONE: usize = 0x8000_0000;
    const WALL: usize = 0x4000_0000;
    const WNOTHREAD: usize = 0x2000_0000;
    let mut stack = vec![0u8; 65536];
    // SAFETY: the end of a live buffer, 16-byte aligned.
    let top = unsafe { stack.as_mut_ptr().add(65536 - 64) };
    let top = (top as usize & !15) as *mut u8;
    let make = |flags: i32| {
        // SAFETY: a new process with a stack of its own.
        let r = unsafe { clone(exit3, top, flags, 0) };
        // SAFETY: musl's thread-local errno.
        if r < 0 { Err(unsafe { *__errno_location() }) } else { Ok(r as usize) }
    };
    let wait = |pid: usize, o: usize| {
        let mut st = 0i32;
        sc(61, &[pid, &mut st as *mut i32 as usize, o, 0]).map(|p| (p as usize, st))
    };
    // SAFETY: a handler that only counts.
    unsafe {
        let sa = SigAction { handler: on_usr1 as usize, mask: [0; 16], flags: 0x1000_0000, restorer: 0 };
        assert_eq!(sigaction(10, &sa, null_mut()), 0);
    }
    // the exit signal, and who may wait for it
    let c = make(10).unwrap();
    assert_eq!(wait(c, 0), Err(ECHILD));
    assert_eq!(wait(c, WCLONE), Ok((c, 3 << 8)));
    assert_eq!(USR1.load(SeqCst), 1);
    let c = make(0).unwrap();
    assert_eq!(wait(c, WALL), Ok((c, 3 << 8)));
    // a number that is no signal: none is sent, and only __WCLONE finds the child
    for sig in [65, 128, 255] {
        let c = make(sig).unwrap();
        assert_eq!(wait(c, 0), Err(ECHILD), "exit signal {sig}");
        assert_eq!(wait(c, WCLONE), Ok((c, 3 << 8)), "exit signal {sig}");
    }
    let c = make(17).unwrap();
    assert_eq!(wait(c, WCLONE | WNOHANG), Err(ECHILD));
    let other = std::thread::spawn(move || {
        let mut st = 0i32;
        sc(61, &[c, &mut st as *mut i32 as usize, WNOTHREAD, 0])
    });
    assert_eq!(other.join().unwrap(), Err(ECHILD));
    // waitid without WEXITED: a zombie is nothing to wait for
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(sc(247, &[0, 0, 0, 2]), Err(ECHILD));
    assert_eq!(wait(c, WNOTHREAD), Ok((c, 3 << 8)));
    // flags that contradict each other
    assert_eq!(make(0x800 | 17), Err(EINVAL)); // SIGHAND without VM
    assert_eq!(make(0x10000 | 0x100), Err(EINVAL)); // THREAD without SIGHAND
    assert_eq!(make(0x2_0000 | 17), Err(EPERM)); // NEWNS
    assert_eq!(sc(56, &[17 | 0x80000, 0, 0, 0, 1 << 63]), Err(EPERM)); // SETTLS
    // clone3: CLONE_CLEAR_SIGHAND; no exit signal with CLONE_PARENT
    let mut args = [0u64; 11];
    (args[0], args[4]) = (0x8000, 17);
    assert_eq!(sc(435, &[args.as_ptr() as usize, 88]), Err(EINVAL));
    args[0] = 1 << 32;
    match sc(435, &[args.as_ptr() as usize, 88]) {
        Ok(0) => {
            let mut old = SigAction { handler: 9, mask: [0; 16], flags: 0, restorer: 0 };
            // SAFETY: valid pointers, then exit.
            unsafe {
                sigaction(10, std::ptr::null(), &mut old);
                _exit(old.handler as i32)
            }
        }
        r => assert_eq!(wait(r.unwrap() as usize, 0).unwrap().1, 0),
    }
    // fork keeps the alternate stack
    let alt = vec![0u8; 16384];
    let ss = [alt.as_ptr() as usize, 0, alt.len()];
    let mut back = [0usize; 3];
    // SAFETY: valid pointers; the stack outlives its use.
    unsafe {
        assert_eq!(sigaltstack(&ss, null_mut()), 0);
        let same = |b: &mut [usize; 3]| {
            sigaltstack(std::ptr::null(), b);
            (*b == ss) as i32
        };
        assert_eq!(child(|| same(&mut back)), 1 << 8);
        sigaltstack(&[0, 2, 0], null_mut());
    }
    // personality is kept and inherited
    assert_eq!(sc(135, &[0x0400_0000]), Ok(0));
    assert_eq!(child(|| (sc(135, &[0xffff_ffff]) == Ok(0x0400_0000)) as i32), 1 << 8);
    assert_eq!(sc(135, &[0]), Ok(0x0400_0000));
    assert_eq!(sc(272, &[0]), Ok(0)); // unshare
    assert_eq!(sc(272, &[1]), Err(EINVAL));
}

fn futexes() {
    let f = |w: &AtomicU32, op: usize, a: &[usize]| {
        let mut v = vec![w as *const AtomicU32 as usize, op];
        v.extend(a);
        sc(202, &v)
    };
    const PRIV: usize = 128;
    static W: AtomicU32 = AtomicU32::new(0);
    let sleeper = |op: usize, a: &'static [usize]| {
        // on a busy machine a thread alone can take 100 ms to start
        let up = std::sync::Arc::new(AtomicU32::new(0));
        let up2 = up.clone();
        let t = std::thread::spawn(move || {
            up2.store(1, SeqCst);
            f(&W, op, a)
        });
        while up.load(SeqCst) == 0 {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(100));
        t
    };
    // a private and a shared futex on one address are two; FUTEX_WAKE of 0 wakes one
    let t = sleeper(PRIV, &[0]);
    assert_eq!(f(&W, 1, &[9]), Ok(0));
    assert_eq!(f(&W, 1 | PRIV, &[0]), Ok(1));
    assert_eq!(t.join().unwrap(), Ok(0));
    // requeue to the same address keeps every waiter
    let (a, b) = (sleeper(PRIV, &[0]), sleeper(PRIV, &[0]));
    assert_eq!(f(&W, 3 | PRIV, &[0, 1, &W as *const _ as usize]), Ok(1));
    assert_eq!(f(&W, 1 | PRIV, &[9]), Ok(2));
    assert_eq!((a.join().unwrap(), b.join().unwrap()), (Ok(0), Ok(0)));
    // a private wake does not look at the word; FUTEX_WAKE_OP(ADD 1) does at the second
    let null = |op: usize, a: &[usize]| sc(202, &[&[0, op][..], a].concat());
    assert_eq!(null(1 | PRIV, &[1]), Ok(0));
    assert_eq!(null(1, &[1]), Err(EFAULT));
    let x = AtomicU32::new(1);
    assert_eq!(null(5 | PRIV, &[0, 0, &x as *const _ as usize, 1 << 28 | 1 << 12]), Ok(0));
    assert_eq!(x.load(SeqCst), 2);
    // PI and ordinary waiters do not mix
    let me = sc(186, &[]).unwrap() as u32;
    static PI: AtomicU32 = AtomicU32::new(0);
    assert_eq!(f(&PI, 6 | PRIV, &[]), Ok(0));
    let t = std::thread::spawn(move || (f(&PI, 6 | PRIV, &[]), f(&PI, 7 | PRIV, &[])));
    let end = Instant::now() + Duration::from_secs(5);
    while PI.load(SeqCst) != me | 0x8000_0000 && Instant::now() < end {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(f(&PI, 1 | PRIV, &[1]), Err(EINVAL));
    assert_eq!(f(&PI, 3 | PRIV, &[0, 1, &PI as *const _ as usize]), Err(EINVAL));
    assert_eq!(f(&PI, 7 | PRIV, &[]), Ok(0));
    assert_eq!(t.join().unwrap(), (Ok(0), Ok(0)));
    W.store(me, SeqCst);
    let t = std::thread::spawn(move || f(&W, PRIV, &[me as usize]));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(std::thread::spawn(move || f(&W, 8 | PRIV, &[])).join().unwrap(), Err(EINVAL));
    assert_eq!(f(&W, 7 | PRIV, &[]), Err(EINVAL));
    assert_eq!(f(&W, 1 | PRIV, &[1]), Ok(1));
    assert_eq!(t.join().unwrap(), Ok(0));
    assert_eq!(f(&W, 7 | PRIV, &[]), Ok(0));
}

fn waits() {
    let mut tv = [0usize, 10_000];
    assert_eq!(sc(23, &[0, 0, 0, 0, tv.as_mut_ptr() as usize]), Ok(0));
    assert_eq!(tv, [0, 0]); // select writes back what is left
    assert_eq!(sc(23, &[usize::MAX, 0, 0, 0, tv.as_mut_ptr() as usize]), Err(EINVAL));
    // ... but not with the personality STICKY_TIMEOUTS, pselect6 and ppoll neither
    assert_eq!(sc(135, &[0x0400_0000]), Ok(0));
    let (mut tv, mut ts) = ([0usize, 10_000], [0usize, 5_000_000]);
    assert_eq!(sc(23, &[0, 0, 0, 0, tv.as_mut_ptr() as usize]), Ok(0));
    assert_eq!(sc(270, &[0, 0, 0, 0, ts.as_mut_ptr() as usize, 0]), Ok(0));
    assert_eq!(sc(271, &[0, 0, ts.as_mut_ptr() as usize, 0, 8]), Ok(0));
    // the size of a signal mask counts only if there is one
    let mask = 0u64;
    let mask = &raw const mask as usize;
    let sized = [mask, 128];
    let (time, sized) = (ts.as_mut_ptr() as usize, sized.as_ptr() as usize);
    assert_eq!(sc(271, &[0, 0, time, mask, 128]), Err(EINVAL));
    assert_eq!(sc(271, &[0, 0, time, 0, 128]), Ok(0));
    assert_eq!(sc(270, &[0, 0, 0, 0, time, sized]), Err(EINVAL));
    assert_eq!((tv, ts), ([0, 10_000], [0, 5_000_000]));
    assert_eq!(sc(135, &[0]), Ok(0x0400_0000));
    // timer slack: 0 sets the default, and a child's default is what its parent has
    let slack = || sc(157, &[30]).unwrap();
    let set = |v: usize| sc(157, &[29, v]);
    let first = slack();
    assert_eq!((set(70_000), slack()), (Ok(0), 70_000));
    let st = child(|| {
        assert_eq!((slack(), set(200)), (70_000, Ok(0)));
        assert_eq!((slack(), set(0), slack()), (200, Ok(0), 70_000));
        0
    });
    assert_eq!(st, 0);
    assert_eq!((set(0), slack()), (Ok(0), first));
    let mut lim = [0usize; 2];
    sc(97, &[7, lim.as_mut_ptr() as usize]).unwrap();
    if lim[0] < 1 << 21 {
        let v = vec![-1i64 as u64 & 0xffff_ffff; lim[0] + 1];
        assert_eq!(sc(7, &[v.as_ptr() as usize, lim[0] + 1, 1]), Err(EINVAL));
        assert_eq!(sc(7, &[v.as_ptr() as usize, lim[0], 0]), Ok(0));
    }
    // a blocked write returns what went in when the last reader closes, the next one EPIPE
    let mut p = [0i32; 2];
    sc(22, &[p.as_mut_ptr() as usize]).unwrap();
    let w = p[1] as usize;
    let t = std::thread::spawn(move || {
        let b = vec![1u8; 131072];
        let go = || sc(1, &[w, b.as_ptr() as usize, b.len()]);
        (go(), go())
    });
    std::thread::sleep(Duration::from_millis(100));
    sc(3, &[p[0] as usize]).unwrap();
    assert_eq!(t.join().unwrap(), (Ok(65536), Err(32)));
    sc(3, &[w]).unwrap();
}

fn maps() {
    let map = |len: usize, prot: usize, flags: usize, fd: i32, off: usize| {
        sc(9, &[0, len, prot, flags, fd as usize, off])
    };
    std::fs::write("/tmp/c/m", b"hello").unwrap();
    let f = open("/tmp/c/m", 2).unwrap();
    let fd = f.as_raw_fd();
    for off in [0x7fff_ffff_ffff_f000, usize::MAX & !0xfff, usize::MAX & !0x1fff, 1 << 63] {
        assert_eq!(map(4096, 1, 2, fd, off), Err(EOVERFLOW), "{off:x}");
    }
    assert_eq!(map(usize::MAX - 4094, 1, 0x22, -1, 0), Err(ENOMEM));
    let null = open("/dev/null", 2).unwrap();
    assert_eq!(map(4096, 1, 2, null.as_raw_fd(), 0), Err(ENODEV));
    let path = open("/tmp/c/m", 0o10000000).unwrap();
    assert_eq!(map(4096, 1, 2, path.as_raw_fd(), 0), Err(EBADF));
    let p = map(8192, 3, 0x22, -1, 0).unwrap() as usize;
    assert_eq!(sc(10, &[p, usize::MAX, 1]), Err(ENOMEM));
    // a read into a buffer whose second page is not writable fills the first
    sc(10, &[p + 4096, 4096, 0]).unwrap();
    assert_eq!(sc(17, &[fd as usize, p + 4096 - 2, 5, 0]), Ok(2));
    let iov = [p + 4096 - 2, 5];
    assert_eq!(sc(295, &[fd as usize, iov.as_ptr() as usize, 1, 0]), Ok(2));
    assert_eq!(sc(17, &[fd as usize, p + 4096, 5, 0]), Err(EFAULT));
}



extern "C" fn on_fault(sig: i32, info: *const i32, _: usize) {
    // SAFETY: the kernel's siginfo; the process ends here.
    unsafe {
        let (code, addr) = (*info.add(2), *(info.add(4) as *const usize));
        _exit(match (sig, code) {
            (11, 1) if addr == 0x1000 => 1,
            (11, 2) if addr != 0 => 2,
            (11, 0x80) if addr == 0 => 3,
            (8, 3) => 4,
            (8, 1) => 5,
            (4, 2) => 6,
            (5, 0x80) => 7,
            _ => 100 + sig,
        })
    }
}

fn faults() {
    let run = |f: fn()| {
        child(|| {
            for s in [4, 5, 7, 8, 11] {
                let sa = SigAction { handler: on_fault as usize, mask: [0; 16], flags: 4, restorer: 0 };
                // SAFETY: a handler that ends the process.
                unsafe { sigaction(s, &sa, null_mut()) };
            }
            f();
            99
        }) >> 8
    };
    use std::arch::asm;
    // SAFETY: each of these ends in the handler of a child process.
    unsafe {
        assert_eq!(run(|| asm!("mov [{}], al", in(reg) 0x1000usize)), 1);
        assert_eq!(run(|| asm!("mov [{}], al", in(reg) c"ro".as_ptr())), 2);
        assert_eq!(run(|| asm!("mov [{}], al", in(reg) 1usize << 63)), 3);
        assert_eq!(run(|| asm!("hlt")), 3);
        assert_eq!(run(|| asm!("in al, dx", out("al") _, in("dx") 0x80u16)), 3);
        assert_eq!(run(|| asm!("div {0:e}", in(reg) 0, inout("eax") 1 => _, inout("edx") 0 => _)), 5);
        assert_eq!(run(|| asm!("ud2")), 6);
        assert_eq!(run(|| asm!("int3")), 7);
        assert_eq!(
            run(|| {
                let m: u32 = 0x1f80 & !(4 << 7);
                asm!("ldmxcsr [{}]", "xorps xmm0, xmm0", "movss xmm1, [{}]", "divss xmm1, xmm0",
                    in(reg) &m, in(reg) &1f32, out("xmm0") _, out("xmm1") _);
            }),
            4
        );
        assert_eq!(
            run(|| {
                let m: u16 = 0x37f & !4;
                asm!("fldcw [{}]", "fld1", "fldz", "fdivp", "fwait", in(reg) &m,
                    out("st(0)") _, out("st(1)") _, out("st(2)") _, out("st(3)") _,
                    out("st(4)") _, out("st(5)") _, out("st(6)") _, out("st(7)") _);
            }),
            4
        );
    }
}

/// /proc/<pid>: links, files that can be written, a thread's own name, memory of a process.
fn procfs() {
    use std::os::unix::fs::MetadataExt;
    let me = std::process::id();
    let get = |f: &str| std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{f}: {e}"));
    let link = |f: &str| std::fs::read_link(f).unwrap().to_str().unwrap().to_string();
    assert_eq!(link("/proc/self"), me.to_string());
    assert_eq!(link("/proc/thread-self"), format!("{me}/task/{me}"));
    assert_eq!(link("/proc/mounts"), "self/mounts");
    assert_eq!(std::fs::metadata("/proc").unwrap().ino(), 1);
    assert_eq!(get("/proc/self/../self/uid_map").split_whitespace().next(), Some("0"));
    let pid_ns = link("/proc/self/ns/pid");
    assert_eq!(
        pid_ns,
        format!("pid:[{}]", std::fs::metadata("/proc/self/ns/pid").unwrap().ino())
    );
    let refused = |f: &str, v: &str| std::fs::write(f, v).unwrap_err().raw_os_error();
    assert_eq!(refused("/proc/self/oom_score_adj", "2000"), Some(EINVAL));
    std::fs::write("/proc/self/oom_score_adj", "300").unwrap();
    assert_eq!(get("/proc/self/oom_score_adj"), "300\n");
    let st = child(|| (get("/proc/self/oom_score_adj") != "300\n") as i32);
    assert_eq!(st, 0, "a child has the parent's oom_score_adj");

    // a thread's name is its own, and any thread of the process may change it
    let name = get("/proc/self/comm");
    let (tid, end) = (AtomicI32::new(0), AtomicU32::new(0));
    std::thread::scope(|s| {
        s.spawn(|| {
            tid.store(sc(186, &[]).unwrap() as i32, SeqCst);
            while end.load(SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        while tid.load(SeqCst) == 0 {
            std::thread::yield_now();
        }
        let dir = format!("/proc/self/task/{}", tid.load(SeqCst));
        assert_eq!(get(&format!("{dir}/comm")), name);
        std::fs::write(format!("{dir}/comm"), "a name of 20 letters").unwrap();
        assert_eq!(get(&format!("{dir}/comm")), "a name of 20 le\n");
        assert_eq!(get("/proc/self/comm"), name);
        let status = get(&format!("{dir}/status"));
        assert!(status.contains(&format!("\nTgid:\t{me}\n")), "{status}");
        end.store(1, SeqCst);
    });

    let f = open("/tmp/c/info", 0o102 | 0o2000000).unwrap(); // O_CREAT|O_RDWR|O_CLOEXEC
    (&f).write_all(b"12345").unwrap();
    let info = get(&format!("/proc/self/fdinfo/{}", f.as_raw_fd()));
    assert!(info.starts_with("pos:\t5\nflags:\t02100002\n"), "{info}");
    let auxv = std::fs::read("/proc/self/auxv").unwrap();
    let page = auxv.chunks(16).find(|e| e[0] == 6 && e[1..8] == [0; 7]).unwrap();
    assert_eq!(page[8..], 4096u64.to_le_bytes(), "AT_PAGESZ");

    // the memory of this process and of a child
    let mut word = *b"hello";
    let mut mem = std::fs::OpenOptions::new().read(true).write(true).open("/proc/self/mem").unwrap();
    let at = std::hint::black_box(word.as_mut_ptr()) as usize;
    let mut out = [0u8; 5];
    mem.seek(std::io::SeekFrom::Start(at as u64)).unwrap();
    mem.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"hello");
    mem.seek(std::io::SeekFrom::Start(16)).unwrap();
    assert_eq!(mem.read(&mut out).unwrap_err().raw_os_error(), Some(EIO));
    // SAFETY: fork in a process with one thread; the child waits, looks and ends.
    let pid = unsafe { fork() };
    if pid == 0 {
        // SAFETY: `word` is alive.
        while unsafe { std::ptr::read_volatile(at as *const [u8; 5]) } != *b"world" {
            std::thread::sleep(Duration::from_millis(1));
        }
        // SAFETY: ends the child.
        unsafe { _exit(7) };
    }
    let local = [out.as_mut_ptr() as usize, 5];
    let remote = [at, 5, 16, 5];
    let args = |n: usize| [pid as usize, local.as_ptr() as usize, 1, remote.as_ptr() as usize, n, 0];
    assert_eq!(sc(310, &args(1)), Ok(5), "process_vm_readv");
    assert_eq!(&out, b"hello");
    out = *b"world";
    assert_eq!(sc(311, &args(2)), Ok(5), "process_vm_writev");
    let mut st = 0;
    // SAFETY: `st` is a valid place for the status.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 7 << 8);
    assert_eq!(sc(310, &args(1)), Err(ESRCH));
}

/// One look each at calls whose checks or answers were wrong once.
/// PAGEMAP_SCAN of two private pages of which the first was written, and of our own code.
fn page_kinds(map: &File, two: usize) {
    const ANY: u64 = 0x3C; // FILE, PRESENT, SWAPPED, PFNZERO
    let scan = |a: &mut [u64; 12]| sc(16, &[map.as_raw_fd() as usize, 0xc060_6610, a.as_ptr() as usize]);
    let mut found = [[0u64; 3]; 4];
    let vec = found.as_mut_ptr() as u64;
    let (lo, hi) = (two as u64, two as u64 + 8192);
    let ask = [96, 0, lo, hi, 0, vec, 4, 0, 0, 0, ANY, ANY];
    let mut a = ask;
    match scan(&mut a) {
        Err(25) => return, // before Linux 6.7
        r => assert_eq!(r, Ok(1), "PAGEMAP_SCAN"),
    }
    let look = |i: usize| {
        // SAFETY: an entry of `found`, which the kernel has written.
        unsafe { std::ptr::read_volatile((vec as *const [u64; 3]).add(i)) }
    };
    assert_eq!((look(0), a[4]), ([lo, lo + 4096, 8], hi));
    // the other one: not present; both: nothing asked
    let mut a = ask;
    (a[8], a[9], a[10]) = (8, 8, 0);
    assert_eq!((scan(&mut a), look(0)), (Ok(1), [lo + 4096, hi, 0]));
    let mut a = ask;
    (a[10], a[11]) = (0, 0);
    assert_eq!((scan(&mut a), look(0)), (Ok(1), [lo, hi, 0]));
    // no room for the second run, or enough with one page
    let mut a = ask;
    (a[6], a[10]) = (1, 0);
    assert_eq!((scan(&mut a), look(0), a[4]), (Ok(1), [lo, lo + 4096, 8], lo + 4096));
    let mut a = ask;
    (a[7], a[10], a[11]) = (1, 0, 0);
    assert_eq!((scan(&mut a), look(0), a[4]), (Ok(1), [lo, lo + 4096, 0], lo + 4096));
    // a page of code is as it is in the file
    let code = page_kinds as fn(&File, usize) as usize as u64 & !4095;
    let mut a = ask;
    (a[2], a[3], a[11]) = (code, code + 1, 12);
    assert_eq!((scan(&mut a), look(0)), (Ok(1), [code, code + 4096, 12]));
    for (i, v) in [(0, 95), (1, 4), (2, lo + 1), (5, 0), (9, 0x200)] {
        let mut a = ask;
        a[i] = v;
        assert_eq!(scan(&mut a), Err(EINVAL), "{i}");
    }
}

/// /proc/self/map_files has a link for each mapping of a file, named by its addresses in `maps`.
fn map_files() {
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let of_exe = maps.lines().find(|l| l.ends_with(exe.to_str().unwrap())).unwrap();
    let name = of_exe.split(' ').next().unwrap();
    let name = name.split('-').map(|a| a.trim_start_matches('0')).collect::<Vec<_>>().join("-");
    let there: Vec<_> = std::fs::read_dir("/proc/self/map_files")
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(there.contains(&name), "{name}: {there:?}");
    assert_eq!(std::fs::read_link(format!("/proc/self/map_files/{name}")).unwrap(), exe);
    assert!(std::fs::read_link("/proc/self/map_files/1000-2000").is_err());
}

/// A program that writes over its arguments (setproctitle): /proc shows them as they are in memory, and what follows
/// them up to a NUL once their last byte is not one.
fn titles() {
    unsafe extern "C" {
        static environ: *const *mut u8;
        fn getpid() -> i32;
    }
    let at = |pid: i32, f: &str| std::fs::read(format!("/proc/{pid}/{f}")).unwrap();
    // SAFETY: plain call.
    let me = unsafe { getpid() };
    let (args, env) = (at(me, "cmdline"), at(me, "environ"));
    // SAFETY: the first string of the environment, which nobody has changed; the arguments lie before it.
    let start = unsafe { (*environ).sub(args.len()) };
    let st = child(|| {
        // SAFETY: plain call.
        let me = unsafe { getpid() };
        // SAFETY: arguments and environment, which this child does not use any more.
        let put = |b: &[u8]| unsafe { start.copy_from_nonoverlapping(b.as_ptr(), b.len()) };
        // what we see of ourselves, and what a child sees of us
        let see = |f: &'static str, want: &[u8]| {
            assert_eq!(at(me, f), want, "own {f}");
            assert_eq!(child(|| (at(me, f) != want) as i32), 0, "{f} of another process");
        };
        see("cmdline", &args);
        put(b"T");
        see("cmdline", &[b"T", &args[1..]].concat());
        let long = [&vec![b't'; args.len()][..], b"ail\0"].concat();
        put(&long);
        see("cmdline", &long);
        see("environ", &[b"ail\0", &env[4..]].concat());
        0
    });
    assert_eq!(st, 0);
    // a long command line of another process is all there, once it runs
    let (long, pipe) = ("x".repeat(5000), std::process::Stdio::piped);
    let mut sh = std::process::Command::new("/bin/sh");
    let mut c = sh.args(["-c", "echo; read x", &long]).stdin(pipe()).stdout(pipe()).spawn().unwrap();
    std::io::Read::read_exact(c.stdout.as_mut().unwrap(), &mut [0]).unwrap();
    let got = at(c.id() as i32, "cmdline");
    assert!(got == format!("/bin/sh\0-c\0echo; read x\0{long}\0").as_bytes(), "{} bytes", got.len());
    drop(c.stdin.take());
    c.wait().unwrap();
}

fn small() {
    let bad = usize::MAX;
    let mut b = [0u64; 32];
    let at = b.as_mut_ptr() as usize;
    // file ids: set and answered one behind; -1 only asks
    let st = child(|| {
        assert_eq!(sc(122, &[1000]), Ok(0));
        assert_eq!(sc(122, &[bad]), Ok(1000));
        std::fs::write("/tmp/c/byfs", "").unwrap_err(); // the directory is root's
        assert_eq!(sc(122, &[0]), Ok(1000));
        std::fs::write("/tmp/c/byfs", "").unwrap();
        assert_eq!(sc(123, &[7]), Ok(0));
        assert_eq!(sc(123, &[bad]), Ok(7));
        // setreuid: the saved id follows, and what it allows
        assert_eq!(sc(114, &[bad, 5]), Ok(0));
        assert_eq!(sc(120, &[at, at + 4, at + 8]), Ok(0));
        // SAFETY: three u32 were written there.
        assert_eq!(unsafe { std::ptr::read_volatile(at as *const [u32; 3]) }, [0, 5, 5]);
        assert_eq!(sc(113, &[1000, 2000]), Ok(0));
        assert_eq!(sc(113, &[2000, 1000]), Ok(0));
        assert_eq!(sc(113, &[bad, 0]), Err(EPERM));
        0
    });
    assert_eq!(st, 0);
    // the timeval of select: microseconds carry over, only the sum must not be negative
    for (s, us, want) in [(-1, 0, Err(EINVAL)), (0, -1, Err(EINVAL)), (-1, 1_000_000, Ok(0)), (0, 1001, Ok(0))] {
        let t = [s as i64, us as i64];
        assert_eq!(sc(23, &[0, 0, 0, 0, t.as_ptr() as usize]), want, "select {s} {us}");
    }
    // years that do not fit in microseconds: it waits for the pipe, not for a moment
    let st = child(|| {
        let mut fd = [0i32; 2];
        assert_eq!(sc(22, &[fd.as_mut_ptr() as usize]), Ok(0));
        let (r, w) = (fd[0] as usize, fd[1] as usize);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            sc(1, &[w, c"x".as_ptr() as usize, 1]).unwrap();
        });
        for s in [i64::MAX / 1_000_000 + 1, i64::MAX] {
            let (mut set, t) = (1u64 << r, [s, 0]);
            assert_eq!(sc(23, &[r + 1, &mut set as *mut u64 as usize, 0, 0, t.as_ptr() as usize]), Ok(1));
        }
        // a descriptor is 32 bits of the register
        assert_eq!(sc(16, &[r | 5 << 32, 0x5451]), Ok(0));
        assert_eq!(sc(72, &[r, 1]), Ok(1), "FIOCLEX");
        0
    });
    assert_eq!(st, 0);
    // pagemap: of two pages only the first was touched
    let two = sc(9, &[0, 8192, 3, 0x22, bad, 0]).unwrap() as usize;
    // SAFETY: just mapped, writable.
    unsafe { std::ptr::write_volatile(two as *mut u8, 1) };
    let map = open("/proc/self/pagemap", 0).unwrap();
    let mut pages = [0u8; 16];
    assert_eq!(map.read_at(&mut pages, two as u64 / 512).unwrap(), 16);
    assert_eq!((pages[7] >> 7, pages[15] >> 7), (1, 0), "pagemap");
    assert_eq!(map.read_at(&mut pages, 3).unwrap_err().raw_os_error(), Some(EINVAL));
    page_kinds(&map, two);
    map_files();
    // time: only looked at
    assert_eq!(sc(96, &[at, bad - 4095]), Err(EFAULT));
    assert_eq!(sc(164, &[at, 0]), Err(EPERM), "settimeofday");
    assert_eq!(sc(227, &[0, at]), Err(EPERM), "clock_settime");
    b[1] = 2_000_000;
    assert_eq!(sc(164, &[at, 0]), Err(EINVAL));
    b = [0; 32];
    assert!(sc(159, &[at]).is_ok(), "adjtimex");
    b[0] = 0x8000;
    assert_eq!(sc(159, &[at]), Err(EINVAL));
    b[0] = 1;
    assert_eq!(sc(159, &[at]), Err(EPERM));
    // capabilities a container does not have, and a pid nobody has
    assert_eq!(sc(170, &[at, 1]), Err(EPERM), "sethostname");
    assert_eq!(sc(171, &[at, 1]), Err(EPERM), "setdomainname");
    assert_eq!(sc(204, &[bad, 128, at]), Err(ESRCH), "sched_getaffinity(-1)");
    // timers
    assert_eq!(sc(224, &[bad, at]), Err(EINVAL), "timer_gettime(-1)");
    b = [0; 32];
    let t = sc(283, &[1, 0]).unwrap() as usize;
    assert_eq!(sc(286, &[t, 8, at, 0]), Err(EINVAL), "timerfd_settime flags");
    assert_eq!(sc(3, &[t]), Ok(0));
    // devices
    let null = c"/tmp/c/null".as_ptr() as usize;
    sc(87, &[null]).ok();
    assert_eq!(sc(133, &[null, 0o020666, 0x103]), Ok(0), "mknod");
    std::fs::write("/tmp/c/null", "gone").unwrap();
    assert_eq!(std::fs::read("/tmp/c/null").unwrap(), b"");
    // getrandom, prctl, arch_prctl
    assert_eq!(sc(318, &[at, 8, 8]), Err(EINVAL));
    assert_eq!(sc(318, &[at, 8, 6]), Err(EINVAL));
    assert_eq!(sc(157, &[39, 1, 0, 0, 0]), Err(EINVAL));
    assert_eq!(sc(157, &[47, 1, 99, 0, 0]), Err(EINVAL));
    assert_eq!(sc(157, &[35, 0, 0, 0, 0]), Err(EPERM)); // PR_SET_MM
    assert_eq!(sc(157, &[29, 1234, 0, 0, 0]), Ok(0));
    assert_eq!(sc(157, &[30, 0, 0, 0, 0]), Ok(1234));
    assert_eq!(sc(158, &[0x1011, 0]), Ok(1));
    // epoll instances in epoll instances: five are too many
    let mut last = sc(291, &[0]).unwrap() as usize;
    for k in 0..5 {
        let outer = sc(291, &[0]).unwrap() as usize;
        let r = sc(233, &[outer, 1, last, at]);
        assert_eq!(r, if k < 4 { Ok(0) } else { Err(ELOOP) }, "{k}");
        last = outer;
    }
    // pidfd_getfd of ourselves
    let f = File::open("/etc/passwd").unwrap();
    let me = sc(434, &[std::process::id() as usize, 0]).unwrap() as usize;
    assert_eq!(sc(438, &[me, 999, 0]), Err(EBADF));
    assert_eq!(sc(438, &[f.as_raw_fd() as usize, 0, 0]), Err(EBADF));
    let twin = sc(438, &[me, f.as_raw_fd() as usize, 0]).unwrap() as usize;
    assert_eq!(sc(72, &[twin, 1, 0]), Ok(1), "close-on-exec");
    // a copy of a queued message leaves it there
    let q = sc(68, &[0, 0o1600]).unwrap() as usize;
    b[0] = 3;
    b[1] = 0x41;
    assert_eq!(sc(69, &[q, at, 1, 0]), Ok(0));
    assert_eq!(sc(70, &[q, at, 1, 0, 0o40000]), Err(EINVAL));
    assert_eq!(sc(70, &[q, at, 1, 1, 0o44000]), Err(ENOMSG));
    assert_eq!(sc(70, &[q, at, 1, 0, 0o44000]), Ok(1));
    assert_eq!(sc(70, &[q, at, 1, 0, 0o4000]), Ok(1));
    assert_eq!(sc(71, &[q, 0, 0]), Ok(0));
    // a program started without arguments gets an empty name
    let st = child(|| {
        let argv = [0usize];
        let e = sc(59, &[c"/bin/true".as_ptr() as usize, argv.as_ptr() as usize, argv.as_ptr() as usize]);
        e.unwrap_err()
    });
    assert!(st == 0 || st == 127 << 8, "busybox needs a name, coreutils does not: {st}");
    let sum: u64 = b.iter().sum();
    std::hint::black_box(sum);
}

static CTL: AtomicU32 = AtomicU32::new(0);
static COUNT: AtomicU32 = AtomicU32::new(0);
static LAST_TID: AtomicI32 = AtomicI32::new(0);

/// Notes MXCSR and xmm7 as they come in, the thread, and that it ran.
extern "C" fn on_plain(_: i32) {
    let (mut csr, mut x) = (0u32, 0u64);
    // SAFETY: only reads the two registers.
    unsafe {
        std::arch::asm!("stmxcsr [{0}]", "movq {1}, xmm7", in(reg) &mut csr, out(reg) x);
    }
    CTL.store(csr | (x != 0) as u32, SeqCst);
    LAST_TID.store(sc(186, &[]).unwrap() as i32, SeqCst);
    COUNT.fetch_add(1, SeqCst);
}

fn handle(sig: i32, f: usize) {
    let a = SigAction { handler: f, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: a valid action.
    assert_eq!(unsafe { sigaction(sig, &a, null_mut()) }, 0);
}

fn block(sig: u32, on: bool) {
    let set = 1u64 << (sig - 1);
    assert_eq!(sc(14, &[!on as usize, &set as *const u64 as usize, 0, 8]), Ok(0));
}

/// Takes one of the signals in `set` within `ms`: its siginfo as words, or the errno.
fn take(sig: u32, ms: i64) -> Result<[i32; 32], i32> {
    let (set, mut info) = (1u64 << (sig - 1), [0i32; 32]);
    let t = [ms / 1000, ms % 1000 * 1_000_000];
    sc(128, &[&set as *const u64 as usize, info.as_mut_ptr() as usize, t.as_ptr() as usize, 8])?;
    Ok(info)
}

/// What signals carry, how many of them there are, and the registers they start with.
fn signals() {
    let me = std::process::id() as usize;
    handle(10, on_plain as extern "C" fn(i32) as usize);
    // the handler's FPU is clean, and the program's comes back
    let (round, mut back, mut x) = (0x7f80u32, 0u32, 0u64);
    // SAFETY: kill(getpid(), SIGUSR1) with registers set around it; all of them declared.
    unsafe {
        std::arch::asm!(
            "ldmxcsr [{0}]", "movq xmm7, {2}", "syscall", "stmxcsr [{1}]", "movq {2}, xmm7",
            "ldmxcsr [{3}]",
            in(reg) &round, in(reg) &mut back, inout(reg) 0x1234u64 => x, in(reg) &0x1f80u32,
            inout("rax") 62u64 => _, in("rdi") me, in("rsi") 10u64,
            out("rcx") _, out("r11") _, out("xmm7") _,
        );
    }
    assert_eq!((CTL.load(SeqCst), COUNT.swap(0, SeqCst)), (0x1f80, 1));
    assert_eq!((back, x), (round, 0x1234));
    // real-time signals queue with their values, others do not
    for sig in [40u32, 12] {
        block(sig, true);
        for v in 1..=3 {
            let mut i = [0i32; 32];
            (i[0], i[2], i[4], i[6]) = (sig as i32, -1, me as i32, v);
            assert_eq!(sc(129, &[me, sig as usize, i.as_ptr() as usize]), Ok(0));
        }
        let got: Vec<i32> = std::iter::from_fn(|| take(sig, 0).ok()).map(|i| i[6]).collect();
        assert_eq!(got, if sig == 40 { vec![1, 2, 3] } else { vec![1] });
        block(sig, false);
    }
    // a timer whose signal is not taken counts its overruns
    let timer = |clock: usize, sig: u32, tid: i32| {
        let (ev, mut id) = ([7i32, 0, sig as i32, if tid != 0 { 4 } else { 0 }, tid, 0, 0, 0], 0i32);
        let mut all = [0i32; 16];
        all[..8].copy_from_slice(&ev);
        let at = [all.as_ptr() as usize, &mut id as *mut i32 as usize];
        sc(222, &[clock, at[0], at[1]]).map(|_| id as usize)
    };
    let arm = |id: usize, first: i64, every: i64| {
        let t = [0, every * 1_000_000, 0, first * 1_000_000];
        assert_eq!(sc(223, &[id, 0, t.as_ptr() as usize, 0]), Ok(0));
    };
    block(41, true);
    let id = timer(1, 41, 0).unwrap();
    arm(id, 20, 20);
    std::thread::sleep(Duration::from_millis(210));
    let i = take(41, 1000).unwrap();
    assert!(i[5] >= 5 && i[6] == 7 && i[2] == -2, "overruns {} {}", i[5], i[6]);
    assert_eq!(sc(226, &[id]), Ok(0));
    take(41, 0).ok();
    block(41, false);
    assert_eq!(timer(4, 41, 0), Err(95), "no timers on CLOCK_MONOTONIC_RAW");
    // a timer on a thread's CPU time, for that thread: it stands while the thread sleeps
    COUNT.store(0, SeqCst);
    std::thread::spawn(move || {
        let tid = sc(186, &[]).unwrap() as i32;
        let id = timer(3, 10, tid).unwrap();
        arm(id, 60, 0);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(COUNT.load(SeqCst), 0, "a sleeping thread uses no CPU time");
        let t0 = Instant::now();
        while COUNT.load(SeqCst) == 0 && t0.elapsed() < Duration::from_secs(20) {
            std::hint::spin_loop();
        }
        assert_eq!((COUNT.load(SeqCst), LAST_TID.load(SeqCst)), (1, tid));
        assert_eq!(sc(226, &[id]), Ok(0));
    })
    .join()
    .unwrap();
    // a write that loses its reader half way: what it wrote, and SIGPIPE; then EPIPE
    let mut fds = [0i32; 2];
    assert_eq!(sc(293, &[fds.as_mut_ptr() as usize, 0]), Ok(0));
    handle(13, on_plain as extern "C" fn(i32) as usize);
    COUNT.store(0, SeqCst);
    let w = fds[1] as usize;
    let t = std::thread::spawn(move || {
        let b = vec![0u8; 131072];
        let first = sc(1, &[w, b.as_ptr() as usize, b.len()]);
        (first, sc(1, &[w, b.as_ptr() as usize, b.len()]))
    });
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(sc(3, &[fds[0] as usize]), Ok(0));
    assert_eq!(t.join().unwrap(), (Ok(65536), Err(32)));
    assert_eq!(COUNT.load(SeqCst), 2, "SIGPIPE");
    handle(13, 1); // SIG_IGN, as std has it
    assert_eq!(sc(3, &[w]), Ok(0));
    // F_SETSIG: the signal names the descriptor
    assert_eq!(sc(293, &[fds.as_mut_ptr() as usize, 0]), Ok(0));
    let r = fds[0] as usize;
    block(42, true);
    assert_eq!(sc(72, &[r, 8, 999_999]), Err(ESRCH));
    assert_eq!(sc(72, &[r, 8, me]), Ok(0));
    assert_eq!(sc(72, &[r, 10, 42]), Ok(0));
    assert_eq!(sc(72, &[r, 4, 0x2000]), Ok(0));
    assert_eq!(sc(1, &[fds[1] as usize, fds.as_ptr() as usize, 1]), Ok(1));
    let i = take(42, 2000).unwrap();
    assert_eq!((i[2], i[4], i[6]), (1, 0x41, r as i32));
    block(42, false);
    for fd in fds {
        assert_eq!(sc(3, &[fd as usize]), Ok(0));
    }
    // rt_sigpending with other sizes
    let mut set = [!0u64; 2];
    assert_eq!(sc(127, &[set.as_mut_ptr() as usize, 16]), Err(EINVAL));
    assert_eq!(sc(127, &[set.as_mut_ptr() as usize, 4]), Ok(0));
    assert_eq!(set[0] >> 32, 0xffff_ffff);
}

/// Ambient capabilities, securebits, memory policy, copies within a file, eventfd edges.
fn grants() {
    const BIND: usize = 10;
    let st = child(|| {
        let mut hdr = [0x2008_0522u32, 0];
        let mut d = [0u32; 6];
        let at = [hdr.as_mut_ptr() as usize, d.as_mut_ptr() as usize];
        assert_eq!(sc(125, &at), Ok(0));
        assert_eq!(sc(157, &[47, 2, BIND, 0, 0]), Err(EPERM), "not inheritable");
        d[2] |= 1 << BIND;
        assert_eq!(sc(126, &at), Ok(0));
        assert_eq!(sc(157, &[47, 2, BIND, 0, 0]), Ok(0));
        assert_eq!(sc(157, &[47, 1, BIND, 0, 0]), Ok(1));
        // becoming someone else drops it, unless the fixup is off
        assert_eq!(sc(157, &[28, 4, 0, 0, 0]), Ok(0));
        assert_eq!(sc(157, &[27, 0, 0, 0, 0]), Ok(4));
        assert_eq!(sc(117, &[1000, 1000, 1000]), Ok(0));
        assert_eq!(sc(157, &[47, 1, BIND, 0, 0]), Ok(1));
        let out = std::process::Command::new("/bin/grep")
            .args(["-E", "Cap(Eff|Prm|Amb)", "/proc/self/status"])
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.matches("0000000000000400").count(), 3, "{out}");
        0
    });
    assert_eq!(st, 0);
    // one memory node
    let (mut mode, mut nodes) = (9u32, 0u64);
    let at = [&mut mode as *mut u32 as usize, &mut nodes as *mut u64 as usize];
    assert_eq!(sc(239, &[at[0], 0, 0, 0, 0]), Ok(0));
    assert_eq!(mode, 0);
    assert_eq!(sc(238, &[99, at[1], 64]), Err(EINVAL));
    assert_eq!(sc(238, &[2, at[1], 64]), Err(EINVAL), "bind to no node");
    assert_eq!(sc(238, &[0, 0, 0]), Ok(0));
    // copy_file_range within one file
    std::fs::write("/tmp/c/copy", "0123456789").unwrap();
    let f = open("/tmp/c/copy", 2).unwrap();
    let fd = f.as_raw_fd() as usize;
    let copy = |from: i64, to: i64, n: usize| {
        let o = [from, to];
        sc(326, &[fd, &o[0] as *const i64 as usize, fd, &o[1] as *const i64 as usize, n, 0])
    };
    assert_eq!(copy(0, 5, 6), Err(EINVAL), "overlap");
    assert_eq!(copy(-1, 5, 1), Err(EOVERFLOW));
    assert_eq!(copy(0, 5, 5), Ok(5));
    assert_eq!(std::fs::read("/tmp/c/copy").unwrap(), b"0123401234");
    // a read of an eventfd is an edge for those who wait to write
    let (ep, ev) = (sc(291, &[0]).unwrap() as usize, sc(290, &[0, 0]).unwrap() as usize);
    let mut e = [0x8000_0004u32, 5, 0];
    let e = e.as_mut_ptr() as usize;
    assert_eq!(sc(233, &[ep, 1, ev, e]), Ok(0));
    let ready = || sc(232, &[ep, e, 1, 50]).unwrap();
    assert_eq!((ready(), ready()), (1, 0));
    let mut v = u64::MAX - 1;
    let v = &mut v as *mut u64 as usize;
    assert_eq!(sc(1, &[ev, v, 8]), Ok(8));
    assert_eq!(sc(0, &[ev, v, 8]), Ok(8));
    assert_eq!((ready(), ready()), (1, 0));
}

/// Capabilities that Docker's set lacks, or that are dropped here.
fn caps() {
    // timerfd_create(CLOCK_REALTIME_ALARM): no CAP_WAKE_ALARM in the default set
    assert_eq!(sc(283, &[8, 0]), Err(1));
    let st = child(|| {
        // capset: without CAP_NET_RAW (13) and CAP_SETFCAP (31)
        let (hdr, mut set) = ([0x2008_0522u32, 0], [0u32; 6]);
        let at = [hdr.as_ptr() as usize, set.as_mut_ptr() as usize];
        sc(125, &at).unwrap();
        set[0] &= !(1 << 13 | 1 << 31);
        set[1] &= !(1 << 13 | 1 << 31);
        sc(126, &[at[0], set.as_ptr() as usize]).unwrap();
        // socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
        assert_eq!(sc(41, &[2, 3, 1]), Err(1));
        std::fs::write("/tmp/fcap", b"x").unwrap();
        // setxattr of a file capability
        let value = [0x0200_0000u32, 0, 0, 0, 0];
        let (path, name) = (c"/tmp/fcap".as_ptr(), c"security.capability".as_ptr());
        let r = sc(188, &[path as usize, name as usize, value.as_ptr() as usize, 20, 0]);
        assert_eq!(r, Err(1));
        std::fs::remove_file("/tmp/fcap").unwrap();
        0
    });
    assert_eq!(st, 0, "{st:x}");
}

/// `conform profile`: what Docker's default seccomp profile answers (not for unconfined runs).
fn profile() {
    // uselib and sysfs are not in it
    assert_eq!((sc(134, &[0]), sc(139, &[3])), (Err(1), Err(1)));
    // unshare(CLONE_FS), clone(CLONE_NEWUTS) and clone3 take CAP_SYS_ADMIN
    assert_eq!(sc(272, &[0x200]), Err(1));
    assert_eq!(sc(56, &[0x0400_0011, 0, 0, 0, 0]), Err(1));
    assert_eq!(sc(435, &[0, 0]), Err(38));
    // get_mempolicy takes CAP_SYS_NICE; personality(), socket(AF_ALG)
    assert_eq!(sc(239, &[0, 0, 0, 0, 0]), Err(1));
    assert_eq!((sc(135, &[0x40000]), sc(135, &[0xffff_ffff])), (Err(1), Ok(0)));
    assert_eq!(sc(41, &[38, 5, 0]), Err(1));
    // socketpair(AF_INET) gets as far as the kernel (Docker 29.10.2; moby's next profile refuses it)
    let mut fds = [0i32; 2];
    assert_eq!(sc(53, &[2, 1, 0, fds.as_mut_ptr() as usize]), Err(95));
    // threads and forks go on, and a child is under it too
    std::thread::spawn(|| ()).join().unwrap();
    assert_eq!(child(|| (sc(139, &[3]) != Err(1)) as i32), 0);
}

/// Errors in the order that Linux finds them, and rare requests.
fn rare() {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    const ENOTSOCK: i32 = 88;
    const ENOTTY: i32 = 25;
    const EMPTY: usize = usize::MAX; // no address at all
    let p = |v: &mut [u64]| v.as_mut_ptr() as usize;
    // kcmp: descriptions, not files
    let me = std::process::id() as usize;
    let (f, g) = (open("/etc/passwd", 0).unwrap(), open("/etc/passwd", 0).unwrap());
    let d = f.try_clone().unwrap();
    let [f, g, d] = [&f, &g, &d].map(|f| f.as_raw_fd() as usize);
    let same = |a: usize, b: usize, ty: usize, x: usize, y: usize| sc(312, &[a, b, ty, x, y]);
    assert_eq!((same(me, me, 0, f, d), same(me, me, 0, f, f)), (Ok(0), Ok(0)));
    assert!(matches!(same(me, me, 0, f, g), Ok(1 | 2)));
    assert_eq!((same(me, me, 0, f, 999), same(me, me, 99, 0, 0)), (Err(EBADF), Err(EINVAL)));
    assert_eq!(same(me, 999_999, 0, f, f), Err(ESRCH));
    assert_eq!(same(me, me, 1, 0, 0), Ok(0));
    let st = child(|| {
        let c = std::process::id() as usize;
        assert_eq!(same(me, c, 0, f, d), Ok(0), "inherited");
        assert!(matches!(same(me, c, 0, f, g), Ok(1 | 2)));
        assert!((1..=4).all(|ty| matches!(same(me, c, ty, 0, 0), Ok(1 | 2))));
        0
    });
    assert_eq!(st, 0);
    // settimeofday looks at the time first
    for t in [[0, 1_000_000], [0, u64::MAX]] {
        assert_eq!(sc(164, &[t.as_ptr() as usize, 0]), Err(EINVAL));
    }
    // so it does with one that does not fit in nanoseconds
    assert_eq!(sc(164, &[[1u64 << 40, 0].as_ptr() as usize, 0]), Err(EINVAL));
    // setns: the descriptor before the right to do it
    assert_eq!((sc(308, &[999, 0]), sc(308, &[f, 0])), (Err(EBADF), Err(EINVAL)));
    let ns = open("/proc/self/ns/uts", 0).unwrap();
    let kind = |k| sc(308, &[ns.as_raw_fd() as usize, k]);
    assert_eq!([0, 0x400_0000, 0x2_0000].map(kind), [Err(EPERM), Err(EPERM), Err(EINVAL)]);
    let ns = open("/proc/self/ns/user", 0).unwrap();
    assert_eq!(sc(308, &[ns.as_raw_fd() as usize, 0]), Err(EINVAL), "our own user namespace");
    // clock_settime: the clock and the time come first as well
    for (clock, t) in [(1, [1, 0]), (0, [u64::MAX, 0]), (0, [0, 1_000_000_000])] {
        assert_eq!(sc(227, &[clock, t.as_ptr() as usize]), Err(EINVAL));
    }
    // /dev/random knows how much it knows, and takes no orders
    let r = open("/dev/urandom", 0).unwrap();
    let mut left = [0u64];
    assert_eq!(sc(16, &[r.as_raw_fd() as usize, 0x8004_5200, p(&mut left)]), Ok(0));
    let known = std::fs::read_to_string("/proc/sys/kernel/random/entropy_avail").unwrap();
    assert_eq!(left[0].to_string(), known.trim());
    assert_eq!(sc(16, &[r.as_raw_fd() as usize, 0x5204, 0]), Err(1));
    // fgetxattr: the descriptor before the name's space, which nobody knows here
    let path = open("/etc/passwd", 0o10000000).unwrap();
    let name = c"tkey".as_ptr() as usize;
    assert_eq!(sc(193, &[path.as_raw_fd() as usize, name, 0, 0]), Err(EBADF));
    assert_eq!(sc(193, &[f, name, 0, 0]), Err(95));
    // select reads the third set, too, and clears it
    let zero = [0u64; 2];
    let t = zero.as_ptr() as usize;
    assert_eq!(sc(23, &[4, 0, 0, EMPTY, t]), Err(EFAULT));
    assert_eq!(sc(23, &[64, 0, 0, p(&mut [1 << 60]), t]), Err(EBADF));
    let mut set = [1u64 << f];
    assert_eq!((sc(23, &[f + 1, 0, 0, p(&mut set), t]), set[0]), (Ok(0), 0));
    // struct termio, the old short form
    let mut b = [0u64; 8];
    let ptmx = open("/dev/ptmx", 2).unwrap();
    let tty = ptmx.as_raw_fd() as usize;
    let io = |fd: usize, req: usize, at: usize| sc(16, &[fd, req, at]);
    assert_eq!((io(tty, 0x5405, EMPTY), io(tty, 0x5406, EMPTY)), (Err(EFAULT), Err(EFAULT)));
    assert_eq!(io(f, 0x5405, p(&mut b)), Err(ENOTTY));
    let (mut long, mut after) = ([0u64; 8], [0u64; 8]);
    assert_eq!((io(tty, 0x5401, p(&mut long)), io(tty, 0x5405, p(&mut b))), (Ok(0), Ok(0)));
    let flags = |l: &[u64; 8]| [l[0] as u16, (l[0] >> 32) as u16, l[1] as u16, (l[1] >> 32) as u16];
    let short = [0, 16, 32, 48].map(|s| (b[0] >> s) as u16);
    assert_eq!(short, flags(&long));
    b[0] ^= 8 << 48; // ECHO
    assert_eq!((io(tty, 0x5406, p(&mut b)), io(tty, 0x5401, p(&mut after))), (Ok(0), Ok(0)));
    long[1] ^= 8 << 32;
    assert_eq!(after, long, "TCSETA");
    // sockets: SIOCATMARK, SIOCGIFFLAGS, and recvfrom, which names nobody for a stream
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let s = l.accept().unwrap().0;
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    let [sfd, ufd] = [s.as_raw_fd() as usize, u.as_raw_fd() as usize];
    b[0] = u64::MAX;
    assert_eq!((io(sfd, 0x8905, p(&mut b)), b[0] as u32), (Ok(0), 0));
    assert_eq!((io(sfd, 0x8905, EMPTY), io(ufd, 0x8905, p(&mut b))), (Err(EFAULT), Err(ENOTTY)));
    assert_eq!((io(ufd, 0x8913, 0), io(ufd, 0x8914, 0)), (Err(EFAULT), Err(EFAULT)));
    a.write_all(b"abcd").unwrap();
    let mut len = [16u64];
    assert_eq!(sc(45, &[sfd, p(&mut b), 2, 0, EMPTY, p(&mut len)]), Ok(2));
    assert_eq!(len[0] as u32, 0);
    assert_eq!(sc(45, &[f, 16, 2, 0, 0, 0]), Err(ENOTSOCK));
    // keys: not there at all, or usable, but not forbidden without a profile
    assert_ne!(sc(250, &[0, -3isize as usize, 0]), Err(EPERM));
    // remap_file_pages: the pages of a shared mapping in another order
    let file = open("/tmp/c/order", 0o1102).unwrap();
    for i in 0..4u8 {
        file.write_all_at(&[i + 1; 4096], i as u64 * 4096).unwrap();
    }
    let at = sc(9, &[0, 16384, 3, 1, file.as_raw_fd() as usize, 0]).unwrap() as usize;
    for i in 0..4 {
        assert_eq!(sc(216, &[at + i * 4096, 4096, 0, 3 - i, 0]), Ok(0));
    }
    // SAFETY: mapped above, four pages.
    let page = |i: usize| unsafe { std::ptr::read_volatile((at + i * 4096) as *const u8) };
    assert_eq!([0, 1, 2, 3].map(page), [4, 3, 2, 1]);
    // SAFETY: as before.
    unsafe { std::ptr::write_volatile((at + 4096) as *mut u8, 9) };
    let mut one = [0];
    file.read_exact_at(&mut one, 8192).unwrap();
    assert_eq!(one, [9]);
    assert_eq!(sc(216, &[at, 4096, 1, 0, 0]), Err(EINVAL));
    let private = sc(9, &[0, 4096, 3, 0x22, usize::MAX, 0]).unwrap() as usize;
    assert_eq!(sc(216, &[private, 4096, 0, 0, 0]), Err(EINVAL));
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("profile") {
        profile();
        println!("conform OK");
        return;
    }
    caps();
    std::fs::create_dir_all("/tmp/c/d").unwrap();
    let only = std::env::var("ONLY").unwrap_or_default();
    for (name, f) in [
        ("opens", opens as fn()),
        ("execs", execs),
        ("clones", clones),
        ("futexes", futexes),
        ("waits", waits),
        ("maps", maps),
        ("faults", faults),
        ("procfs", procfs),
        ("titles", titles),
        ("small", small),
        ("rare", rare),
        ("signals", signals),
        ("grants", grants),
    ] {
        if only.is_empty() || only == name {
            f();
            println!("{name}");
        }
    }
    println!("conform OK");
}
