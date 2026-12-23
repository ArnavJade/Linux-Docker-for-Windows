// Linux AIO with raw system calls. Run with
// `winlinux run --host-elf target/fixtures/aio alpine:3.20`.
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
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn syscall(nr: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
}

const EINTR: i64 = 4;
const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EINPROGRESS: i64 = 115;
const PREAD: u16 = 0;
const PWRITE: u16 = 1;
const FSYNC: u16 = 2;
const FDSYNC: u16 = 3;
const POLL: u16 = 5;
const NOOP: u16 = 6;
const PREADV: u16 = 7;
const PWRITEV: u16 = 8;

/// The result, or -errno.
fn sys(nr: i64, a: [i64; 6]) -> i64 {
    // SAFETY: every caller passes valid buffers for the call (bad ones only to see EFAULT).
    unsafe {
        let r = syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
        if r < 0 { -(*__errno_location() as i64) } else { r }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Iocb {
    data: u64,
    key: u32,
    rw_flags: u32,
    opcode: u16,
    prio: i16,
    fd: u32,
    buf: u64,
    nbytes: u64,
    offset: i64,
    reserved2: u64,
    flags: u32,
    resfd: u32,
}

fn iocb(opcode: u16, fd: i64, buf: *const u8, n: usize, offset: i64, data: u64) -> Iocb {
    Iocb {
        opcode,
        fd: fd as u32,
        buf: buf as u64,
        nbytes: n as u64,
        offset,
        data,
        ..Default::default()
    }
}

fn setup(nr: i64) -> u64 {
    let mut ctx = 0u64;
    assert_eq!(sys(206, [nr, &mut ctx as *mut u64 as i64, 0, 0, 0, 0]), 0);
    ctx
}
fn destroy(ctx: u64) -> i64 {
    sys(207, [ctx as i64, 0, 0, 0, 0, 0])
}
fn submit(ctx: u64, list: &[&Iocb]) -> i64 {
    let p: Vec<*const Iocb> = list.iter().map(|c| *c as *const Iocb).collect();
    sys(209, [ctx as i64, p.len() as i64, p.as_ptr() as i64, 0, 0, 0])
}
/// (data, obj, res) of the events, waiting at most `ms` for `min` of them.
fn events(ctx: u64, min: i64, max: usize, ms: i64) -> Result<Vec<(u64, u64, i64)>, i64> {
    let mut out = vec![[0u64; 4]; max];
    let ts = [ms / 1000, ms % 1000 * 1_000_000];
    let p = out.as_mut_ptr() as i64;
    let n = sys(208, [ctx as i64, min, max as i64, p, ts.as_ptr() as i64, 0]);
    if n < 0 {
        return Err(n);
    }
    Ok(out[..n as usize].iter().map(|e| (e[0], e[1], e[2] as i64)).collect())
}
/// Submits one operation and returns its result.
fn run(ctx: u64, c: &Iocb) -> i64 {
    assert_eq!(submit(ctx, &[c]), 1);
    let e = events(ctx, 1, 4, 10_000).unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].0, e[0].1), (c.data, c as *const Iocb as u64));
    e[0].2
}
fn ring(ctx: u64, at: u64) -> u32 {
    // SAFETY: the header of the context's ring, which is mapped while the context lives.
    unsafe { std::ptr::read_volatile((ctx + at * 4) as *const u32) }
}

fn child(f: impl FnOnce()) -> i32 {
    // SAFETY: single-threaded; the child only runs `f`.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            f();
            _exit(0);
        }
        pid
    }
}
fn join(pid: i32) {
    let mut st = 0;
    // SAFETY: plain call.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 0, "child {pid}");
}
fn sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}
fn pipe() -> (i64, i64) {
    let mut f = [0i32; 2];
    assert_eq!(sys(22, [f.as_mut_ptr() as i64, 0, 0, 0, 0, 0]), 0);
    (f[0] as i64, f[1] as i64)
}
fn open(path: &str, flags: i64) -> i64 {
    let p = format!("{path}\0");
    let fd = sys(2, [p.as_ptr() as i64, flags, 0o600, 0, 0, 0]);
    assert!(fd >= 0, "open {fd}");
    fd
}

fn contexts() {
    let mut ctx = 0u64;
    let c = &mut ctx as *mut u64 as i64;
    assert_eq!(sys(206, [1, 0, 0, 0, 0, 0]), -EFAULT);
    assert_eq!(sys(206, [0, c, 0, 0, 0, 0]), -EINVAL);
    assert_eq!(sys(206, [-1, c, 0, 0, 0, 0]), -EINVAL);
    assert_eq!(sys(206, [70_000, c, 0, 0, 0, 0]), -EAGAIN);
    ctx = 1;
    assert_eq!(sys(206, [1, &mut ctx as *mut u64 as i64, 0, 0, 0, 0]), -EINVAL);
    assert_eq!(destroy(u64::MAX), -EINVAL);
    assert_eq!(destroy(0), -EINVAL);
    let ctx = setup(1);
    // what libaio looks at
    assert_eq!((ring(ctx, 4), ring(ctx, 6), ring(ctx, 7)), (0xa10a10a1, 0, 32));
    assert!(ring(ctx, 1) > 1);
    let other = setup(64);
    assert_ne!(other, ctx);
    assert_eq!(destroy(other), 0);
    assert_eq!(destroy(other), -EINVAL);
    assert_eq!(events(other, 0, 1, 0), Err(-EINVAL));
    assert_eq!(destroy(ctx), 0);
}

fn files(path: &str) {
    let ctx = setup(8);
    let fd = open(path, 0o102); // O_CREAT | O_RDWR
    assert_eq!(run(ctx, &iocb(PWRITE, fd, b"hello world".as_ptr(), 11, 0, 1)), 11);
    let iov = [[b"AB".as_ptr() as u64, 2], [b"CDE".as_ptr() as u64, 3]];
    assert_eq!(run(ctx, &iocb(PWRITEV, fd, iov.as_ptr().cast(), 2, 6, 2)), 5);
    assert_eq!(run(ctx, &iocb(FSYNC, fd, std::ptr::null(), 0, 0, 3)), 0);
    assert_eq!(run(ctx, &iocb(FDSYNC, fd, std::ptr::null(), 0, 0, 4)), 0);
    let mut buf = [0u8; 32];
    assert_eq!(run(ctx, &iocb(PREAD, fd, buf.as_mut_ptr(), 32, 0, 5)), 11);
    assert_eq!(&buf[..11], b"hello ABCDE");
    let (mut a, mut b) = ([0u8; 3], [0u8; 4]);
    let iov = [[a.as_mut_ptr() as u64, 3], [b.as_mut_ptr() as u64, 4]];
    assert_eq!(run(ctx, &iocb(PREADV, fd, iov.as_ptr().cast(), 2, 2, 6)), 7);
    assert_eq!((&a, &b), (b"llo", b" ABC"));
    assert_eq!(run(ctx, &iocb(PREAD, fd, buf.as_mut_ptr(), 0, 0, 7)), 0);
    assert_eq!(run(ctx, &iocb(PREAD, fd, buf.as_mut_ptr(), 8, 100, 8)), 0);
    assert_eq!(run(ctx, &iocb(PREAD, fd, 8 as *const u8, 8, 0, 9)), -EFAULT);

    // what io_submit itself refuses
    let good = iocb(PREAD, fd, buf.as_mut_ptr(), 1, 0, 10);
    let ro = open(path, 0);
    let wo = open(path, 1);
    for (c, errno) in [
        (iocb(PREAD, -1, buf.as_mut_ptr(), 1, 0, 0), EBADF),
        (iocb(PWRITE, ro, buf.as_mut_ptr(), 1, 0, 0), EBADF),
        (iocb(PREAD, wo, buf.as_mut_ptr(), 1, 0, 0), EBADF),
        (iocb(NOOP, fd, buf.as_mut_ptr(), 0, 0, 0), EINVAL),
        (iocb(99, fd, buf.as_mut_ptr(), 0, 0, 0), EINVAL),
        (iocb(PREAD, fd, buf.as_mut_ptr(), 1, -1, 0), EINVAL),
        (iocb(FSYNC, fd, buf.as_mut_ptr(), 1, 0, 0), EINVAL),
        (Iocb { reserved2: 1, ..good }, EINVAL),
    ] {
        assert_eq!(submit(ctx, &[&c]), -errno, "opcode {} fd {}", c.opcode, c.fd);
    }
    assert_eq!(submit(0, &[&good]), -EINVAL);
    assert_eq!(sys(209, [ctx as i64, -1, 0, 0, 0, 0]), -EINVAL);
    assert_eq!(sys(209, [ctx as i64, 0, 0, 0, 0, 0]), 0);
    assert_eq!(sys(209, [ctx as i64, 1, -1, 0, 0, 0]), -EFAULT);
    let null = [0u64];
    assert_eq!(sys(209, [ctx as i64, 1, null.as_ptr() as i64, 0, 0, 0]), -EFAULT);
    // the good ones before a bad one count
    let bad = iocb(PREAD, -1, buf.as_mut_ptr(), 1, 0, 0);
    assert_eq!(submit(ctx, &[&good, &bad]), 1);

    // getevents
    assert_eq!(events(ctx, 2, 1, 0), Err(-EINVAL));
    assert_eq!(events(ctx, -1, 1, 0), Err(-EINVAL));
    assert_eq!(events(0, 0, 1, 0), Err(-EINVAL));
    let e = [ctx as i64, 1, 1, 0, 0, 0];
    assert_eq!(sys(208, e), -EFAULT);
    assert_eq!(events(ctx, 1, 4, 10_000).unwrap(), [(10, &good as *const Iocb as u64, 1)]);
    assert_eq!(events(ctx, 0, 4, 10_000), Ok(vec![]));
    let t = Instant::now();
    assert_eq!(events(ctx, 1, 4, 60), Ok(vec![]));
    assert!(t.elapsed() >= Duration::from_millis(55), "{:?}", t.elapsed());

    // events taken from the ring without a call, as libaio does
    assert_eq!(submit(ctx, &[&good, &good]), 2);
    let (head, tail, nr) = (ring(ctx, 2), ring(ctx, 3), ring(ctx, 1));
    assert_eq!((tail + nr - head) % nr, 2);
    // SAFETY: event `head` of the ring; `head` is the reader's to move.
    unsafe {
        let ev = *((ctx + 32 + head as u64 * 32) as *const [u64; 4]);
        assert_eq!((ev[0], ev[2]), (10, 1));
        std::ptr::write_volatile((ctx + 8) as *mut u32, (head + 1) % nr);
    }
    assert_eq!(events(ctx, 0, 4, 0).unwrap().len(), 1);

    // an eventfd counts the completions
    let efd = sys(290, [0, 0, 0, 0, 0, 0]);
    let mut c = good;
    (c.flags, c.resfd) = (1, efd as u32);
    assert_eq!(submit(ctx, &[&c, &c]), 2);
    let mut n = 0u64;
    assert_eq!(sys(0, [efd, &mut n as *mut u64 as i64, 8, 0, 0, 0]), 8);
    assert_eq!(n, 2);
    assert_eq!(events(ctx, 2, 4, 10_000).unwrap().len(), 2);
    c.resfd = fd as u32;
    assert_eq!(submit(ctx, &[&c]), -EINVAL);

    // a full ring refuses more until events are taken
    let mut sent = 0;
    let refused = loop {
        let r = submit(ctx, &[&good]);
        if r != 1 {
            break r;
        }
        sent += 1;
        assert!(sent < ring(ctx, 1), "never full");
    };
    assert_eq!(refused, -EAGAIN);
    let mut got = 0;
    while got < sent {
        got += events(ctx, 1, 64, 10_000).unwrap().len() as u32;
    }
    assert_eq!(run(ctx, &good), 1);

    // the child of a fork has no contexts
    let id = ctx;
    join(child(|| assert_eq!(events(id, 0, 1, 0), Err(-EINVAL))));
    assert_eq!(destroy(ctx), 0);
    for f in [fd, ro, wo, efd] {
        assert_eq!(sys(3, [f, 0, 0, 0, 0, 0]), 0);
    }
}

fn polls() {
    let ctx = setup(8);
    let (r, w) = pipe();
    let c = iocb(POLL, r, 1 as *const u8, 0, 0, 21); // POLLIN
    assert_eq!(submit(ctx, &[&c]), 1);
    assert_eq!(events(ctx, 1, 4, 30), Ok(vec![]));
    let kid = child(|| {
        sleep(30);
        assert_eq!(sys(1, [w, b"x".as_ptr() as i64, 1, 0, 0, 0]), 1);
    });
    let e = events(ctx, 1, 4, 10_000).unwrap();
    // Linux gives the whole wake-up mask here (POLLIN | POLLRDNORM), not just what was asked
    assert_eq!((e[0].0, e[0].2 & 1), (21, 1));
    join(kid);
    // ready at once
    assert_eq!(run(ctx, &c), 1);
    let mut b = [0u8; 1];
    assert_eq!(sys(0, [r, b.as_mut_ptr() as i64, 1, 0, 0, 0]), 1);

    // the eventfd tells of a poll that ends later
    let efd = sys(290, [0, 0, 0, 0, 0, 0]);
    let mut c2 = c;
    (c2.flags, c2.resfd, c2.data) = (1, efd as u32, 22);
    assert_eq!(submit(ctx, &[&c2]), 1);
    let kid = child(|| {
        sleep(30);
        assert_eq!(sys(1, [w, b"y".as_ptr() as i64, 1, 0, 0, 0]), 1);
    });
    let mut n = 0u64;
    assert_eq!(sys(0, [efd, &mut n as *mut u64 as i64, 8, 0, 0, 0]), 8);
    assert_eq!(n, 1);
    let e = events(ctx, 0, 4, 0).unwrap();
    assert_eq!((e.len(), e[0].0, e[0].1, e[0].2 & 1), (1, 22, &c2 as *const Iocb as u64, 1));
    join(kid);
    assert_eq!(sys(0, [r, b.as_mut_ptr() as i64, 1, 0, 0, 0]), 1);

    // cancel
    let at = &c as *const Iocb as i64;
    let mut out = [0u64; 4];
    let out = out.as_mut_ptr() as i64;
    assert_eq!(sys(210, [0, 0, 0, 0, 0, 0]), -EFAULT);
    assert_eq!(sys(210, [ctx as i64, at, out, 0, 0, 0]), -EINVAL);
    assert_eq!(submit(ctx, &[&c]), 1);
    assert_eq!(sys(210, [ctx as i64, at, out, 0, 0, 0]), -EINPROGRESS);
    assert_eq!(events(ctx, 1, 4, 10_000).unwrap(), [(21, at as u64, 0)]);
    assert_eq!(sys(210, [ctx as i64, at, out, 0, 0, 0]), -EINVAL);

    // destroy with a poll still waiting
    assert_eq!(submit(ctx, &[&c]), 1);
    assert_eq!(destroy(ctx), 0);
    assert_eq!(sys(3, [r, 0, 0, 0, 0, 0]), 0);
    assert_eq!(sys(3, [w, 0, 0, 0, 0, 0]), 0);
    assert_eq!(sys(3, [efd, 0, 0, 0, 0, 0]), 0);
}

/// Threads that fill a small ring at once: every accepted operation must have its event.
fn crowd(path: &str) {
    let ctx = setup(1);
    let fd = open(path, 0);
    for round in 0..50 {
        let sent: usize = std::thread::scope(|s| {
            let fill = || {
                let mut buf = [0u8; 8];
                let c = iocb(PREAD, fd, buf.as_mut_ptr(), 8, 0, 31);
                let mut n = 0;
                while n < 4096 && submit(ctx, &[&c]) == 1 {
                    n += 1;
                }
                n
            };
            let all: Vec<_> = (0..4).map(|_| s.spawn(fill)).collect();
            all.into_iter().map(|t| t.join().unwrap()).sum()
        });
        let mut got = 0;
        loop {
            let e = events(ctx, 0, 64, 0).unwrap().len();
            got += e;
            if e == 0 {
                break;
            }
        }
        assert_eq!(got, sent, "round {round}");
    }
    assert_eq!(destroy(ctx), 0);
    assert_eq!(sys(3, [fd, 0, 0, 0, 0, 0]), 0);
}

/// io_destroy returns only when an operation still running in io_submit has ended: its
/// event must not arrive in memory that has been given away since.
fn destroy_waits() {
    let ctx = setup(1);
    let (r, w) = pipe();
    let written = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut buf = [0u8; 1];
            let c = iocb(PREAD, r, buf.as_mut_ptr(), 1, 0, 41);
            assert_eq!(submit(ctx, &[&c]), 1);
            assert_eq!(buf, *b"z");
        });
        sleep(200);
        s.spawn(|| {
            sleep(100);
            written.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(sys(1, [w, b"z".as_ptr() as i64, 1, 0, 0, 0]), 1);
        });
        assert_eq!(destroy(ctx), 0);
        assert!(written.load(std::sync::atomic::Ordering::SeqCst), "did not wait");
        reader.join().unwrap();
    });
    assert_eq!(sys(3, [r, 0, 0, 0, 0, 0]), 0);
    assert_eq!(sys(3, [w, 0, 0, 0, 0, 0]), 0);
}

/// io_destroy ends the waits in io_getevents with EINVAL.
fn destroy_wakes() {
    for _ in 0..20 {
        let ctx = setup(1);
        std::thread::scope(|s| {
            let waiter = s.spawn(|| events(ctx, 1, 1, 100_000));
            sleep(10);
            assert_eq!(destroy(ctx), 0);
            assert_eq!(waiter.join().unwrap().err(), Some(-EINVAL));
        });
    }
}

extern "C" fn on_alarm(_: i32) {}

fn signals() {
    let ctx = setup(4);
    let a = SigAction {
        handler: on_alarm as extern "C" fn(i32) as usize,
        mask: [0; 16],
        flags: 0x1000_0000, // SA_RESTART: io_getevents is not restarted
        restorer: 0,
    };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(14, &a, std::ptr::null_mut()) }, 0);
    let alarm = || {
        let t = [0i64, 0, 0, 30_000];
        assert_eq!(sys(38, [0, t.as_ptr() as i64, 0, 0, 0, 0]), 0);
    };
    alarm();
    assert_eq!(events(ctx, 1, 4, 10_000), Err(-EINTR));

    // io_pgetevents: the signal stays blocked while it waits
    let mask = 1u64 << 13;
    let sigset = [&mask as *const u64 as u64, 8];
    let mut out = [0u64; 4];
    let ts = [0i64, 100_000_000];
    let pget = |set: i64| {
        sys(333, [ctx as i64, 1, 1, out.as_ptr() as i64, ts.as_ptr() as i64, set])
    };
    let t = Instant::now();
    alarm();
    assert_eq!(pget(sigset.as_ptr() as i64), 0);
    assert!(t.elapsed() >= Duration::from_millis(90), "{:?}", t.elapsed());
    assert_eq!(pget(8), -EFAULT);
    let bad = [8u64, 8];
    assert_eq!(pget(bad.as_ptr() as i64), -EFAULT);
    assert_eq!(sys(333, [ctx as i64, 1, 1, out.as_mut_ptr() as i64, 8, 0]), -EFAULT);
    assert_eq!(destroy(ctx), 0);
}

fn main() {
    let path = format!("/tmp/aio-fixture-{}", std::process::id());
    contexts();
    files(&path);
    crowd(&path);
    destroy_waits();
    destroy_wakes();
    polls();
    signals();
    join(child(|| {
        files(&path);
        polls();
    }));
    std::fs::remove_file(&path).unwrap();
    println!("aio OK");
}
