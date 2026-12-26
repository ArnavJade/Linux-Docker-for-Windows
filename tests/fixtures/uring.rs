// io_uring with raw system calls, as iggy and TigerBeetle use it. Run with
// `winlinux run --security-opt seccomp=unconfined --host-elf target/fixtures/uring alpine:3.20`.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU32, Ordering::*};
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

const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const EPIPE: i32 = 32;
const ETIME: i32 = 62;
const EOPNOTSUPP: i32 = 95;
const ECONNREFUSED: i32 = 111;
const ECANCELED: i32 = 125;

const NOP: u8 = 0;
const READV: u8 = 1;
const WRITEV: u8 = 2;
const FSYNC: u8 = 3;
const POLL_ADD: u8 = 6;
const SENDMSG: u8 = 9;
const RECVMSG: u8 = 10;
const TIMEOUT: u8 = 11;
const ACCEPT: u8 = 13;
const CANCEL: u8 = 14;
const CONNECT: u8 = 16;
const OPENAT: u8 = 18;
const CLOSE: u8 = 19;
const STATX: u8 = 21;
const READ: u8 = 22;
const WRITE: u8 = 23;
const SEND: u8 = 26;
const RECV: u8 = 27;
const RENAMEAT: u8 = 35;
const UNLINKAT: u8 = 36;
const MKDIRAT: u8 = 37;
const LINKAT: u8 = 39;

const CQSIZE: u32 = 8;
const CLAMP: u32 = 0x10;
const SUBMIT_ALL: u32 = 0x80;
const COOP: u32 = 0x100;
const TASKRUN_FLAG: u32 = 0x200;
const SINGLE_ISSUER: u32 = 0x1000;
const DEFER: u32 = 0x2000;
const NO_SQARRAY: u32 = 0x10000;

const GETEVENTS: u32 = 1;
const EXT_ARG: u32 = 8;
const ASYNC: u8 = 0x10; // of an entry
const MORE: u32 = 2; // of a completion
const HERE: i64 = -100; // AT_FDCWD
const NOWHERE: u64 = u64::MAX; // the file's own position

/// The result, or -errno.
fn sys(nr: i64, a: [i64; 6]) -> i32 {
    // SAFETY: every caller passes valid buffers for the call (bad ones only to see EFAULT).
    unsafe {
        let r = syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
        if r < 0 { -*__errno_location() } else { r as i32 }
    }
}
fn close(fd: i64) -> i32 {
    sys(3, [fd, 0, 0, 0, 0, 0])
}
fn plain(nr: i64, fd: i64, buf: &[u8]) -> i32 {
    sys(nr, [fd, buf.as_ptr() as i64, buf.len() as i64, 0, 0, 0])
}

/// struct io_uring_sqe
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Sqe {
    op: u8,
    flags: u8,
    prio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    op_flags: u32,
    data: u64,
    rest: [u64; 3],
}

fn sqe(op: u8, fd: i64, addr: *const u8, len: usize, off: u64) -> Sqe {
    Sqe { op, fd: fd as i32, addr: addr as u64, len: len as u32, off, ..Default::default() }
}
impl Sqe {
    fn op_flags(self, op_flags: u32) -> Sqe {
        Sqe { op_flags, ..self }
    }
    fn flags(self, flags: u8) -> Sqe {
        Sqe { flags, ..self }
    }
    fn data(self, data: u64) -> Sqe {
        Sqe { data, ..self }
    }
}

/// struct io_uring_params: sq_entries, cq_entries, flags, .., features at 5, resv 7 to 9,
/// sq_off at 10 (head tail mask entries flags dropped array), cq_off at 20 (head tail mask
/// entries overflow cqes flags).
type Params = [u32; 30];

fn setup(entries: u32, p: &mut Params) -> i32 {
    sys(425, [entries as i64, p.as_mut_ptr() as i64, 0, 0, 0, 0])
}
fn refused(entries: u32, flags: u32, cq: u32) -> i32 {
    let mut p = [0; 30];
    (p[1], p[2]) = (cq, flags);
    setup(entries, &mut p)
}

struct Ring {
    fd: i64,
    p: Params,
    ring: u64,
    len: usize,
    sqes: u64,
}

impl Ring {
    fn new(entries: u32, flags: u32) -> Ring {
        Ring::with_cq(entries, flags, 0)
    }
    fn with_cq(entries: u32, flags: u32, cq: u32) -> Ring {
        let mut p = [0; 30];
        (p[1], p[2]) = (cq, flags);
        let fd = setup(entries, &mut p) as i64;
        assert!(fd > 2, "io_uring_setup {fd}");
        // one mapping has both rings (IORING_FEAT_SINGLE_MMAP)
        let len = ((p[10 + 6] + p[0] * 4).max(p[20 + 5] + p[1] * 16)) as usize;
        let (ring, sqes) = (map(fd, len, 0), map(fd, p[0] as usize * 64, 0x1000_0000));
        assert!(ring > 0 && sqes > 0, "mmap {ring} {sqes}");
        Ring { fd, p, ring: ring as u64, len, sqes: sqes as u64 }
    }
    fn at(&self, off: u32) -> &AtomicU32 {
        // SAFETY: inside the mapping of the rings.
        unsafe { &*((self.ring + off as u64) as *const AtomicU32) }
    }
    fn sq(&self, i: usize) -> &AtomicU32 {
        self.at(self.p[10 + i])
    }
    fn cq(&self, i: usize) -> &AtomicU32 {
        self.at(self.p[20 + i])
    }
    fn push(&self, e: Sqe) {
        let tail = self.sq(1).load(Relaxed);
        let i = tail & (self.p[0] - 1);
        assert!(tail.wrapping_sub(self.sq(0).load(Acquire)) < self.p[0], "queue full");
        // SAFETY: slot `i` of the mapped entries is ours until the tail moves.
        unsafe { ((self.sqes + i as u64 * 64) as *mut Sqe).write_volatile(e) };
        if self.p[2] & NO_SQARRAY == 0 {
            self.at(self.p[10 + 6] + i * 4).store(i, Relaxed);
        }
        self.sq(1).store(tail.wrapping_add(1), Release);
    }
    fn enter(&self, submit: u32, min: u32, flags: u32) -> i32 {
        sys(426, [self.fd, submit as i64, min as i64, flags as i64, 0, 8])
    }
    /// Waits for `min` completions, at most `ms`, by IORING_ENTER_EXT_ARG.
    fn within(&self, submit: u32, min: u32, ms: u64) -> i32 {
        let ts = [ms / 1000, ms % 1000 * 1_000_000];
        let arg = [0u64, 0, ts.as_ptr() as u64];
        let flags = (GETEVENTS | EXT_ARG) as i64;
        sys(426, [self.fd, submit as i64, min as i64, flags, arg.as_ptr() as i64, 24])
    }
    /// The next completion without a call: user_data, result, flags. Whether a socket has
    /// more (IORING_CQE_F_SOCK_NONEMPTY, 4) is a hint only.
    fn pop(&self) -> Option<(u64, i32, u32)> {
        let head = self.cq(0).load(Relaxed);
        if head == self.cq(1).load(Acquire) {
            return None;
        }
        let at = self.ring + self.p[25] as u64 + (head & (self.p[1] - 1)) as u64 * 16;
        // SAFETY: a completion that the kernel has published.
        let c = unsafe { (at as *const [u32; 4]).read_volatile() };
        self.cq(0).store(head.wrapping_add(1), Release);
        Some((c[0] as u64 | (c[1] as u64) << 32, c[2] as i32, c[3] & !4))
    }
    /// Waits for the next completion.
    #[track_caller]
    fn next(&self) -> (u64, i32, u32) {
        if self.pop_ready() {
            return self.pop().unwrap();
        }
        assert_eq!(self.within(0, 1, 10_000), 0);
        self.pop().expect("a completion")
    }
    fn pop_ready(&self) -> bool {
        self.cq(0).load(Relaxed) != self.cq(1).load(Acquire)
    }
    #[track_caller]
    fn start(&self, e: Sqe) {
        self.push(e);
        assert_eq!(self.enter(1, 0, 0), 1);
    }
    /// Carries out one operation.
    #[track_caller]
    fn run(&self, e: Sqe) -> i32 {
        self.start(e.data(0x1234_5678_9abc));
        let c = self.next();
        assert_eq!((c.0, c.2), (0x1234_5678_9abc, 0));
        c.1
    }
    /// The entry was started and has not completed after a while.
    #[track_caller]
    fn waits(&self, e: Sqe) {
        self.push(e);
        assert_eq!(self.within(1, 1, 30), 1); // the number of entries, not ETIME
        assert_eq!(self.pop(), None);
    }
    #[track_caller]
    fn cancel(&self, data: u64, flags: u32) -> i32 {
        self.start(sqe(CANCEL, -1, data as *const u8, 0, 0).op_flags(flags).data(999));
        self.next_of(999)
    }
    /// The result with this user_data; it must be among the next two.
    #[track_caller]
    fn next_of(&self, data: u64) -> i32 {
        let c = self.next();
        if c.0 == data {
            return c.1;
        }
        let d = self.next();
        assert_eq!(d.0, data, "{c:?} {d:?}");
        // the other one again, for who asks for it next
        let head = self.cq(0).load(Relaxed).wrapping_sub(1);
        let at = self.ring + self.p[25] as u64 + (head & (self.p[1] - 1)) as u64 * 16;
        // SAFETY: a slot that we have read and not given back for good.
        unsafe {
            (at as *mut [u32; 4]).write_volatile([c.0 as u32, (c.0 >> 32) as u32, c.1 as u32, c.2])
        };
        self.cq(0).store(head, Release);
        d.1
    }
    fn unmap(&self) {
        assert_eq!(sys(11, [self.ring as i64, self.len as i64, 0, 0, 0, 0]), 0);
        assert_eq!(sys(11, [self.sqes as i64, self.p[0] as i64 * 64, 0, 0, 0, 0]), 0);
    }
}

fn map(fd: i64, len: usize, off: i64) -> i64 {
    // SAFETY: a new mapping. Not `sys`: the address has more than 32 bits.
    unsafe {
        let r = syscall(9, 0i64, len as i64, 3i64, 0x8001i64, fd, off); // MAP_SHARED | MAP_POPULATE
        if r < 0 { -(*__errno_location() as i64) } else { r }
    }
}

fn child(f: impl FnOnce()) -> i32 {
    // SAFETY: no other thread runs here; the child only runs `f`.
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
fn pipe(flags: i64) -> (i64, i64) {
    let mut f = [0i32; 2];
    assert_eq!(sys(293, [f.as_mut_ptr() as i64, flags, 0, 0, 0, 0]), 0);
    (f[0] as i64, f[1] as i64)
}
fn eventfd() -> i64 {
    sys(290, [0, 0, 0, 0, 0, 0]) as i64
}
fn fd(s: &impl AsRawFd) -> i64 {
    s.as_raw_fd() as i64
}

fn setups() {
    assert_eq!(refused(0, 0, 0), -EINVAL);
    assert_eq!(sys(425, [8, 8, 0, 0, 0, 0]), -EFAULT);
    assert_eq!(refused(8, 1 << 30, 0), -EINVAL);
    assert_eq!(refused(8, CQSIZE, 0), -EINVAL);
    assert_eq!(refused(8, CQSIZE, 4), -EINVAL); // smaller than the submission queue
    assert_eq!(refused(8, TASKRUN_FLAG, 0), -EINVAL); // only with COOP or DEFER
    assert_eq!(refused(8, DEFER, 0), -EINVAL); // only with SINGLE_ISSUER
    assert_eq!(refused(40_000, 0, 0), -EINVAL);
    let mut p = [0; 30];
    p[7] = 1; // reserved
    assert_eq!(setup(8, &mut p), -EINVAL);

    let r = Ring::new(5, 0);
    assert_eq!((r.p[0], r.p[1]), (8, 16));
    assert_eq!(r.p[5] & 0x103, 0x103); // SINGLE_MMAP, NODROP, EXT_ARG
    assert_eq!([0, 1, 2, 3, 4, 5].map(|i| r.sq(i).load(Relaxed)), [0, 0, 7, 8, 0, 0]);
    assert_eq!([0, 1, 2, 3, 4].map(|i| r.cq(i).load(Relaxed)), [0, 0, 15, 16, 0]);
    assert_eq!(sys(72, [r.fd, 1, 0, 0, 0, 0]), 1); // F_GETFD: always close-on-exec
    let name = std::fs::read_link(format!("/proc/self/fd/{}", r.fd)).unwrap();
    assert_eq!(name.to_str(), Some("anon_inode:[io_uring]"));
    let b = [0u8; 8];
    assert_eq!(plain(0, r.fd, &b), -EINVAL);
    assert_eq!(plain(1, r.fd, &b), -EINVAL);
    // the completion ring by its own offset is the same memory
    let cq = map(r.fd, r.len, 0x800_0000);
    assert!(cq > 0, "{cq}");
    assert_eq!(r.run(sqe(NOP, -1, std::ptr::null(), 0, 0)), 0);
    // SAFETY: the mapping made above.
    assert_eq!(unsafe { ((cq as u64 + r.p[21] as u64) as *const u32).read_volatile() }, 1);
    assert_eq!(map(r.fd, 4096, 0x3000_0000), -ENOMEM as i64);
    r.unmap();
    assert_eq!(close(r.fd), 0);

    let r = Ring::with_cq(5, CQSIZE, 20);
    assert_eq!((r.p[0], r.p[1]), (8, 32));
    let r = Ring::new(40_000, CLAMP);
    assert_eq!((r.p[0], r.p[1]), (32768, 65536));
}

fn registers() {
    let r = Ring::new(2, 0);
    let mut b = [0u8; 16 + 256 * 8]; // struct io_uring_probe
    let probe = |b: &mut [u8], op: i64, n: i64| sys(427, [r.fd, op, b.as_mut_ptr() as i64, n, 0, 0]);
    assert_eq!(probe(&mut b, 8, 256), 0);
    assert_eq!(b[1], b[0] + 1);
    for op in [
        NOP, READV, WRITEV, FSYNC, POLL_ADD, SENDMSG, RECVMSG, TIMEOUT, ACCEPT, CANCEL, CONNECT, OPENAT, CLOSE,
        STATX, READ, WRITE, SEND, RECV, RENAMEAT, UNLINKAT, MKDIRAT, LINKAT,
    ] {
        let e = &b[16 + op as usize * 8..];
        assert_eq!((e[0], e[2] & 1), (op, 1), "operation {op}");
    }
    assert_eq!(probe(&mut b, 8, 256), -EINVAL); // must be zero before
    assert_eq!(probe(&mut [0; 16], 8, 300), -EINVAL);
    assert_eq!(probe(&mut [0; 16], 1000, 1), -EINVAL);
    let e = eventfd();
    assert_eq!(sys(427, [e, 8, 0, 0, 0, 0]), -EOPNOTSUPP);
    assert_eq!(sys(427, [9999, 8, 0, 0, 0, 0]), -EBADF);
}

fn batches() {
    let nop = |d| sqe(NOP, -1, std::ptr::null(), 0, 0).data(d);
    let r = Ring::new(8, 0);
    assert_eq!(r.enter(0, 0, 0), 0);
    assert_eq!(r.enter(5, 0, 0), 0); // nothing there
    (1..=5).for_each(|d| r.push(nop(d)));
    assert_eq!(r.enter(3, 0, 0), 3);
    assert_eq!(r.enter(100, 0, 0), 2);
    assert_eq!(r.sq(0).load(Acquire), 5);
    for d in 1..=5 {
        assert_eq!(r.pop(), Some((d, 0, 0)));
    }
    assert_eq!(r.pop(), None);
    // a bad entry ends the batch and is counted
    let bad = [
        Sqe { op: 250, ..nop(2) },
        Sqe { flags: 0x80, ..nop(2) },
        sqe(READ, 0, std::ptr::null(), 0, 0).data(2).op_flags(0x4000_0000),
        sqe(ACCEPT, 0, std::ptr::null(), 1, 0).data(2),
    ];
    for (i, b) in bad.into_iter().enumerate() {
        [nop(1), b, nop(3)].map(|e| r.push(e));
        let n = r.enter(3, 0, 0);
        let got = [r.pop(), r.pop(), r.pop()].map(|c| c.map(|c| (c.0, c.1)));
        // flags of a read are looked at when it is carried out
        let (want, res) = if i == 2 { (3, -EOPNOTSUPP) } else { (2, -EINVAL) };
        assert_eq!((n, got[0], got[1]), (want, Some((1, 0)), Some((2, res))), "{i}");
        if n == 2 {
            assert_eq!(got[2], None);
            assert_eq!(r.enter(1, 0, 0), 1);
            assert_eq!(r.pop(), Some((3, 0, 0)));
        }
    }
    let r = Ring::new(8, SUBMIT_ALL);
    [nop(1), Sqe { op: 250, ..nop(2) }, nop(3)].map(|e| r.push(e));
    assert_eq!(r.enter(3, 3, GETEVENTS), 3);
    assert_eq!([r.pop(), r.pop(), r.pop()], [Some((1, 0, 0)), Some((2, -EINVAL, 0)), Some((3, 0, 0))]);

    // arguments of enter
    assert_eq!(r.enter(0, 0, 1 << 30), -EINVAL);
    let ts = [0u64, 0];
    let arg = [0u64, 0, ts.as_ptr() as u64];
    let flags = (GETEVENTS | EXT_ARG) as i64;
    assert_eq!(sys(426, [r.fd, 0, 1, flags, arg.as_ptr() as i64, 8]), -EINVAL);
    assert_eq!(sys(426, [r.fd, 0, 1, flags, 8, 24]), -EFAULT);
    let e = eventfd();
    assert_eq!(sys(426, [e, 0, 0, 0, 0, 0]), -EOPNOTSUPP);
    assert_eq!(sys(426, [-1, 0, 0, 0, 0, 0]), -EBADF);

    let r = Ring::new(4, NO_SQARRAY | SINGLE_ISSUER | DEFER | TASKRUN_FLAG);
    (0..9).for_each(|_| assert_eq!(r.run(nop(0)), 0));
    let fd = r.fd;
    let other = std::thread::spawn(move || sys(426, [fd, 1, 0, 0, 0, 0])).join().unwrap();
    assert_eq!(other, -EEXIST); // only the thread that made it
}

fn files(dir: &str) {
    let r = Ring::new(8, COOP | TASKRUN_FLAG);
    let name = |n: &str| format!("{dir}/{n}\0");
    let (d, a, b, c) = (name("ur"), name("ur/a"), name("ur/b"), name("ur/c"));
    let at = |op, p: &str, len: usize, off: u64| sqe(op, HERE, p.as_ptr(), len, off);
    assert_eq!(r.run(at(MKDIRAT, &d, 0o755, 0)), 0);
    assert_eq!(r.run(at(MKDIRAT, &d, 0o755, 0)), -EEXIST);
    assert_eq!(r.run(at(OPENAT, &a, 0, 0)), -ENOENT);
    assert_eq!(r.run(at(OPENAT, "\0", 0, 0)), -ENOENT);
    let f = r.run(at(OPENAT, &a, 0o600, 0).op_flags(0o2000102)) as i64; // O_CLOEXEC O_CREAT O_RDWR
    assert!(f > 2, "{f}");

    assert_eq!(r.run(sqe(WRITE, f, b"hello world".as_ptr(), 11, 0)), 11);
    let iov = [[b"AB".as_ptr() as u64, 2], [b"CDE".as_ptr() as u64, 3]];
    assert_eq!(r.run(sqe(WRITEV, f, iov.as_ptr().cast(), 2, 6).flags(ASYNC)), 5);
    assert_eq!(r.run(sqe(FSYNC, f, std::ptr::null(), 0, 0).flags(ASYNC)), 0);
    assert_eq!(r.run(sqe(FSYNC, f, std::ptr::null(), 0, 0).op_flags(1)), 0);
    let mut buf = [0u8; 32];
    let p = buf.as_mut_ptr();
    assert_eq!(r.run(sqe(READ, f, p, 32, 0)), 11);
    assert_eq!(&buf[..11], b"hello ABCDE");
    // offset -1: the file's position, which moves
    assert_eq!(r.run(sqe(READ, f, p, 6, NOWHERE)), 6);
    assert_eq!(r.run(sqe(READ, f, p, 32, NOWHERE)), 5);
    assert_eq!(&buf[..5], b"ABCDE");
    assert_eq!(r.run(sqe(READ, f, p, 32, NOWHERE)), 0);
    assert_eq!(r.run(sqe(WRITE, f, b"!".as_ptr(), 1, NOWHERE)), 1);
    let half = [[p as u64, 1], [p as u64 + 1, 2]];
    assert_eq!(r.run(sqe(READV, f, half.as_ptr().cast(), 2, 9)), 3);
    assert_eq!(&buf[..3], b"DE!");
    assert_eq!(r.run(sqe(READ, f, p, 32, 1000)), 0);
    assert_eq!(r.run(sqe(READ, f, 8 as *const u8, 4, 0)), -EFAULT);
    assert_eq!(r.run(sqe(READV, f, 8 as *const u8, 1, 0)), -EFAULT);
    assert_eq!(r.run(sqe(READ, 9999, p, 4, 0)), -EBADF);
    assert_eq!(r.run(sqe(READ, -1, p, 4, 0)), -EBADF);

    let mut st = [0u8; 256];
    let s = st.as_mut_ptr() as u64;
    assert_eq!(r.run(at(STATX, &a, 0x7ff, s)), 0);
    assert_eq!(u64::from_le_bytes(st[40..48].try_into().unwrap()), 12);
    let empty = sqe(STATX, f, "\0".as_ptr(), 0x7ff, s).op_flags(0x1000); // AT_EMPTY_PATH
    assert_eq!(r.run(empty), 0);
    assert_eq!(r.run(at(STATX, &b, 0x7ff, s)), -ENOENT);

    let two = |op, from: &str, to: &str| at(op, from, HERE as usize, to.as_ptr() as u64);
    assert_eq!(r.run(two(LINKAT, &a, &b)), 0);
    assert_eq!(r.run(two(LINKAT, &a, &b)), -EEXIST);
    assert_eq!(r.run(two(RENAMEAT, &a, &c)), 0);
    assert_eq!(r.run(two(RENAMEAT, &a, &c)), -ENOENT);
    assert_eq!(r.run(two(RENAMEAT, &c, &b).op_flags(1)), -EEXIST); // RENAME_NOREPLACE
    assert_eq!(r.run(at(UNLINKAT, &b, 0, 0)), 0);
    assert_eq!(r.run(at(UNLINKAT, &b, 0, 0)), -ENOENT);
    assert_eq!(r.run(at(UNLINKAT, &c, 0, 0)), 0);
    assert_eq!(r.run(at(UNLINKAT, &d, 0, 0).op_flags(0x200)), 0); // AT_REMOVEDIR
    assert_eq!(r.run(sqe(CLOSE, f, std::ptr::null(), 0, 0)), 0);
    assert_eq!(r.run(sqe(CLOSE, f, std::ptr::null(), 0, 0)), -EBADF);

    // reads that follow each other in one batch
    let all = format!("{dir}/ur2");
    std::fs::write(&all, [b'x'; 5000]).unwrap();
    let file = std::fs::File::open(&all).unwrap();
    let mut parts = vec![[0u8; 1000]; 6];
    for (i, b) in parts.iter_mut().enumerate() {
        r.push(sqe(READ, fd(&file), b.as_mut_ptr(), 1000, i as u64 * 1000).data(i as u64));
    }
    assert_eq!(r.enter(6, 6, GETEVENTS), 6);
    let mut got: Vec<_> = (0..6).map(|_| r.pop().unwrap()).collect();
    got.sort();
    assert_eq!(got.iter().map(|c| c.1).collect::<Vec<_>>(), [1000, 1000, 1000, 1000, 1000, 0]);
    assert_eq!(parts[4], [b'x'; 1000]);
    std::fs::remove_file(all).unwrap();
}

fn waiting() {
    let r = Ring::new(8, 0);
    let mut buf = [0u8; 64];
    let p = buf.as_mut_ptr();
    // a socket
    let (a, mut b) = UnixStream::pair().unwrap();
    let recv = sqe(RECV, fd(&a), p, 64, 0);
    r.waits(recv.data(1));
    b.write_all(b"abc").unwrap();
    assert_eq!(r.next(), (1, 3, 0));
    assert_eq!(&buf[..3], b"abc");
    b.write_all(b"defg").unwrap();
    assert_eq!(r.run(recv), 4); // there already
    assert_eq!(r.run(recv.op_flags(0x40)), -EAGAIN); // MSG_DONTWAIT
    // O_NONBLOCK does not hinder a request from waiting
    a.set_nonblocking(true).unwrap();
    r.waits(recv.data(2));
    b.write_all(b"h").unwrap();
    assert_eq!(r.next(), (2, 1, 0));
    // two at once: Linux serves the later one first, which nobody should rely on
    let mut more = [0u8; 2];
    r.waits(sqe(RECV, fd(&a), p, 2, 0).data(3));
    r.waits(sqe(RECV, fd(&a), more.as_mut_ptr(), 2, 0).data(4));
    b.write_all(b"wxyz").unwrap();
    let mut got = [r.next(), r.next()];
    got.sort();
    assert_eq!(got, [(3, 2, 0), (4, 2, 0)]);
    let mut got = [[buf[0], buf[1]], more];
    got.sort();
    assert_eq!(got, [*b"wx", *b"yz"]);
    r.waits(recv.data(5));
    drop(b);
    assert_eq!(r.next(), (5, 0, 0));
    assert_eq!(r.run(sqe(SEND, fd(&a), b"x".as_ptr(), 1, 0)), -EPIPE);

    // pipes
    let (rd, wr) = pipe(0);
    r.waits(sqe(READ, rd, p, 64, 0).data(6));
    assert_eq!(plain(1, wr, b"pipe"), 4);
    assert_eq!(r.next(), (6, 4, 0));
    let full = vec![7u8; 65536];
    assert_eq!(plain(1, wr, &full), 65536);
    r.waits(sqe(WRITE, wr, b"!".as_ptr(), 1, 0).data(7));
    let mut out = vec![0u8; 65536];
    assert_eq!(plain(0, rd, &mut out), 65536);
    assert_eq!(r.next(), (7, 1, 0));
    assert_eq!(plain(0, rd, &mut out), 1);
    let (nrd, nwr) = pipe(0o4000);
    r.waits(sqe(READ, nrd, p, 64, 0).data(8));
    close(nwr);
    assert_eq!(r.next(), (8, 0, 0));

    // an eventfd
    let e = eventfd();
    r.waits(sqe(READ, e, p, 8, 0).data(9));
    assert_eq!(plain(1, e, &5u64.to_le_bytes()), 8);
    assert_eq!(r.next(), (9, 8, 0));
    assert_eq!(&buf[..8], &5u64.to_le_bytes());

    // a request holds its file: close() of the descriptor does not end it
    let (a, mut b) = UnixStream::pair().unwrap();
    r.waits(sqe(RECV, fd(&a), p, 64, 0).data(10));
    drop(a);
    b.write_all(b"still").unwrap();
    assert_eq!(r.next(), (10, 5, 0));
}

fn network() {
    let r = Ring::new(8, COOP | TASKRUN_FLAG);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = l.local_addr().unwrap();
    let mut from = [0u8; 16];
    let mut n = 16u32;
    let accept = sqe(ACCEPT, fd(&l), from.as_mut_ptr(), 0, &mut n as *mut u32 as u64);
    let accept = accept.op_flags(0o2000000); // SOCK_CLOEXEC
    r.waits(accept.data(1));
    let mut c = TcpStream::connect(to).unwrap();
    let (d, s, _) = r.next();
    assert!(d == 1 && s > 2, "accept {d} {s}");
    let me = c.local_addr().unwrap();
    assert_eq!((n, u16::from_be_bytes([from[2], from[3]])), (16, me.port()));
    assert_eq!(sys(72, [s as i64, 1, 0, 0, 0, 0]), 1);
    // SAFETY: the new descriptor is ours.
    let mut s = unsafe { TcpStream::from_raw_fd(s) };

    // struct msghdr: name, namelen, iov, iovlen, control, controllen, flags
    let parts = [[b"one ".as_ptr() as u64, 4], [b"two".as_ptr() as u64, 3]];
    let msg = [0u64, 0, parts.as_ptr() as u64, 2, 0, 0, 0];
    let mut buf = [0u8; 32];
    let iov = [[buf.as_mut_ptr() as u64, 32]];
    let mut into = [0u64, 0, iov.as_ptr() as u64, 1, 0, 0, u64::MAX];
    let recvmsg = sqe(RECVMSG, fd(&c), into.as_mut_ptr().cast(), 1, 0);
    r.waits(recvmsg.data(2));
    r.start(sqe(SENDMSG, fd(&s), msg.as_ptr().cast(), 1, 0).data(3));
    let mut two = [r.next(), r.next()];
    two.sort();
    assert_eq!(two, [(2, 7, 0), (3, 7, 0)]);
    assert_eq!((&buf[..7], into[6] as u32), (&b"one two"[..], 0));
    r.waits(sqe(READ, fd(&s), buf.as_mut_ptr(), 32, 0).data(4));
    assert_eq!(r.run_beside(sqe(SEND, fd(&c), b"back".as_ptr(), 4, 0), (4, 4, 0)), 4);
    r.waits(sqe(RECV, fd(&s), buf.as_mut_ptr(), 32, 0).data(5));
    c.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(r.next(), (5, 0, 0));
    s.write_all(b"end").unwrap();
    assert_eq!(c.read(&mut buf).unwrap(), 3);
    drop((s, c));

    // connect
    let mut addr = [0u8; 16]; // struct sockaddr_in
    addr[0] = 2;
    addr[2..4].copy_from_slice(&to.port().to_be_bytes());
    addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let new = || sys(41, [2, 1, 0, 0, 0, 0]) as i64;
    let c = new();
    assert_eq!(r.run(sqe(CONNECT, c, addr.as_ptr(), 0, 16)), 0);
    let s = r.run(sqe(ACCEPT, fd(&l), std::ptr::null(), 0, 0)) as i64; // one is there
    assert!(s > 2, "{s}");
    assert_eq!(plain(1, c, b"x"), 1);
    assert_eq!(r.run(sqe(RECV, s, buf.as_mut_ptr(), 32, 0)), 1);
    drop(l);
    let c = new();
    assert_eq!(r.run(sqe(CONNECT, c, addr.as_ptr(), 0, 16)), -ECONNREFUSED);
}

impl Ring {
    /// Carries out one operation, which lets another complete as `other`.
    #[track_caller]
    fn run_beside(&self, e: Sqe, other: (u64, i32, u32)) -> i32 {
        self.start(e.data(1000));
        let r = self.next_of(1000);
        assert_eq!(self.next(), other);
        r
    }
}

fn polls() {
    let r = Ring::new(8, 0);
    let e = eventfd();
    let one = 1u64.to_le_bytes();
    let mut b = [0u8; 8];
    let poll = |events: u32, multi: usize| sqe(POLL_ADD, e, std::ptr::null(), multi, 0).op_flags(events);
    assert_eq!(r.run(poll(4, 0)), 4); // POLLOUT
    r.waits(poll(1, 0).data(1));
    assert_eq!(plain(1, e, &one), 8);
    assert_eq!(r.next(), (1, 1, 0));
    assert_eq!(r.run(poll(1, 0)), 1);
    assert_eq!(plain(0, e, &mut b), 8);
    // many times: each write completes it once more
    r.waits(poll(1, 1).data(2));
    for _ in 0..3 {
        assert_eq!(plain(1, e, &one), 8);
        assert_eq!(r.next(), (2, 1, MORE));
        assert_eq!(r.within(0, 1, 20), -ETIME); // once
        assert_eq!(plain(0, e, &mut b), 8);
    }
    assert_eq!(plain(1, e, &one), 8);
    assert_eq!(r.next(), (2, 1, MORE));
    assert_eq!(plain(1, e, &one), 8); // still readable
    assert_eq!(r.next(), (2, 1, MORE));
    assert_eq!(r.cancel(2, 0), 0);
    assert_eq!(r.next(), (2, -ECANCELED, 0));
    assert_eq!(plain(1, e, &one), 8);
    assert_eq!(r.within(0, 1, 20), -ETIME);
    // ready when it starts
    r.start(poll(1, 1).data(3));
    assert_eq!(r.next(), (3, 1, MORE));
    assert_eq!(r.cancel(3, 0), 0);
    assert_eq!(r.next(), (3, -ECANCELED, 0));
    // the end of a pipe: POLLHUP comes without being asked for
    let (rd, wr) = pipe(0);
    r.waits(sqe(POLL_ADD, rd, std::ptr::null(), 0, 0).op_flags(1).data(4));
    close(wr);
    assert_eq!(r.next(), (4, 0x10, 0));
}

fn cancels() {
    let r = Ring::new(8, 0);
    let mut buf = [0u8; 8];
    let (a, mut b) = UnixStream::pair().unwrap();
    let (c, _d) = UnixStream::pair().unwrap();
    let recv = |s: &UnixStream, d| sqe(RECV, fd(s), buf.as_ptr(), 8, 0).data(d);
    assert_eq!(r.cancel(1, 0), -ENOENT);
    r.waits(recv(&a, 1));
    assert_eq!(r.cancel(1, 0), 0);
    assert_eq!(r.next(), (1, -ECANCELED, 0));
    assert_eq!(r.cancel(1, 0), -ENOENT);
    // all with the same user_data, then all of one descriptor, then all
    r.waits(recv(&a, 2));
    r.waits(recv(&c, 2));
    r.push(sqe(CANCEL, -1, 2 as *const u8, 0, 0).op_flags(1).data(9));
    assert_eq!(r.enter(1, 3, GETEVENTS), 1);
    let mut got = [r.next(), r.next(), r.next()];
    got.sort();
    assert_eq!(got, [(2, -ECANCELED, 0), (2, -ECANCELED, 0), (9, 2, 0)]);
    r.waits(recv(&a, 3));
    r.waits(recv(&c, 4));
    r.push(sqe(CANCEL, fd(&c), std::ptr::null(), 0, 0).op_flags(2).data(9));
    assert_eq!(r.enter(1, 2, GETEVENTS), 1);
    let mut got = [r.next(), r.next()];
    got.sort();
    assert_eq!(got, [(4, -ECANCELED, 0), (9, 0, 0)]);
    r.push(sqe(CANCEL, -1, std::ptr::null(), 0, 0).op_flags(4).data(9));
    assert_eq!(r.enter(1, 2, GETEVENTS), 1);
    let mut got = [r.next(), r.next()];
    got.sort();
    assert_eq!((got[0], got[1].0), ((3, -ECANCELED, 0), 9));
    // what was cancelled took nothing
    b.write_all(b"kept").unwrap();
    assert_eq!(r.run(recv(&a, 0)), 4);
}

fn timeouts() {
    let r = Ring::new(8, 0);
    let nop = sqe(NOP, -1, std::ptr::null(), 0, 0);
    let t = Instant::now();
    assert_eq!(r.within(0, 1, 50), -ETIME);
    let ts = [0u64, 50_000_000];
    let wait = |ts: &[u64; 2], n| sqe(TIMEOUT, -1, ts.as_ptr().cast(), 1, n);
    assert_eq!(r.run(wait(&ts, 0)), -ETIME);
    assert!((100..5000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
    // ends early by the number of completions
    let long = [100u64, 0];
    r.start(wait(&long, 1).data(1));
    assert_eq!(r.run_beside(nop, (1, 0, 0)), 0);
    r.start(wait(&long, 0).data(2));
    assert_eq!(r.cancel(2, 0), 0);
    assert_eq!(r.next(), (2, -ECANCELED, 0));
    let past = [1u64, 0];
    assert_eq!(r.run(wait(&past, 0).op_flags(1)), -ETIME); // IORING_TIMEOUT_ABS
    r.push(sqe(TIMEOUT, -1, ts.as_ptr().cast(), 2, 0));
    assert_eq!(r.enter(1, 1, GETEVENTS), 1);
    assert_eq!(r.pop(), Some((0, -EINVAL, 0)));
}

static HIT: AtomicU32 = AtomicU32::new(0);
extern "C" fn on_alarm(_: i32) {
    HIT.fetch_add(1, SeqCst);
}

fn signals() {
    let r = Ring::new(8, 0);
    let act = SigAction { handler: on_alarm as usize, mask: [0; 16], flags: 0x1000_0000, restorer: 0 };
    // SAFETY: a handler that only counts, with SA_RESTART.
    assert_eq!(unsafe { sigaction(14, &act, std::ptr::null_mut()) }, 0);
    let alarm = || {
        let t = [0i64, 0, 0, 50_000];
        assert_eq!(sys(38, [0, t.as_ptr() as i64, 0, 0, 0, 0]), 0);
    };
    alarm();
    assert_eq!(r.enter(0, 1, GETEVENTS), -EINTR);
    assert_eq!(HIT.load(SeqCst), 1);
    alarm();
    assert_eq!(r.within(0, 1, 5000), -EINTR);
    assert_eq!(HIT.load(SeqCst), 2);
    // blocked by the call's own mask
    alarm();
    let (mask, ts) = (1u64 << 13, [0u64, 150_000_000]);
    let arg = [&mask as *const u64 as u64, 8, ts.as_ptr() as u64];
    let flags = (GETEVENTS | EXT_ARG) as i64;
    assert_eq!(sys(426, [r.fd, 0, 1, flags, arg.as_ptr() as i64, 24]), -ETIME);
    assert_eq!(HIT.load(SeqCst), 3);
}

fn full() {
    let r = Ring::with_cq(4, CQSIZE, 4);
    for d in 0..6 {
        r.start(sqe(NOP, -1, std::ptr::null(), 0, 0).data(d));
    }
    // the ones without room are kept
    assert_eq!((r.cq(1).load(Acquire), r.sq(4).load(Acquire) & 2, r.cq(4).load(Acquire)), (4, 2, 0));
    for d in 0..4 {
        assert_eq!(r.pop(), Some((d, 0, 0)));
    }
    assert_eq!(r.pop(), None);
    assert_eq!(r.enter(0, 0, GETEVENTS), 0);
    assert_eq!(r.sq(4).load(Acquire) & 2, 0);
    assert_eq!([r.pop(), r.pop(), r.pop()], [Some((4, 0, 0)), Some((5, 0, 0)), None]);
}

/// The descriptor itself can be polled.
fn pollable() {
    let r = Ring::new(8, 0);
    let mut buf = [0u8; 8];
    let ready = |ms: i64| {
        let mut p = [r.fd as u32, 1]; // struct pollfd, POLLIN
        let n = sys(7, [p.as_mut_ptr() as i64, 1, ms, 0, 0, 0]);
        (n, p[1] >> 16)
    };
    assert_eq!(ready(0), (0, 0));
    let ep = sys(291, [0; 6]) as i64;
    let mut ev = [1u32, 77, 0]; // struct epoll_event, EPOLLIN
    assert_eq!(sys(233, [ep, 1, r.fd, ev.as_mut_ptr() as i64, 0, 0]), 0);
    let mut epoll = |ms| sys(232, [ep, ev.as_mut_ptr() as i64, 1, ms, 0, 0]);
    assert_eq!(epoll(0), 0);
    let (a, mut b) = UnixStream::pair().unwrap();
    for d in 0..2 {
        r.waits(sqe(RECV, fd(&a), buf.as_mut_ptr(), 8, 0).data(d));
        std::thread::scope(|s| {
            s.spawn(|| {
                sleep(50);
                b.write_all(b"x").unwrap();
            });
            if d == 0 {
                assert_eq!(ready(10_000), (1, 1));
            } else {
                // Linux carries the request on in this thread, which may end the wait first
                let n = epoll(10_000);
                assert!(n == 1 || n == -EINTR && epoll(10_000) == 1, "{n}");
            }
        });
        assert_eq!(r.next(), (d, 1, 0));
        assert_eq!(ready(0), (0, 0));
    }
    // one thread waits in enter, another submits what completes
    std::thread::scope(|s| {
        s.spawn(|| {
            sleep(50);
            r.start(sqe(NOP, -1, std::ptr::null(), 0, 0).data(5));
        });
        assert_eq!(r.enter(0, 1, GETEVENTS), 0);
    });
    assert_eq!(r.pop(), Some((5, 0, 0)));
}

/// close() of the ring ends what is under way.
fn closing() {
    let mut buf = [0u8; 8];
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let e = eventfd();
    let r = Ring::new(8, 0);
    r.waits(sqe(RECV, fd(&a), buf.as_mut_ptr(), 8, 0).data(1));
    r.waits(sqe(POLL_ADD, e, std::ptr::null(), 1, 0).op_flags(1).data(2));
    r.unmap();
    assert_eq!(close(r.fd), 0);
    sleep(100);
    b.write_all(b"later").unwrap();
    sleep(20);
    assert_eq!(buf, [0; 8]);
    a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(a.read(&mut buf).unwrap(), 5);
}

fn forks() {
    let r = Ring::new(8, 0);
    let mut buf = [0u8; 8];
    let (a, mut b) = UnixStream::pair().unwrap();
    let nop = sqe(NOP, -1, std::ptr::null(), 0, 0);
    r.waits(sqe(RECV, fd(&a), buf.as_mut_ptr(), 8, 0).data(1));
    // the rings are shared memory; the child may use them too
    join(child(|| {
        assert_eq!(r.enter(0, 0, 0), 0);
        r.start(nop.data(2));
    }));
    assert_eq!(r.next(), (2, 0, 0));
    assert_eq!(r.pop(), None);
    b.write_all(b"parent").unwrap();
    assert_eq!(r.next(), (1, 6, 0));
    assert_eq!(&buf[..6], b"parent");
    assert_eq!(r.run(nop), 0);
}

fn main() {
    forks(); // before there are threads
    setups();
    registers();
    batches();
    files("/tmp");
    files("/q");
    waiting();
    network();
    polls();
    cancels();
    timeouts();
    signals();
    full();
    pollable();
    closing();
    println!("uring OK");
}
