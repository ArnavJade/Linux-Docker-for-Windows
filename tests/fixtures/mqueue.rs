// POSIX message queues with raw system calls (the names have no slash there). Run with
// `winlinux run --host-elf target/fixtures/mqueue alpine:3.20`.
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering::SeqCst};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    fn execv(path: *const u8, argv: *const *const u8) -> i32;
    fn __errno_location() -> *mut i32;
}

const RDONLY: i64 = 0;
const WRONLY: i64 = 1;
const RDWR: i64 = 2;
const CREAT: i64 = 0o100;
const EXCL: i64 = 0o200;
const NONBLOCK: i64 = 0o4000;
const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EINTR: i64 = 4;
const EBADF: i64 = 9;
const ENODEV: i64 = 19;
const EAGAIN: i64 = 11;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const EBUSY: i64 = 16;
const EEXIST: i64 = 17;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const ENAMETOOLONG: i64 = 36;
const ENOTSOCK: i64 = 88;
const EMSGSIZE: i64 = 90;
const ETIMEDOUT: i64 = 110;
const SIGUSR1: i32 = 10;
const SIGUSR2: i32 = 12;
const SIGALRM: i32 = 14;
const SA_SIGINFO: i32 = 4;
const SA_RESTART: i32 = 0x1000_0000;
const SIGEV_SIGNAL: u32 = 0;
const SIGEV_NONE: u32 = 1;
const SIGEV_THREAD: u32 = 2;

/// The result, or -errno.
fn sys(nr: i64, a: [i64; 5]) -> i64 {
    // SAFETY: every caller passes valid buffers for the call (bad ones only to see EFAULT).
    unsafe {
        let r = syscall(nr, a[0], a[1], a[2], a[3], a[4]);
        if r < 0 { -(*__errno_location() as i64) } else { r }
    }
}

struct Attr {
    flags: i64,
    maxmsg: i64,
    msgsize: i64,
    cur: i64,
}

fn open(name: &str, flags: i64, mode: i64, attr: Option<(i64, i64)>) -> i64 {
    let n = format!("{name}\0");
    let a = attr.map(|(m, s)| [0, m, s, 0, 0, 0, 0, 0i64]);
    let a = a.as_ref().map_or(0, |a| a.as_ptr() as i64);
    sys(240, [n.as_ptr() as i64, flags, mode, a, 0])
}
fn unlink(name: &str) -> i64 {
    let n = format!("{name}\0");
    sys(241, [n.as_ptr() as i64, 0, 0, 0, 0])
}
/// CLOCK_REALTIME `ms` from now.
fn at(ms: u64) -> [i64; 2] {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_millis(ms);
    [t.as_secs() as i64, t.subsec_nanos() as i64]
}
fn send_t(fd: i64, m: &[u8], prio: i64, timeout: Option<[i64; 2]>) -> i64 {
    let t = timeout.as_ref().map_or(0, |t| t.as_ptr() as i64);
    sys(242, [fd, m.as_ptr() as i64, m.len() as i64, prio, t])
}
fn send(fd: i64, m: &[u8], prio: i64) -> i64 {
    send_t(fd, m, prio, None)
}
fn recv_t(fd: i64, len: usize, timeout: Option<[i64; 2]>) -> Result<(u32, Vec<u8>), i64> {
    let mut m = vec![0u8; len];
    let mut prio = 0u32;
    let t = timeout.as_ref().map_or(0, |t| t.as_ptr() as i64);
    let p = &mut prio as *mut u32 as i64;
    let n = sys(243, [fd, m.as_mut_ptr() as i64, len as i64, p, t]);
    if n < 0 {
        return Err(n);
    }
    m.truncate(n as usize);
    Ok((prio, m))
}
fn recv(fd: i64) -> Result<(u32, Vec<u8>), i64> {
    recv_t(fd, 8192, None)
}
fn getattr(fd: i64) -> Attr {
    let mut a = [0i64; 8];
    assert_eq!(sys(245, [fd, 0, a.as_mut_ptr() as i64, 0, 0]), 0);
    Attr { flags: a[0], maxmsg: a[1], msgsize: a[2], cur: a[3] }
}
fn setflags(fd: i64, flags: i64) -> i64 {
    let a = [flags, 0, 0, 0, 0, 0, 0, 0i64];
    sys(245, [fd, a.as_ptr() as i64, 0, 0, 0])
}
fn notify(fd: i64, how: u32, signo: i32, value: u64) -> i64 {
    let mut ev = [0u64; 8];
    ev[0] = value;
    ev[1] = signo as u32 as u64 | (how as u64) << 32;
    sys(244, [fd, ev.as_ptr() as i64, 0, 0, 0])
}
fn unnotify(fd: i64) -> i64 {
    sys(244, [fd, 0, 0, 0, 0])
}
fn close(fd: i64) {
    assert_eq!(sys(3, [fd, 0, 0, 0, 0]), 0);
}
fn getpid() -> i64 {
    sys(39, [0; 5])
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

static HITS: AtomicI32 = AtomicI32::new(0);
/// si_code, si_pid, si_uid, si_value of the last signal.
static INFO: [AtomicI64; 4] = [const { AtomicI64::new(0) }; 4];

extern "C" fn on_signal(_: i32, info: *const u32, _: *const u8) {
    // SAFETY: a siginfo_t of 128 bytes.
    let i = unsafe { std::slice::from_raw_parts(info, 32) };
    INFO[0].store(i[2] as i32 as i64, SeqCst);
    INFO[1].store(i[4] as i64, SeqCst);
    INFO[2].store(i[5] as i64, SeqCst);
    INFO[3].store(i[6] as i64 | (i[7] as i64) << 32, SeqCst);
    HITS.fetch_add(1, SeqCst);
}

fn handle(sig: i32, flags: i32) {
    let a = SigAction {
        handler: on_signal as extern "C" fn(i32, *const u32, *const u8) as usize,
        mask: [0; 16],
        flags: flags | SA_SIGINFO,
        restorer: 0,
    };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn signalled(before: i32) -> [i64; 4] {
    let t = Instant::now();
    while HITS.load(SeqCst) == before {
        assert!(t.elapsed() < Duration::from_secs(10), "no signal");
        sleep(1);
    }
    [0, 1, 2, 3].map(|k| INFO[k].load(SeqCst))
}

fn alarm_ms(ms: i64) {
    let t = [0i64, 0, 0, ms * 1000];
    assert_eq!(sys(38, [0, t.as_ptr() as i64, 0, 0, 0]), 0);
}

fn names(p: &str) {
    assert_eq!(open("", CREAT | RDWR, 0o600, None), -ENOENT);
    assert_eq!(open("a/b", CREAT | RDWR, 0o600, None), -EACCES);
    assert_eq!(open(".", CREAT | RDWR, 0o600, None), -EACCES);
    let long = format!("{p}{}", "x".repeat(255 - p.len()));
    assert_eq!(unlink(&long), -ENOENT);
    let fd = open(&long, CREAT | RDWR, 0o600, None);
    assert!(fd >= 0, "long name {fd}");
    assert_eq!(unlink(&long), 0);
    close(fd);
    assert_eq!(open(&format!("{long}x"), CREAT | RDWR, 0o600, None), -ENAMETOOLONG);
    assert_eq!(unlink(&format!("{long}x")), -ENAMETOOLONG);
}

fn basics(p: &str) {
    let name = format!("{p}-basic");
    assert_eq!(open(&name, RDWR, 0, None), -ENOENT);
    assert_eq!(open(&name, CREAT | RDWR, 0o600, Some((0, 64))), -EINVAL);
    assert_eq!(open(&name, CREAT | RDWR, 0o600, Some((5, -1))), -EINVAL);
    assert_eq!(open(&name, CREAT | RDWR, 0o600, Some((100_000, 64))), -EINVAL);
    assert_eq!(open(&name, CREAT | RDWR, 0o600, Some((11, 64))), -EINVAL);
    assert_eq!(sys(240, [c"x".as_ptr() as i64, CREAT, 0o600, 8, 0]), -EFAULT);
    let fd = open(&name, CREAT | EXCL | RDWR, 0o640, Some((5, 64)));
    assert!(fd >= 0, "mq_open {fd}");
    assert_eq!(open(&name, CREAT | EXCL | RDWR, 0o600, None), -EEXIST);
    assert_eq!(open(&name, 3, 0, None), -EINVAL);
    assert_eq!(sys(72, [fd, 1, 0, 0, 0]), 1, "close-on-exec"); // F_GETFD
    let a = getattr(fd);
    assert_eq!((a.flags, a.maxmsg, a.msgsize, a.cur), (0, 5, 64, 0));

    let mut st = [0u64; 18];
    assert_eq!(sys(5, [fd, st.as_mut_ptr() as i64, 0, 0, 0]), 0);
    assert_eq!(st[3] as u32, 0o100640, "{st:?}"); // st_mode
    assert_eq!(st[6], 80, "{st:?}"); // st_size

    // priorities, and the order within one
    for (m, prio) in [(&b"one"[..], 1), (b"three", 3), (b"two", 2), (b"", 3), (b"top", 32767)] {
        assert_eq!(send(fd, m, prio), 0);
    }
    assert_eq!(getattr(fd).cur, 5);
    assert_eq!(send(fd, b"x", 32768), -EINVAL);
    assert_eq!(send(fd, &[0; 65], 0), -EMSGSIZE);
    assert_eq!(send_t(fd, b"x", 0, Some(at(0))), -ETIMEDOUT);
    let nb = open(&name, NONBLOCK | RDWR, 0, None);
    assert_eq!(getattr(nb).flags, NONBLOCK);
    assert_eq!(send(nb, b"x", 0), -EAGAIN);
    assert_eq!(recv_t(fd, 63, None), Err(-EMSGSIZE));
    for (m, prio) in [(&b"top"[..], 32767), (b"three", 3), (b"", 3), (b"two", 2), (b"one", 1)] {
        assert_eq!(recv(fd), Ok((prio, m.to_vec())));
    }
    assert_eq!(recv(nb), Err(-EAGAIN));
    assert_eq!(setflags(nb, 1), -EINVAL);
    assert_eq!(setflags(nb, 0), 0);
    assert_eq!(getattr(nb).flags, 0);
    assert_eq!(recv_t(nb, 64, Some(at(0))), Err(-ETIMEDOUT));
    assert_eq!(recv_t(nb, 64, Some([0, 1_000_000_000])), Err(-EINVAL));
    assert_eq!(recv_t(nb, 64, Some([-1, 0])), Err(-EINVAL));
    let t = Instant::now();
    assert_eq!(recv_t(nb, 64, Some(at(60))), Err(-ETIMEDOUT));
    assert!(t.elapsed() >= Duration::from_millis(55), "{:?}", t.elapsed());
    assert_eq!(sys(242, [fd, 8, 4, 0, 0]), -EFAULT);
    assert_eq!(sys(243, [fd, 0, 64, 0, 8]), -EFAULT);

    let ro = open(&name, RDONLY, 0, None);
    let wo = open(&name, WRONLY, 0, None);
    assert_eq!(send(ro, b"x", 0), -EBADF);
    assert_eq!(recv(wo), Err(-EBADF));
    assert_eq!(send(1, b"x", 0), -EBADF);
    assert_eq!(recv(12345), Err(-EBADF));

    // dup, and the queue lives on after mq_unlink
    let d = sys(32, [fd, 0, 0, 0, 0]);
    close(fd);
    assert_eq!(unlink(&name), 0);
    assert_eq!(unlink(&name), -ENOENT);
    assert_eq!(open(&name, RDWR, 0, None), -ENOENT);
    assert_eq!(send(d, b"still", 1), 0);
    assert_eq!(recv(ro), Ok((1, b"still".to_vec())));
    for f in [d, nb, ro, wo] {
        close(f);
    }
}

fn blocking(p: &str) {
    let name = format!("{p}-block");
    let fd = open(&name, CREAT | RDWR, 0o600, Some((2, 64)));
    assert!(fd >= 0, "mq_open {fd}");
    // a receiver that waits, then a sender that waits for room
    let c = child(|| assert_eq!(recv(fd), Ok((4, b"late".to_vec()))));
    sleep(30);
    assert_eq!(send(fd, b"late", 4), 0);
    join(c);
    assert_eq!(send(fd, b"1", 0), 0);
    assert_eq!(send(fd, b"2", 0), 0);
    let c = child(|| assert_eq!(send_t(fd, b"3", 0, Some(at(10_000))), 0));
    sleep(30);
    assert_eq!(recv(fd).unwrap().1, b"1");
    join(c);
    assert_eq!(recv(fd).unwrap().1, b"2");
    assert_eq!(recv(fd).unwrap().1, b"3");

    // a signal ends the wait, unless its handler asks for a restart
    handle(SIGALRM, 0);
    alarm_ms(30);
    assert_eq!(recv(fd), Err(-EINTR));
    handle(SIGALRM, SA_RESTART);
    let hits = HITS.load(SeqCst);
    // before the child starts: it rings before the message comes, also on a busy machine
    alarm_ms(60);
    let c = child(|| {
        sleep(150);
        assert_eq!(send(fd, b"after", 0), 0);
    });
    assert_eq!(recv(fd).unwrap().1, b"after");
    assert_eq!(HITS.load(SeqCst), hits + 1);
    join(c);

    // poll and epoll
    let ep = sys(291, [0; 5]);
    let mut ev = [1u32 | 4, fd as u32, 0];
    assert_eq!(sys(233, [ep, 1, fd, ev.as_mut_ptr() as i64, 0]), 0);
    let wait = |ms: i64| {
        let mut out = [0u32; 3];
        let n = sys(232, [ep, out.as_mut_ptr() as i64, 1, ms, 0]);
        if n == 1 { out[0] } else { 0 }
    };
    assert_eq!(wait(0), 4);
    let mut ev = [1u32, fd as u32, 0];
    assert_eq!(sys(233, [ep, 3, fd, ev.as_mut_ptr() as i64, 0]), 0);
    assert_eq!(wait(20), 0);
    let c = child(|| {
        sleep(30);
        assert_eq!(send(fd, b"poll", 0), 0);
    });
    assert_eq!(wait(10_000), 1);
    join(c);
    assert_eq!(send(fd, b"full", 0), 0);
    let poll = |events: i16, ms: i64| {
        let mut f = [fd as u64 | (events as u64) << 32];
        sys(7, [f.as_mut_ptr() as i64, 1, ms, 0, 0]);
        (f[0] >> 48) as i16
    };
    assert_eq!(poll(1 | 4, 0), 1);
    let c = child(|| {
        sleep(30);
        assert!(recv(fd).is_ok());
    });
    assert_eq!(poll(4, 10_000), 4);
    join(c);
    close(ep);
    close(fd);
    assert_eq!(unlink(&name), 0);
}

/// Queues outlive their creator, permissions, limits.
fn others(p: &str) {
    let name = format!("{p}-other");
    join(child(|| {
        let fd = open(&name, CREAT | RDWR, 0o600, None);
        assert!(fd >= 0, "mq_open {fd}");
        assert_eq!(send(fd, b"left behind", 7), 0);
    }));
    let fd = open(&name, RDWR, 0, None);
    assert!(fd >= 0, "mq_open {fd}");
    let a = getattr(fd);
    assert_eq!((a.maxmsg, a.msgsize, a.cur), (10, 8192, 1));
    close(fd);
    let fd = open(&name, RDONLY, 0, None);
    assert_eq!(recv(fd), Ok((7, b"left behind".to_vec())));
    close(fd);
    let open_name = format!("{p}-open");
    sys(95, [0, 0, 0, 0, 0]); // umask
    let fd = open(&open_name, CREAT | RDWR, 0o666, None);
    assert!(fd >= 0);
    join(child(|| {
        assert_eq!(sys(105, [65534, 0, 0, 0, 0]), 0);
        assert_eq!(open(&name, RDONLY, 0, None), -EACCES);
        assert_eq!(unlink(&name), -EPERM);
        assert!(open(&open_name, RDWR, 0, None) >= 0);
    }));
    close(fd);
    assert_eq!(unlink(&open_name), 0);
    assert_eq!(unlink(&name), 0);

    // no descriptor, no queue; RLIMIT_MSGQUEUE
    for res in [7, 12] {
        join(child(|| {
            let mut lim = [0u64; 2];
            assert_eq!(sys(302, [0, res, 0, lim.as_mut_ptr() as i64, 0]), 0);
            lim[0] = 0;
            assert_eq!(sys(302, [0, res, lim.as_ptr() as i64, 0, 0]), 0);
            assert_eq!(open(&name, CREAT | RDWR, 0o600, None), -EMFILE);
        }));
        assert_eq!(open(&name, RDONLY, 0, None), -ENOENT);
    }
    let max = std::fs::read_to_string("/proc/sys/fs/mqueue/msg_max").unwrap();
    assert_eq!(max, "10\n");
}

fn exec(p: &str) {
    let name = format!("{p}-exec");
    let fd = open(&name, CREAT | RDWR, 0o600, None);
    let kept = open(&name, RDWR, 0, None);
    assert_eq!(sys(72, [kept, 2, 0, 0, 0]), 0); // F_SETFD: survives exec
    assert_eq!(send(fd, b"over exec", 2), 0);
    join(child(|| {
        let (a, b) = (format!("{fd}\0"), format!("{kept}\0"));
        let argv = [c"mqueue".as_ptr().cast(), a.as_ptr(), b.as_ptr(), std::ptr::null()];
        // SAFETY: NUL-terminated strings and a NULL-terminated array.
        unsafe { execv(c"/proc/self/exe".as_ptr().cast(), argv.as_ptr()) };
        panic!("execv");
    }));
    assert_eq!(recv(fd), Ok((3, b"from the new image".to_vec())));
    close(fd);
    close(kept);
    assert_eq!(unlink(&name), 0);
}

fn after_exec(gone: i64, kept: i64) {
    assert_eq!(sys(72, [gone, 1, 0, 0, 0]), -EBADF);
    assert_eq!(recv(kept), Ok((2, b"over exec".to_vec())));
    assert_eq!(send(kept, b"from the new image", 3), 0);
}

fn notifications(p: &str) {
    let name = format!("{p}-notify");
    let fd = open(&name, CREAT | RDWR, 0o600, None);
    assert!(fd >= 0, "mq_open {fd}");
    assert_eq!(notify(fd, 3, 0, 0), -EINVAL);
    assert_eq!(notify(fd, SIGEV_SIGNAL, 65, 0), -EINVAL);
    assert_eq!(notify(1, SIGEV_NONE, 0, 0), -EBADF);
    assert_eq!(notify(fd, SIGEV_THREAD, 9999, c"0123456789012345678901234567890".as_ptr() as u64), -EBADF);
    assert_eq!(notify(fd, SIGEV_THREAD, 1, c"0123456789012345678901234567890".as_ptr() as u64), -ENOTSOCK);
    assert_eq!(unnotify(fd), 0, "nothing registered");

    // from this process, then from another one
    handle(SIGUSR1, 0);
    let value = 0x1234_5678_9abc_u64;
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, value), 0);
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 0), -EBUSY);
    join(child(|| assert_eq!(notify(fd, SIGEV_NONE, 0, 0), -EBUSY)));
    let n = HITS.load(SeqCst);
    assert_eq!(send(fd, b"a", 0), 0);
    assert_eq!(signalled(n), [-3, getpid(), 0, value as i64]); // SI_MESGQ
    // sent once, and only when a message comes to an empty queue
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 5), 0);
    assert_eq!(send(fd, b"b", 0), 0);
    sleep(30);
    assert_eq!(HITS.load(SeqCst), n + 1);
    recv(fd).unwrap();
    recv(fd).unwrap();
    let c = child(|| assert_eq!(send(fd, b"c", 0), 0));
    let got = signalled(n + 1);
    assert_eq!(got, [-3, c as i64, 0, 5]);
    join(c);
    recv(fd).unwrap();

    // a receiver that waits gets the message; the registration stays
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 6), 0);
    let c = child(|| assert_eq!(recv(fd).unwrap().1, b"d"));
    sleep(1000);
    let n = HITS.load(SeqCst);
    assert_eq!(send(fd, b"d", 0), 0);
    join(c);
    assert_eq!(HITS.load(SeqCst), n);
    assert_eq!(notify(fd, SIGEV_NONE, 0, 0), -EBUSY);

    // closing any descriptor of the queue gives the registration up, as does the owner's end
    let d = sys(32, [fd, 0, 0, 0, 0]);
    close(d);
    join(child(|| assert_eq!(notify(fd, SIGEV_NONE, 0, 0), 0)));
    assert_eq!(notify(fd, SIGEV_NONE, 0, 0), 0);
    assert_eq!(send(fd, b"e", 0), 0); // uses it up
    recv(fd).unwrap();
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 0), 0);
    assert_eq!(unnotify(fd), 0);
    assert_eq!(send(fd, b"f", 0), 0);
    recv(fd).unwrap();
    sleep(20);
    assert_eq!(HITS.load(SeqCst), n);

    // the value arrives through sigtimedwait too
    let set = 1u64 << (SIGUSR2 - 1);
    let set = &set as *const u64 as i64;
    assert_eq!(sys(14, [0, set, 0, 8, 0]), 0);
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR2, 99), 0);
    join(child(|| assert_eq!(send(fd, b"g", 0), 0)));
    let mut info = [0u32; 32];
    let ts = [10i64, 0];
    let r = sys(128, [set, info.as_mut_ptr() as i64, ts.as_ptr() as i64, 8, 0]);
    assert_eq!((r, info[2] as i32, info[6]), (SIGUSR2 as i64, -3, 99));
    assert_eq!(sys(14, [1, set, 0, 8, 0]), 0);
    recv(fd).unwrap();

    // SIGEV_THREAD as libc does it: a netlink socket gets the cookie back
    let sock = sys(41, [16, 3, 0, 0, 0]);
    assert!(sock >= 0, "netlink {sock}");
    let cookie: [u8; 32] = std::array::from_fn(|i| i as u8 + 40);
    let thread = || notify(fd, SIGEV_THREAD, sock as i32, cookie.as_ptr() as u64);
    let read = || {
        let mut b = [0u8; 64];
        assert_eq!(sys(45, [sock, b.as_mut_ptr() as i64, 64, 0, 0]), 32);
        assert_eq!(b[..31], cookie[..31]);
        b[31]
    };
    assert_eq!(thread(), 0);
    let c = child(|| {
        sleep(30);
        assert_eq!(send(fd, b"h", 0), 0);
    });
    assert_eq!(read(), 1); // NOTIFY_WOKENUP
    join(c);
    recv(fd).unwrap();
    assert_eq!(thread(), 0);
    assert_eq!(send(fd, b"i", 0), 0);
    assert_eq!(read(), 1);
    recv(fd).unwrap();
    assert_eq!(thread(), 0);
    assert_eq!(unnotify(fd), 0);
    assert_eq!(read(), 2); // NOTIFY_REMOVED
    close(sock);

    // the registration of a process that has ended is free
    join(child(|| assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 0), 0)));
    assert_eq!(notify(fd, SIGEV_NONE, 0, 0), 0);
    close(fd);
    assert_eq!(unlink(&name), 0);
}

/// The descriptor's file: a line of 60 bytes in a file of 80, as `cat /dev/mqueue/NAME`.
fn text(p: &str) {
    let name = format!("{p}-text");
    let fd = open(&name, CREAT | RDWR, 0o600, None);
    assert!(fd >= 0, "mq_open {fd}");
    let mut b = [0u8; 100];
    let at = b.as_mut_ptr() as i64;
    let line = |want: &str| {
        let mut b = [0u8; 100];
        let n = sys(17, [fd, b.as_mut_ptr() as i64, 100, 0, 0]); // pread
        assert_eq!(String::from_utf8_lossy(&b[..n.max(0) as usize]), want, "{n}");
    };
    let empty = "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n";
    assert_eq!(sys(0, [fd, at, 100, 0, 0]), 60);
    assert_eq!(&b[..60], empty.as_bytes());
    assert_eq!(sys(0, [fd, at, 100, 0, 0]), 0); // the position is at the end
    assert_eq!(sys(8, [fd, 0, 1, 0, 0]), 60);
    assert_eq!(sys(8, [fd, 0, 2, 0, 0]), 80);
    assert_eq!(sys(8, [fd, 6, 0, 0, 0]), 6);
    assert_eq!(sys(0, [fd, at, 1, 0, 0]), 1);
    assert_eq!(sys(18, [fd, at, 1, 0, 0]), -EINVAL); // pwrite
    assert_eq!(sys(9, [0, 16, 1, 1, fd]), -ENODEV); // mmap, shared to read
    assert_eq!(send(fd, b"hello", 1), 0);
    assert_eq!(send(fd, b"xy", 9), 0);
    line("QSIZE:7          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n");
    let by = |how: &str, signo: &str| {
        format!("QSIZE:7          NOTIFY:{how}     SIGNO:{signo:<5} NOTIFY_PID:{:<6}\n", getpid())
    };
    assert_eq!(notify(fd, SIGEV_SIGNAL, SIGUSR1, 0), 0);
    line(&by("0", "10"));
    assert_eq!(unnotify(fd), 0);
    assert_eq!(notify(fd, SIGEV_NONE, SIGUSR1, 0), 0);
    line(&by("1", "0"));
    assert_eq!(unnotify(fd), 0);
    line("QSIZE:7          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n");
    close(fd);
    assert_eq!(unlink(&name), 0);
}

fn all() {
    let p = format!("wl-mq-{}", getpid());
    names(&p);
    basics(&p);
    text(&p);
    blocking(&p);
    others(&p);
    exec(&p);
    notifications(&p);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 {
        return after_exec(args[1].parse().unwrap(), args[2].parse().unwrap());
    }
    // in a child too: the queues then belong to a process that is not init
    all();
    join(child(all));
    println!("mqueue OK");
}
