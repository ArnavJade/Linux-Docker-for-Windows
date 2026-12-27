// Signals with SA_RESTART against sockets: a call that waits goes on after the handler, but not
// where SO_RCVTIMEO or SO_SNDTIMEO is set, then it ends with EINTR (signal(7)). A read of a
// terminal with VTIME goes on. Prints "socktimeo OK".
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const [u64; 19], old: *mut [u64; 19]) -> i32;
    fn setitimer(which: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn bind(fd: i32, a: *const u8, n: u32) -> i32;
    fn getsockname(fd: i32, a: *mut u8, n: *mut u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn connect(fd: i32, a: *const u8, n: u32) -> i32;
    fn accept(fd: i32, a: *mut u8, n: *mut u32) -> i32;
    fn setsockopt(fd: i32, l: i32, o: i32, v: *const c_void, n: u32) -> i32;
    fn send(fd: i32, b: *const c_void, n: usize, f: i32) -> isize;
    fn recv(fd: i32, b: *mut c_void, n: usize, f: i32) -> isize;
    fn read(fd: i32, b: *mut c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const c_void, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn getppid() -> i32;
    fn mmap(at: *mut c_void, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn posix_openpt(flags: i32) -> i32;
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname(fd: i32) -> *const i8;
    fn open(path: *const i8, flags: i32) -> i32;
    fn tcgetattr(fd: i32, t: *mut [u8; 60]) -> i32;
    fn tcsetattr(fd: i32, how: i32, t: *const [u8; 60]) -> i32;
}

const UNIX: i32 = 1;
const INET: i32 = 2;
const STREAM: i32 = 1;
const DGRAM: i32 = 2;
const PACKET: i32 = 5;
const DONTWAIT: i32 = 0x40;
const NOSIGNAL: i32 = 0x4000;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const EINTR: i32 = 4;
/// Signals of one timer: then it ends, so that a limit that begins anew each time ends too.
const MOST: i32 = 8;

static RANG: AtomicI32 = AtomicI32::new(0);
/// The page of `watch`: the longest that it was away, in ms, since this was last set to 0.
static AWAY: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// A process that only sleeps, 10 ms at a time. When a call here comes back late, it tells
/// whether everything stood still or only this program (P43).
fn watch() {
    // SAFETY: a new page, shared with the child, which ends when we are gone.
    unsafe {
        let at = mmap(std::ptr::null_mut(), 4096, 3, 0x21, -1, 0);
        assert_ne!(at as isize, -1);
        AWAY.set(at as usize).unwrap();
        let me = std::process::id() as i32;
        if fork() == 0 {
            let mut last = Instant::now();
            while getppid() == me {
                std::thread::sleep(Duration::from_millis(10));
                away().fetch_max(last.elapsed().as_millis() as u32, SeqCst);
                last = Instant::now();
            }
            _exit(0);
        }
    }
}

fn away() -> &'static AtomicU32 {
    // SAFETY: the page of `watch`, which is never unmapped.
    unsafe { &*(AWAY.get().copied().unwrap_or_default() as *const AtomicU32) }
}

extern "C" fn ring(_: i32) {
    if RANG.fetch_add(1, SeqCst) + 1 == MOST {
        every(0);
    }
}

/// SIGALRM each `ms` from now on, 0 = no more.
fn every(ms: i64) {
    let t = [0, ms * 1000, 0, ms * 1000];
    // SAFETY: a struct itimerval.
    assert_eq!(unsafe { setitimer(0, &t, std::ptr::null_mut()) }, 0);
}

fn res(n: isize) -> Result<usize, i32> {
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if n < 0 { Err(e) } else { Ok(n as usize) }
}

fn limit(fd: i32, opt: i32, secs: i64) {
    let tv = [secs, 0];
    // SAFETY: a struct timeval.
    assert_eq!(unsafe { setsockopt(fd, 1, opt, tv.as_ptr().cast(), 16) }, 0);
}

fn shut(fds: &[i32]) {
    for &fd in fds {
        // SAFETY: our fd.
        assert_eq!(unsafe { close(fd) }, 0);
    }
}

/// After `ready` a call of `wait` blocks, under repeated signals. In the second round `help`, in
/// a child, lets it go on after 350 ms.
fn both(
    what: &str,
    fd: i32,
    opt: i32,
    ready: &dyn Fn(),
    wait: &dyn Fn() -> Result<usize, i32>,
    help: &dyn Fn(),
) {
    limit(fd, opt, 1);
    ready();
    RANG.store(0, SeqCst);
    away().store(0, SeqCst);
    let start = Instant::now();
    every(100);
    let r = wait();
    let ms = start.elapsed().as_millis();
    every(0);
    let told = format!("{} signals, {ms} ms, the watcher was away for {} ms", RANG.load(SeqCst), away().load(SeqCst));
    assert_eq!((r, ms > 900), (Err(EINTR), false), "{what} with a limit, {told}");

    limit(fd, opt, 0);
    ready();
    // SAFETY: a program with one thread.
    let pid = unsafe { fork() };
    if pid == 0 {
        std::thread::sleep(Duration::from_millis(350));
        help();
        // SAFETY: ends the child.
        unsafe { _exit(0) };
    }
    RANG.store(0, SeqCst);
    every(100);
    let r = wait();
    every(0);
    assert!(r.is_ok() && RANG.load(SeqCst) >= 2, "{what} without: {r:?}, {RANG:?} signals");
    // SAFETY: our child; no status wanted.
    unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
}

/// A bound socket and its address.
fn bound(domain: i32, ty: i32) -> (i32, Vec<u8>) {
    // SAFETY: valid buffers of the lengths given.
    unsafe {
        let fd = socket(domain, ty, 0);
        let a: Vec<u8> = match domain {
            UNIX => b"\x01\0\0socktimeo".to_vec(),
            _ => [&[2u8, 0, 0, 0, 127, 0, 0, 1][..], &[0; 8]].concat(),
        };
        assert_eq!(bind(fd, a.as_ptr(), a.len() as u32), 0);
        let (mut b, mut n) = (vec![0u8; 110], 110u32);
        assert_eq!(getsockname(fd, b.as_mut_ptr(), &mut n), 0);
        b.truncate(n as usize);
        (fd, b)
    }
}

fn joined(domain: i32, ty: i32, to: &[u8]) -> i32 {
    // SAFETY: a valid address.
    unsafe {
        let fd = socket(domain, ty, 0);
        assert_eq!(connect(fd, to.as_ptr(), to.len() as u32), 0);
        fd
    }
}

/// Two connected sockets; of datagrams only the first can send.
fn two(domain: i32, ty: i32) -> [i32; 2] {
    let mut sv = [0i32; 2];
    if domain == UNIX {
        // SAFETY: valid out array.
        assert_eq!(unsafe { socketpair(UNIX, ty, 0, sv.as_mut_ptr()) }, 0);
        return sv;
    }
    let (l, at) = bound(domain, ty);
    if ty == DGRAM {
        return [joined(domain, ty, &at), l];
    }
    // SAFETY: our listener; no address wanted.
    unsafe {
        assert_eq!(listen(l, 1), 0);
        let c = joined(domain, ty, &at);
        let s = accept(l, std::ptr::null_mut(), std::ptr::null_mut());
        shut(&[l]);
        [c, s]
    }
}

fn receive() {
    for (domain, ty) in [(UNIX, STREAM), (UNIX, DGRAM), (UNIX, PACKET), (INET, STREAM), (INET, DGRAM)] {
        let [a, b] = two(domain, ty);
        let mut x = [0u8; 4];
        let p = x.as_mut_ptr().cast::<c_void>();
        // SAFETY: one byte.
        let help = || assert_eq!(unsafe { send(a, b"x".as_ptr().cast(), 1, 0) }, 1);
        // SAFETY: room for four bytes.
        both(&format!("read {domain} {ty}"), b, SO_RCVTIMEO, &|| {}, &|| res(unsafe { read(b, p, 4) }), &help);
        // SAFETY: as above.
        both(&format!("recv {domain} {ty}"), b, SO_RCVTIMEO, &|| {}, &|| res(unsafe { recv(b, p, 4, 0) }), &help);
        shut(&[a, b]);
    }
    // a unix datagram socket with a name
    let (b, at) = bound(UNIX, DGRAM);
    let a = joined(UNIX, DGRAM, &at);
    let mut x = [0u8; 4];
    let p = x.as_mut_ptr().cast::<c_void>();
    // SAFETY: one byte; room for four.
    both("read of a name", b, SO_RCVTIMEO, &|| {}, &|| res(unsafe { read(b, p, 4) }), &|| unsafe {
        assert_eq!(send(a, b"x".as_ptr().cast(), 1, 0), 1)
    });
    shut(&[a, b]);
}

fn transmit() {
    for (domain, ty) in [(UNIX, STREAM), (UNIX, PACKET), (INET, STREAM)] {
        let [a, b] = two(domain, ty);
        if domain == INET {
            // buffers that do not grow
            for (fd, opt) in [(a, SO_SNDBUF), (b, SO_RCVBUF)] {
                let n = 65_536i32;
                // SAFETY: an int.
                assert_eq!(unsafe { setsockopt(fd, 1, opt, (&raw const n).cast(), 4) }, 0);
            }
        }
        let part = vec![7u8; 50_000];
        let put = |n: usize, flags| {
            // SAFETY: valid buffer.
            res(unsafe { send(a, part.as_ptr().cast(), n, flags | NOSIGNAL) })
        };
        // until nothing has gone for a while. The call itself sends one byte: with more, part
        // of it may go, and then that is the result
        let fill = || {
            let mut quiet = 0;
            while quiet < 20 {
                if put(50_000, DONTWAIT).is_ok() || put(1, DONTWAIT).is_ok() {
                    quiet = 0;
                } else {
                    quiet += 1;
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        };
        let help = || {
            let mut x = vec![0u8; 100_000];
            // SAFETY: valid buffer.
            unsafe { while recv(b, x.as_mut_ptr().cast(), x.len(), DONTWAIT) > 0 || !gone(50) {} }
        };
        both(&format!("send {domain} {ty}"), a, SO_SNDTIMEO, &fill, &|| put(1, 0), &help);
        shut(&[a, b]);
    }
}

/// Some milliseconds later: true once this has waited ten times.
fn gone(ms: u64) -> bool {
    static N: AtomicI32 = AtomicI32::new(0);
    std::thread::sleep(Duration::from_millis(ms));
    N.fetch_add(1, SeqCst) >= 10
}

fn connections() {
    for domain in [UNIX, INET] {
        let (l, at) = bound(domain, STREAM);
        // SAFETY: our listener; no address wanted.
        let take = || res(unsafe { accept(l, std::ptr::null_mut(), std::ptr::null_mut()) } as isize);
        // SAFETY: as above.
        assert_eq!(unsafe { listen(l, 0) }, 0);
        both(&format!("accept {domain}"), l, SO_RCVTIMEO, &|| {}, &take, &|| {
            _ = joined(domain, STREAM, &at)
        });
        if domain == UNIX {
            // the backlog of 0 has room for one
            let first = joined(domain, STREAM, &at);
            // SAFETY: a new socket and a valid address.
            let c = unsafe { socket(domain, STREAM, 0) };
            // SAFETY: as above.
            let join = || res(unsafe { connect(c, at.as_ptr(), at.len() as u32) } as isize);
            both("connect 1", c, SO_SNDTIMEO, &|| {}, &join, &|| _ = take());
            shut(&[first, c]);
        }
        shut(&[l]);
    }
}

/// read() of a terminal without lines, VMIN 0 and VTIME 5: the time begins anew.
fn terminal() {
    // SAFETY: valid buffers; `t` is a struct termios of musl (60 bytes).
    unsafe {
        let m = posix_openpt(2 | 0o400);
        assert!(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0);
        let s = open(ptsname(m), 2 | 0o400);
        let mut t = [0u8; 60];
        assert_eq!(tcgetattr(s, &mut t), 0);
        t[12] &= !2; // c_lflag: no ICANON
        (t[17 + 6], t[17 + 5]) = (0, 5);
        assert_eq!(tcsetattr(s, 0, &t), 0);
        RANG.store(MOST - 1, SeqCst); // the first signal is the last
        let start = Instant::now();
        every(300);
        let mut x = [0u8; 4];
        let r = res(read(s, x.as_mut_ptr().cast(), 4));
        let ms = start.elapsed().as_millis();
        assert_eq!((r, RANG.load(SeqCst)), (Ok(0), MOST), "read of a terminal, {ms} ms");
        assert!((700..2000).contains(&ms), "{ms} ms");
        assert_eq!(write(m, b"x".as_ptr().cast(), 1), 1);
        shut(&[s, m]);
    }
}

fn main() {
    let mut act = [0u64; 19];
    act[0] = ring as extern "C" fn(i32) as usize as u64;
    act[17] = 0x1000_0000; // sa_flags: SA_RESTART
    // SAFETY: a struct sigaction of musl: handler, mask, flags.
    assert_eq!(unsafe { sigaction(14, &act, std::ptr::null_mut()) }, 0);
    watch();
    for (name, f) in [
        ("terminal", terminal as fn()),
        ("receive", receive),
        ("transmit", transmit),
        ("connections", connections),
    ] {
        f();
        println!("{name}");
    }
    println!("socktimeo OK");
}
