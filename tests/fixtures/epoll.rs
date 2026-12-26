// Waiting fixture: epoll/poll must sleep until something happens and wake at once.
// 2000 idle sockets cost (almost) no CPU; wake-up time for TCP, UDP, pipe, AF_UNIX stream
// and datagram, eventfd, timerfd and a signal; changes made by another thread while one
// waits (ADD, MOD, close); EPOLLET, EPOLLONESHOT, EPOLLRDHUP and nested epoll.
// Prints "epoll OK". Times are generous: CI machines are slow.
#![allow(suspicious_runtime_symbol_definitions)]
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Default)]
struct Ev {
    events: u32,
    data: u64,
}
#[repr(C)]
struct PollFd {
    fd: i32,
    ev: i16,
    rev: i16,
}
unsafe extern "C" {
    fn epoll_create1(fl: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut Ev) -> i32;
    fn epoll_wait(ep: i32, ev: *mut Ev, max: i32, ms: i32) -> i32;
    fn eventfd(v: u32, fl: i32) -> i32;
    fn timerfd_create(clock: i32, fl: i32) -> i32;
    fn timerfd_settime(fd: i32, fl: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
    fn pipe(p: *mut i32) -> i32;
    #[link_name = "read"]
    fn sys_read(fd: i32, b: *mut u8, n: usize) -> isize;
    #[link_name = "write"]
    fn sys_write(fd: i32, b: *const u8, n: usize) -> isize;
    fn poll(f: *mut PollFd, n: u64, ms: i32) -> i32;
    fn clock_gettime(c: i32, t: *mut [i64; 2]) -> i32;
    fn setrlimit(r: i32, l: *const [u64; 2]) -> i32;
    fn signal(sig: i32, h: usize) -> usize;
    fn pthread_self() -> usize;
    fn pthread_kill(t: usize, sig: i32) -> i32;
    fn epoll_create(size: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
}

const IN: u32 = 1;
const OUT: u32 = 4;
const ERR: u32 = 8;
const HUP: u32 = 0x10;
const RDHUP: u32 = 0x2000;
const ONESHOT: u32 = 1 << 30;
const ET: u32 = 1 << 31;
const ADD: i32 = 1;
const DEL: i32 = 2;
const MOD: i32 = 3;

struct Ep(OwnedFd);
impl Ep {
    fn new() -> Ep {
        Ep(unsafe { OwnedFd::from_raw_fd(epoll_create1(0)) })
    }
    fn ctl(&self, op: i32, fd: i32, events: u32) {
        let mut e = Ev { events, data: fd as u64 };
        assert_eq!(unsafe { epoll_ctl(self.0.as_raw_fd(), op, fd, &mut e) }, 0, "ctl {op} {fd}");
    }
    /// (events, fd) of what is ready within `ms`.
    fn wait(&self, ms: i32) -> Vec<(u32, i32)> {
        let mut v = [Ev::default(); 16];
        let n = unsafe { epoll_wait(self.0.as_raw_fd(), v.as_mut_ptr(), 16, ms) };
        v[..n.max(0) as usize].iter().map(|e| (e.events, e.data as i32)).collect()
    }
}

fn cpu() -> Duration {
    let mut t = [0i64; 2];
    unsafe { clock_gettime(2, &mut t) }; // CLOCK_PROCESS_CPUTIME_ID
    Duration::new(t[0] as u64, t[1] as u32)
}
fn put(fd: i32, b: &[u8]) {
    assert_eq!(unsafe { sys_write(fd, b.as_ptr(), b.len()) }, b.len() as isize);
}
fn take(fd: i32, n: usize) -> isize {
    let mut b = [0u8; 256];
    unsafe { sys_read(fd, b.as_mut_ptr(), n) }
}
fn own(fd: i32) -> OwnedFd {
    assert!(fd >= 0);
    unsafe { OwnedFd::from_raw_fd(fd) }
}
fn pipes() -> (OwnedFd, OwnedFd) {
    let mut p = [0; 2];
    assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
    (own(p[0]), own(p[1]))
}
fn tcp() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    c.set_nodelay(true).unwrap();
    (c, l.accept().unwrap().0)
}

/// Median time from `fire` (in another thread) until epoll_wait here returns `fd`.
fn wake_time(ep: &Ep, fd: i32, len: usize, fire: impl Fn() + Send + Sync) -> Duration {
    let mut v: Vec<Duration> = (0..15)
        .map(|_| {
            std::thread::scope(|s| {
                let t = s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(15));
                    let t = Instant::now();
                    fire();
                    t
                });
                let r = ep.wait(5000);
                let now = Instant::now();
                assert_eq!(r, [(IN, fd)]);
                if len > 0 {
                    assert!(take(fd, len) > 0);
                }
                now.saturating_duration_since(t.join().unwrap())
            })
        })
        .collect();
    v.sort();
    v[7]
}

static HITS: AtomicU32 = AtomicU32::new(0);
extern "C" fn hit(_: i32) {
    HITS.fetch_add(1, SeqCst);
}

fn idle_and_latency() {
    unsafe { setrlimit(7, &[4096, 4096]) }; // RLIMIT_NOFILE
    let ep = Ep::new();
    let idle: Vec<_> = (0..2000).map(|_| UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
    for s in &idle {
        ep.ctl(ADD, s.as_raw_fd(), IN);
    }
    let (mut c, s) = tcp();
    let (r, w) = pipes();
    let (ua, ub) = UnixStream::pair().unwrap();
    let (da, db) = UnixDatagram::pair().unwrap();
    let e = own(unsafe { eventfd(0, 0) });
    let t = own(unsafe { timerfd_create(1, 0) });
    for fd in [s.as_raw_fd(), r.as_raw_fd(), ub.as_raw_fd(), db.as_raw_fd(), e.as_raw_fd(), t.as_raw_fd()] {
        ep.ctl(ADD, fd, IN);
    }
    let c0 = cpu();
    assert!(ep.wait(2000).is_empty());
    let idle_cpu = cpu() - c0;

    let cs = std::sync::Mutex::new(&mut c);
    let udp = &idle[1000];
    let to = udp.local_addr().unwrap();
    let timed = || {
        let v = [0, 0, 0, 1]; // 1 ns: at once
        assert_eq!(unsafe { timerfd_settime(t.as_raw_fd(), 0, &v, std::ptr::null_mut()) }, 0);
    };
    let times = [
        ("tcp", wake_time(&ep, s.as_raw_fd(), 9, || cs.lock().unwrap().write_all(b"x").unwrap())),
        ("udp", wake_time(&ep, udp.as_raw_fd(), 9, || {
            idle[0].send_to(b"x", to).unwrap();
        })),
        ("pipe", wake_time(&ep, r.as_raw_fd(), 9, || put(w.as_raw_fd(), b"x"))),
        ("unix", wake_time(&ep, ub.as_raw_fd(), 9, || put(ua.as_raw_fd(), b"x"))),
        ("unixgram", wake_time(&ep, db.as_raw_fd(), 9, || put(da.as_raw_fd(), b"x"))),
        ("eventfd", wake_time(&ep, e.as_raw_fd(), 8, || put(e.as_raw_fd(), &1u64.to_le_bytes()))),
        ("timerfd", wake_time(&ep, t.as_raw_fd(), 8, timed)),
    ];
    println!("idle 2 s: {idle_cpu:?} CPU; wake {times:?}");
    // Windows counts whole ticks of 15.6 ms, and a waiter looks 4 times in 2 s: up to 62.5
    assert!(idle_cpu < Duration::from_millis(100), "idle costs {idle_cpu:?}");
    for (n, d) in times {
        assert!(d < Duration::from_millis(5), "{n} took {d:?}");
    }

    // a signal ends the wait at once
    unsafe { signal(10, hit as *const () as usize) };
    let me = unsafe { pthread_self() };
    let (ended, sent) = std::thread::scope(|s| {
        let t = s.spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            unsafe { pthread_kill(me, 10) };
            Instant::now()
        });
        let r = ep.wait(5000);
        assert!(r.is_empty());
        (Instant::now(), t.join().unwrap())
    });
    assert_eq!(HITS.load(SeqCst), 1);
    assert!(ended.saturating_duration_since(sent) < Duration::from_millis(20));
}

/// Another thread changes the interest list while this one waits in it.
fn changes_while_waiting() {
    let ep = Ep::new();
    let after = |f: &(dyn Fn() + Sync)| {
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                f()
            });
            ep.wait(3000)
        })
    };
    let (r, w) = pipes();
    let fd = r.as_raw_fd();
    put(w.as_raw_fd(), b"x");
    assert_eq!(after(&|| ep.ctl(ADD, fd, IN)), [(IN, fd)], "ADD of a ready pipe");
    ep.ctl(MOD, fd, 0);
    assert!(ep.wait(30).is_empty());
    assert_eq!(after(&|| ep.ctl(MOD, fd, IN)), [(IN, fd)], "MOD");
    assert_eq!(take(fd, 9), 1);
    ep.ctl(DEL, fd, 0);

    // a socket added before it is connected (Go, Java)
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    ep.ctl(ADD, l.as_raw_fd(), IN);
    let addr = l.local_addr().unwrap();
    let keep = std::sync::Mutex::new(None);
    let got = after(&|| *keep.lock().unwrap() = Some(TcpStream::connect(addr).unwrap()));
    assert_eq!(got, [(IN, l.as_raw_fd())]);
    let (s, _) = l.accept().unwrap();
    ep.ctl(DEL, l.as_raw_fd(), 0);

    // close in one thread while another waits: the peer sees the end at once
    ep.ctl(ADD, s.as_raw_fd(), IN);
    let mut c = keep.into_inner().unwrap().unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    std::thread::scope(|sc| {
        sc.spawn(|| assert!(ep.wait(400).is_empty()));
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        drop(s);
        assert_eq!(c.read(&mut [0; 4]).unwrap(), 0);
        assert!(t.elapsed() < Duration::from_millis(200), "{:?}", t.elapsed());
    });
}

fn modes() {
    // eventfd as a waker that nobody reads (mio, tokio): every write is an edge
    let ep = Ep::new();
    let e = own(unsafe { eventfd(0, 0x800) });
    let fd = e.as_raw_fd();
    ep.ctl(ADD, fd, IN | ET);
    for _ in 0..3 {
        put(fd, &1u64.to_le_bytes());
        assert_eq!(ep.wait(1000), [(IN, fd)]);
        assert!(ep.wait(20).is_empty(), "one edge per write");
    }
    // a short read empties the pipe and the program waits at once, without EAGAIN
    let (r, w) = pipes();
    let ep = Ep::new();
    ep.ctl(ADD, r.as_raw_fd(), IN | ET);
    for _ in 0..3 {
        put(w.as_raw_fd(), b"ab");
        assert_eq!(ep.wait(1000), [(IN, r.as_raw_fd())]);
        assert_eq!(take(r.as_raw_fd(), 9), 2);
    }
    // ... also when another thread reads while this one waits already
    std::thread::scope(|s| {
        put(w.as_raw_fd(), b"ab");
        assert_eq!(ep.wait(1000).len(), 1);
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(take(r.as_raw_fd(), 9), 2);
            std::thread::sleep(Duration::from_millis(50));
            put(w.as_raw_fd(), b"cd");
        });
        assert_eq!(ep.wait(3000), [(IN, r.as_raw_fd())]);
        assert_eq!(take(r.as_raw_fd(), 9), 2);
    });
    // ONESHOT: silent until MOD
    ep.ctl(MOD, r.as_raw_fd(), IN | ONESHOT);
    put(w.as_raw_fd(), b"a");
    assert_eq!(ep.wait(1000).len(), 1);
    assert!(ep.wait(20).is_empty());
    ep.ctl(MOD, r.as_raw_fd(), IN | ONESHOT);
    assert_eq!(ep.wait(1000).len(), 1);
    // nested: the outer epoll wakes for the inner one
    ep.ctl(MOD, r.as_raw_fd(), IN);
    assert_eq!(take(r.as_raw_fd(), 9), 1);
    let outer = Ep::new();
    outer.ctl(ADD, ep.0.as_raw_fd(), IN);
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            put(w.as_raw_fd(), b"a");
        });
        assert_eq!(outer.wait(3000), [(IN, ep.0.as_raw_fd())]);
    });

    // ET: an edge reports all that is ready, not only what changed
    for (a, b) in [UnixStream::pair().map(|(a, b)| (a.into(), b.into())).unwrap(), {
        let (c, s) = tcp();
        (OwnedFd::from(c), OwnedFd::from(s))
    }] {
        let ep = Ep::new();
        ep.ctl(ADD, a.as_raw_fd(), IN | OUT | ET);
        assert_eq!(ep.wait(1000), [(OUT, a.as_raw_fd())]);
        put(b.as_raw_fd(), b"hi");
        assert_eq!(ep.wait(1000), [(IN | OUT, a.as_raw_fd())]);
        assert!(ep.wait(20).is_empty());
    }

    // TCP: what a half-closed, then fully closed connection reports
    let (c, s) = tcp();
    let ep = Ep::new();
    let fd = s.as_raw_fd();
    ep.ctl(ADD, fd, IN | OUT | RDHUP);
    assert_eq!(ep.wait(1000), [(OUT, fd)]);
    c.shutdown(std::net::Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(ep.wait(1000), [(IN | OUT | RDHUP, fd)]);
    ep.ctl(MOD, fd, 0);
    assert!(ep.wait(30).is_empty(), "half closed is not HUP");
    s.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(ep.wait(1000), [(HUP, fd)]);

    // poll: RDNORM/WRNORM, a bad fd, a negative one; a pipe without reader
    let (r, w) = pipes();
    put(w.as_raw_fd(), b"x");
    let mut p = [(r.as_raw_fd(), 0x40), (w.as_raw_fd(), 0x104), (999, 1), (-1, 1)]
        .map(|(fd, ev)| PollFd { fd, ev, rev: 0x7f });
    assert_eq!(unsafe { poll(p.as_mut_ptr(), 4, 1000) }, 3);
    assert_eq!(p.map(|p| p.rev), [0x40, 0x104, 0x20, 0]);
    drop(r);
    let mut p = [PollFd { fd: w.as_raw_fd(), ev: 0, rev: 0 }];
    assert_eq!(unsafe { poll(p.as_mut_ptr(), 1, 1000) }, 1);
    assert_eq!(p[0].rev as u32, ERR);
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// epoll_ctl: 0 or -errno.
fn ctl(ep: i32, op: i32, fd: i32, events: u32) -> i32 {
    let mut e = Ev { events, data: fd as u64 };
    // SAFETY: a valid event.
    if unsafe { epoll_ctl(ep, op, fd, &mut e) } == 0 { 0 } else { -errno() }
}

fn ready(ep: i32) -> u32 {
    let mut e = [Ev::default(); 4];
    // SAFETY: a valid array of 4.
    let n = unsafe { epoll_wait(ep, e.as_mut_ptr(), 4, 0) };
    assert!(n >= 0, "epoll_wait {}", errno());
    e[..n as usize].iter().fold(0, |m, e| m | e.events)
}

/// The checks of epoll_ctl, edges that only new data makes, eventfd across fork and our
/// own shutdown(SHUT_RD).
fn checks() {
    const EXCL: u32 = 1 << 28;
    let (a, b, c) = (Ep::new(), Ep::new(), Ep::new());
    let (a, b, c) = (a.0.as_raw_fd(), b.0.as_raw_fd(), c.0.as_raw_fd());
    // SAFETY: plain calls.
    let efd = own(unsafe { eventfd(0, 0o4000) });
    let efd = efd.as_raw_fd();
    assert_eq!(ctl(a, ADD, b, IN), 0);
    assert_eq!(ctl(b, ADD, c, IN), 0);
    assert_eq!(ctl(c, ADD, a, IN), -40, "a cycle: ELOOP");
    assert_eq!(ctl(a, ADD, a, IN), -22);
    assert_eq!(ctl(a, ADD, -1, IN), -9);
    assert_eq!(ctl(efd, ADD, a, IN), -22, "not an epoll fd");
    // SAFETY: a bad pointer on purpose.
    assert_eq!((unsafe { epoll_ctl(a, ADD, efd, std::ptr::null_mut()) }, errno()), (-1, 14));
    let file = std::fs::File::create("/tmp/regular").unwrap();
    assert_eq!(ctl(a, MOD, file.as_raw_fd(), IN), -1, "EPERM for every op");
    assert_eq!(ctl(a, MOD, efd, IN | EXCL), -22);
    assert_eq!(ctl(a, ADD, efd, IN | RDHUP | EXCL), -22);
    let d = Ep::new();
    assert_eq!(ctl(a, ADD, d.0.as_raw_fd(), IN | EXCL), -22);
    assert_eq!(ctl(a, ADD, efd, IN | EXCL), 0);
    assert_eq!(ctl(a, MOD, efd, IN), -22);
    assert_eq!(ctl(a, DEL, efd, 0), 0);
    assert_eq!(ctl(a, DEL, efd, 0), -2);
    let mut e = [Ev::default(); 1];
    // SAFETY: the count is refused before the array is used.
    assert_eq!((unsafe { epoll_wait(a, e.as_mut_ptr(), i32::MAX, 0) }, errno()), (-1, 22));
    // SAFETY: a plain call.
    assert_eq!((unsafe { epoll_create(0) }, errno()), (-1, 22));

    // EPOLLET: new data is an edge, a partial read is not
    let (r, w) = pipes();
    let (r, w) = (r.as_raw_fd(), w.as_raw_fd());
    let ep = Ep::new();
    let ep = ep.0.as_raw_fd();
    assert_eq!(ctl(ep, ADD, r, IN | ET), 0);
    put(w, b"ab");
    assert_eq!(ready(ep), IN);
    assert_eq!(ready(ep), 0);
    assert_eq!(take(r, 1), 1);
    assert_eq!(ready(ep), 0, "what is left was reported");
    put(w, b"c");
    assert_eq!(ready(ep), IN);
    assert_eq!(ctl(ep, ADD, efd, IN | ET), 0);
    put(efd, &1u64.to_le_bytes());
    assert_eq!(ready(ep), IN);
    assert_eq!(ready(ep), 0);
    // a waiting thread gets the second write on top of the unread first one
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            put(w, b"d");
        });
        let mut e = [Ev::default(); 4];
        let t = Instant::now();
        // SAFETY: a valid array of 4.
        assert_eq!(unsafe { epoll_wait(ep, e.as_mut_ptr(), 4, 10_000) }, 1);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    });

    // the counter is one for parent and child
    // SAFETY: plain calls.
    let shared = own(unsafe { eventfd(0, 0) });
    let fd = shared.as_raw_fd();
    let ep = Ep::new();
    assert_eq!(ctl(ep.0.as_raw_fd(), ADD, fd, IN), 0);
    // SAFETY: the child only writes and exits.
    let pid = unsafe { fork() };
    if pid == 0 {
        std::thread::sleep(Duration::from_millis(100));
        put(fd, &7u64.to_le_bytes());
        // SAFETY: ends the child.
        unsafe { _exit(0) };
    }
    let mut e = [Ev::default(); 4];
    // SAFETY: a valid array of 4.
    assert_eq!(unsafe { epoll_wait(ep.0.as_raw_fd(), e.as_mut_ptr(), 4, 10_000) }, 1);
    let mut v = [0u8; 8];
    // SAFETY: a buffer of 8.
    assert_eq!(unsafe { sys_read(fd, v.as_mut_ptr(), 8) }, 8);
    assert_eq!(u64::from_le_bytes(v), 7);
    let mut st = 0;
    // SAFETY: plain call.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);

    // our own shutdown(SHUT_RD) is readable and EPOLLRDHUP
    let (s, _peer) = tcp();
    let ep = Ep::new();
    let ep = ep.0.as_raw_fd();
    assert_eq!(ctl(ep, ADD, s.as_raw_fd(), IN | RDHUP), 0);
    assert_eq!(ready(ep), 0);
    s.shutdown(std::net::Shutdown::Read).unwrap();
    assert_eq!(ready(ep), IN | RDHUP);
}

/// As Go and tokio register it: data that was reported (EPOLLET) and stays unread costs a waiter
/// no CPU, also where a message was read in part and a fork child had the socket too.
fn unread_after_an_edge() {
    let (a, b) = UnixStream::pair().unwrap();
    let (c, d) = UnixStream::pair().unwrap();
    let (r, w) = pipes();
    let (s, t) = tcp();
    for (from, to, part) in [
        (a.as_raw_fd(), b.as_raw_fd(), false),
        (c.as_raw_fd(), d.as_raw_fd(), true),
        (w.as_raw_fd(), r.as_raw_fd(), false),
        (s.as_raw_fd(), t.as_raw_fd(), false),
    ] {
        let ep = Ep::new();
        put(from, b"abcdef");
        if part {
            // SAFETY: the child only exits.
            unsafe {
                let pid = fork();
                if pid == 0 {
                    _exit(0);
                }
                assert_eq!(waitpid(pid, std::ptr::null_mut(), 0), pid);
            }
            assert_eq!(take(to, 2), 2);
        }
        ep.ctl(ADD, to, IN | RDHUP | ET);
        assert_eq!(ep.wait(1000), [(IN, to)]);
        let c0 = cpu();
        assert!(ep.wait(500).is_empty());
        let used = cpu() - c0;
        assert!(used < Duration::from_millis(100), "{to}: {used:?} CPU for unread data");
        assert_eq!(take(to, 9), if part { 4 } else { 6 });
    }
}

fn main() {
    modes();
    unread_after_an_edge();
    changes_while_waiting();
    idle_and_latency();
    checks();
    println!("epoll OK");
}
