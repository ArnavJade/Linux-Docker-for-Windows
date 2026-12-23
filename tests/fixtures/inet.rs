// States of internet sockets as Linux has them: shutdown of listeners, of connecting and of
// unconnected sockets, what a blocked call returns then, half-closed and reset connections,
// failed connects, full accept queues, TCP_INFO. Prints "inet OK".

use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::time::{Duration, Instant};

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn bind(fd: i32, a: *const u8, l: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn accept(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn connect(fd: i32, a: *const u8, l: u32) -> i32;
    fn getsockname(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn getpeername(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn setsockopt(fd: i32, l: i32, n: i32, v: *const u8, len: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, n: i32, v: *mut u8, len: *mut u32) -> i32;
    fn send(fd: i32, b: *const u8, n: usize, fl: i32) -> isize;
    fn recv(fd: i32, b: *mut u8, n: usize, fl: i32) -> isize;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn poll(p: *mut PollFd, n: u64, ms: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

const STREAM: i32 = 1;
const DGRAM: i32 = 2;
const NONBLOCK: i32 = 0o4000;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EPIPE: i32 = 32;
const EADDRINUSE: i32 = 98;
const ECONNRESET: i32 = 104;
const EISCONN: i32 = 106;
const ENOTCONN: i32 = 107;
const ECONNREFUSED: i32 = 111;
const EALREADY: i32 = 114;
const EINPROGRESS: i32 = 115;
const DONTWAIT: i32 = 0x40;
const NOSIGNAL: i32 = 0x4000;
const IN: i16 = 1;
const OUT: i16 = 4;
const ERR: i16 = 8;
const HUP: i16 = 0x10;
const RDHUP: i16 = 0x2000;
const ALL: i16 = IN | OUT | RDHUP;
const RD: i32 = 0;
const WR: i32 = 1;
const RDWR: i32 = 2;
// tcpi_state
const ESTABLISHED: u8 = 1;
const FIN_WAIT2: u8 = 5;
const CLOSE: u8 = 7;
const CLOSE_WAIT: u8 = 8;
const LISTEN: u8 = 10;

/// 0 or more = the result, less = -errno.
fn r(v: impl Into<i64>) -> i32 {
    match v.into() {
        -1 => -unsafe { *__errno_location() },
        v => v as i32,
    }
}

#[track_caller]
fn ok(v: impl Into<i64>) -> i32 {
    let v = r(v);
    assert!(v >= 0, "failed: errno {}", -v);
    v
}

fn sa(port: u16) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 2;
    a[2..4].copy_from_slice(&port.to_be_bytes());
    a[4..8].copy_from_slice(&[127, 0, 0, 1]);
    a
}

struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { close(self.0) };
    }
}
impl Fd {
    fn new(ty: i32) -> Fd {
        Fd(ok(unsafe { socket(2, ty, 0) }))
    }
    fn bind(&self, port: u16) -> i32 {
        r(unsafe { bind(self.0, sa(port).as_ptr(), 16) })
    }
    fn port(&self) -> u16 {
        let (mut a, mut l) = ([0u8; 16], 16u32);
        ok(unsafe { getsockname(self.0, a.as_mut_ptr(), &mut l) });
        u16::from_be_bytes([a[2], a[3]])
    }
    fn peer(&self) -> i32 {
        let (mut a, mut l) = ([0u8; 16], 16u32);
        r(unsafe { getpeername(self.0, a.as_mut_ptr(), &mut l) })
    }
    fn listen(&self, n: i32) -> i32 {
        r(unsafe { listen(self.0, n) })
    }
    fn accept(&self) -> Result<Fd, i32> {
        match r(unsafe { accept(self.0, std::ptr::null_mut(), std::ptr::null_mut()) }) {
            e if e < 0 => Err(-e),
            fd => Ok(Fd(fd)),
        }
    }
    fn connect(&self, port: u16) -> i32 {
        r(unsafe { connect(self.0, sa(port).as_ptr(), 16) })
    }
    fn send(&self, n: usize) -> i32 {
        r(unsafe { send(self.0, vec![b'x'; n].as_ptr(), n, NOSIGNAL) } as i64)
    }
    fn recv(&self, flags: i32) -> i32 {
        let mut b = [0u8; 4096];
        r(unsafe { recv(self.0, b.as_mut_ptr(), b.len(), flags) } as i64)
    }
    fn shutdown(&self, how: i32) -> i32 {
        r(unsafe { shutdown(self.0, how) })
    }
    fn set(&self, level: i32, opt: i32, v: i32) -> i32 {
        r(unsafe { setsockopt(self.0, level, opt, v.to_le_bytes().as_ptr(), 4) })
    }
    fn get(&self, level: i32, opt: i32) -> i32 {
        let (mut v, mut l) = (0i32, 4u32);
        ok(unsafe { getsockopt(self.0, level, opt, (&raw mut v).cast(), &mut l) });
        v
    }
    fn error(&self) -> i32 {
        self.get(1, 4)
    }
    fn info(&self) -> [u8; 104] {
        let (mut v, mut l) = ([0u8; 104], 104u32);
        ok(unsafe { getsockopt(self.0, 6, 11, v.as_mut_ptr(), &mut l) });
        v
    }
    fn state(&self) -> u8 {
        self.info()[0]
    }
    /// The state once it is `want`, or after a second.
    fn state_soon(&self, want: u8) -> u8 {
        for _ in 0..100 {
            if self.state() == want {
                break;
            }
            nap(10);
        }
        self.state()
    }
    fn poll(&self, events: i16, ms: i32) -> i16 {
        let mut p = PollFd {
            fd: self.0,
            events,
            revents: 0,
        };
        ok(unsafe { poll(&mut p, 1, ms) });
        p.revents
    }
    /// close() that sends a reset.
    fn reset(self) {
        let linger = [1i32, 0];
        ok(unsafe { setsockopt(self.0, 1, 13, linger.as_ptr().cast(), 8) });
    }
}

fn nap(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn listener(backlog: i32) -> (Fd, u16) {
    let l = Fd::new(STREAM);
    ok(l.bind(0));
    ok(l.listen(backlog));
    let p = l.port();
    (l, p)
}

/// (client, accepted)
fn pair() -> (Fd, Fd) {
    let (l, p) = listener(5);
    let c = Fd::new(STREAM);
    ok(c.connect(p));
    (c, l.accept().unwrap())
}

/// What `call` returns when `then` runs while it is blocked.
fn blocked<T>(call: impl FnOnce() -> i32 + Send, then: impl FnOnce() -> T) -> i32 {
    let got = AtomicI32::new(i32::MAX);
    let g = &got;
    let t0 = Instant::now();
    std::thread::scope(|s| {
        s.spawn(move || g.store(call(), SeqCst));
        nap(100);
        assert_eq!(got.load(SeqCst), i32::MAX, "did not block");
        then();
    });
    assert!(t0.elapsed() < Duration::from_secs(3), "woke late");
    got.load(SeqCst)
}

fn listeners() {
    // listen() on a socket without a name takes a free port of any address
    let l = Fd::new(STREAM);
    assert_eq!(l.port(), 0);
    ok(l.listen(1));
    let c = Fd::new(STREAM);
    ok(c.connect(l.port()));
    drop(l.accept().unwrap());

    let (l, p) = listener(5);
    assert_eq!(l.recv(0), -ENOTCONN);
    assert_eq!(l.connect(p), -EISCONN);
    ok(l.shutdown(WR)); // nothing happens
    let c = Fd::new(STREAM);
    ok(c.connect(p));
    let a = l.accept().unwrap();
    // SHUT_RD: no listener any more, but the name stays taken
    ok(l.shutdown(RD));
    assert_eq!(l.accept().err(), Some(EINVAL));
    assert_eq!((l.get(1, 30), l.state()), (0, CLOSE));
    assert_eq!(l.shutdown(RD), -ENOTCONN);
    assert_eq!(Fd::new(STREAM).bind(p), -EADDRINUSE);
    assert_eq!(Fd::new(STREAM).connect(p), -ECONNREFUSED);
    ok(c.send(3)); // what was accepted lives on
    assert_eq!(a.recv(0), 3);
    ok(l.listen(5));
    let c = Fd::new(STREAM);
    ok(c.connect(l.port()));
    drop(l.accept().unwrap());
    // a blocked accept ends, and so does a blocked poll
    let end = || ok(l.shutdown(RDWR));
    assert_eq!(blocked(|| l.accept().map_or_else(|e| -e, |_| 0), end), -EINVAL);
    let (l, _) = listener(5);
    let end = || ok(l.shutdown(RD));
    assert_eq!(blocked(|| l.poll(IN, 5000) as i32, end), HUP as i32);
    // who waits to be accepted is reset
    let (l, p) = listener(5);
    let c = Fd::new(STREAM);
    ok(c.connect(p));
    ok(l.shutdown(RD));
    assert_eq!(c.poll(0, 2000), HUP | ERR);
    assert_eq!((c.recv(0), c.recv(0)), (-ECONNRESET, 0));
}

fn connects() {
    let c = Fd::new(STREAM);
    assert_eq!((c.poll(ALL, 0), c.state()), (OUT | HUP, CLOSE));
    assert_eq!((c.recv(0), c.send(1)), (-ENOTCONN, -EPIPE));
    // refused: told once, and the same socket may try again
    let l = Fd::new(STREAM);
    ok(l.bind(0));
    let p = l.port();
    for _ in 0..2 {
        assert_eq!(c.connect(p), -ECONNREFUSED);
        assert_eq!((c.error(), c.peer()), (0, -ENOTCONN));
    }
    let n = Fd::new(STREAM | NONBLOCK);
    assert_eq!(n.connect(p), -EINPROGRESS);
    assert_eq!(n.poll(ALL, 5000), IN | OUT | RDHUP | HUP | ERR);
    assert_eq!((n.recv(0), n.recv(0), n.error()), (-ECONNREFUSED, 0, 0));
    assert_eq!(n.poll(ALL, 0), IN | OUT | RDHUP | HUP);
    assert_eq!(n.connect(p), -103); // ECONNABORTED: the reason was told already
    ok(l.listen(5));
    ok(c.connect(p));
    assert_eq!(c.connect(p), -EISCONN);
    let a = l.accept().unwrap();
    ok(c.send(2));
    assert_eq!(a.recv(0), 2);
    // connected meanwhile: one more connect() says so, the next is an error
    assert_eq!(n.connect(p), -EINPROGRESS);
    assert_eq!(n.poll(OUT, 5000), OUT);
    assert_eq!((n.connect(p), n.connect(p)), (0, -EISCONN));
    // connect to AF_UNSPEC ends the connection
    let a = l.accept().unwrap();
    ok(unsafe { connect(n.0, [0u8; 16].as_ptr(), 16) });
    assert_eq!((n.state(), n.peer()), (CLOSE, -ENOTCONN));
    assert_eq!(a.recv(0), -ECONNRESET);
    assert_eq!(n.connect(p), -EINPROGRESS);
    assert_eq!(n.poll(OUT, 5000), OUT);
}

/// More connections than the queue takes wait until there is room.
fn full_queue() {
    let (l, p) = listener(1);
    let c: Vec<Fd> = (0..2).map(|_| Fd::new(STREAM)).collect();
    c.iter().for_each(|c| drop(ok(c.connect(p))));
    nap(50);
    let n = Fd::new(STREAM | NONBLOCK);
    assert_eq!(n.connect(p), -EINPROGRESS);
    if n.poll(ALL, 200) != 0 {
        return; // this kernel answers although the queue is full
    }
    assert_eq!((n.connect(p), n.recv(0)), (-EALREADY, -EAGAIN));
    let a: Vec<Fd> = (0..2).map(|_| l.accept().unwrap()).collect();
    assert_eq!(n.poll(OUT, 5000), OUT);
    ok(n.send(7));
    assert_eq!(l.accept().unwrap().recv(0), 7);
    drop(a);
    // shutdown() of one that still waits ends the attempt
    let c: Vec<Fd> = (0..2).map(|_| Fd::new(STREAM)).collect();
    c.iter().for_each(|c| drop(ok(c.connect(p))));
    for how in [RD, WR, RDWR] {
        let n = Fd::new(STREAM | NONBLOCK);
        assert_eq!(n.connect(p), -EINPROGRESS);
        ok(n.shutdown(how));
        assert_eq!((n.state(), n.poll(ALL, 0)), (CLOSE, OUT | HUP));
    }
    let n = Fd::new(STREAM | NONBLOCK);
    assert_eq!(n.connect(p), -EINPROGRESS);
    drop(l);
    assert_eq!(n.poll(0, 5000), HUP | ERR);
    assert_eq!(n.recv(0), -ECONNREFUSED);
}

fn half_closed() {
    let (c, a) = pair();
    // SHUT_RD is not seen by the peer; what came and what comes can be read
    ok(c.send(10));
    assert_eq!(a.poll(IN, 2000), IN);
    ok(a.shutdown(RD));
    assert_eq!(a.poll(ALL, 0), IN | OUT | RDHUP);
    assert_eq!(c.poll(IN | RDHUP, 100), 0);
    assert_eq!((a.recv(0), a.recv(0), a.recv(DONTWAIT)), (10, 0, 0));
    ok(c.send(4));
    nap(50);
    assert_eq!((a.recv(0), a.recv(0)), (4, 0));
    // it ends a blocked read, SHUT_WR a blocked write
    let end = || ok(c.shutdown(RD));
    assert_eq!(blocked(|| c.recv(0), end), 0);
    let end = || ok(a.shutdown(WR));
    let fill = || loop {
        match a.send(1 << 20) {
            n if n < 0 => return n,
            _ => {}
        }
    };
    assert_eq!(blocked(fill, end), -EPIPE);

    let (c, a) = pair();
    assert_eq!((c.state(), a.state()), (ESTABLISHED, ESTABLISHED));
    let i = c.info();
    let word = |at: usize| u32::from_le_bytes(i[at..at + 4].try_into().unwrap());
    assert!(word(8) > 0 && word(16) > 0 && word(80) > 0, "rto, mss, cwnd: {i:?}");
    ok(c.shutdown(WR));
    assert_eq!((c.state_soon(FIN_WAIT2), a.state_soon(CLOSE_WAIT)), (FIN_WAIT2, CLOSE_WAIT));
    assert_eq!(a.recv(0), 0);
    ok(a.send(1));
    assert_eq!((c.recv(0), c.send(1)), (1, -EPIPE));
    ok(a.shutdown(WR));
    assert_eq!((c.state_soon(CLOSE), a.state_soon(CLOSE)), (CLOSE, CLOSE));
    assert_eq!((a.shutdown(WR), a.peer()), (-ENOTCONN, -ENOTCONN));
}

fn resets() {
    // by a close with unread data
    let (c, a) = pair();
    ok(c.send(10));
    assert_eq!(a.poll(IN, 2000), IN);
    drop(a);
    assert_eq!(c.poll(ALL, 2000), IN | OUT | RDHUP | HUP | ERR);
    assert_eq!((c.recv(0), c.recv(0), c.send(1)), (-ECONNRESET, 0, -EPIPE));
    // of a connection whose peer had closed: end of file, but no writing
    let (c, a) = pair();
    drop(c);
    ok(a.send(4));
    nap(100);
    assert_eq!((a.send(4), a.recv(0), a.recv(0)), (-EPIPE, 0, 0));
    // before it was accepted
    let (l, p) = listener(5);
    let c = Fd::new(STREAM);
    ok(c.connect(p));
    c.reset();
    let a = l.accept().unwrap();
    assert_eq!(a.poll(IN, 2000), IN | HUP | ERR);
    assert_eq!((a.error(), a.error(), a.peer()), (ECONNRESET, 0, -ENOTCONN));
    // SO_LINGER does not lose the connection's end
    let (c, a) = pair();
    let linger = [1i32, 5];
    ok(unsafe { setsockopt(c.0, 1, 13, linger.as_ptr().cast(), 8) });
    ok(c.send(10));
    let t0 = Instant::now();
    drop(c);
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!((a.recv(0), a.recv(0)), (10, 0));
}

/// The name of a connection stays taken for a while on the side that closed first.
fn left_names() {
    for reuse in [0, 1] {
        for active in [true, false] {
            let l = Fd::new(STREAM);
            ok(l.set(1, 2, reuse));
            ok(l.bind(0));
            ok(l.listen(5));
            let c = Fd::new(STREAM);
            ok(c.connect(l.port()));
            let a = l.accept().unwrap();
            let (lp, cp) = (l.port(), c.port());
            drop(l);
            let (first, second) = if active { (c, a) } else { (a, c) };
            ok(first.shutdown(WR));
            assert_eq!(second.recv(0), 0);
            ok(second.shutdown(WR));
            assert_eq!(first.recv(0), 0);
            nap(50);
            drop((first, second));
            let bind = |port, reuse| {
                let s = Fd::new(STREAM);
                ok(s.set(1, 2, reuse));
                s.bind(port)
            };
            if active {
                assert_eq!((bind(cp, 0), bind(cp, 1)), (-EADDRINUSE, -EADDRINUSE));
                ok(bind(lp, 0));
            } else {
                assert_eq!(bind(lp, 0), -EADDRINUSE);
                assert_eq!(bind(lp, 1), if reuse == 1 { 0 } else { -EADDRINUSE });
                ok(bind(cp, 0));
            }
        }
    }
    // FIN_WAIT2 ends after TCP_LINGER2
    let (l, p) = listener(5);
    let c = Fd::new(STREAM);
    ok(c.set(6, 8, 1));
    ok(c.connect(p));
    let _a = l.accept().unwrap();
    let cp = c.port();
    drop(c);
    let c = Fd::new(STREAM);
    assert_eq!(c.bind(cp), -EADDRINUSE);
    let t0 = Instant::now();
    while c.bind(cp) != 0 {
        assert!(t0.elapsed() < Duration::from_secs(8));
        nap(100);
    }
    // the same connection twice
    let (c, d) = (Fd::new(STREAM), Fd::new(STREAM));
    ok(c.set(1, 2, 1));
    ok(d.set(1, 2, 1));
    ok(c.connect(p));
    ok(d.bind(c.port()));
    assert_eq!(d.connect(p), -99); // EADDRNOTAVAIL
}

fn datagrams() {
    let (u, v) = (Fd::new(DGRAM), Fd::new(DGRAM));
    ok(u.bind(0));
    ok(v.bind(0));
    // not connected: ENOTCONN, but whoever is blocked in recv wakes up
    let end = || assert_eq!(u.shutdown(RD), -ENOTCONN);
    assert_eq!(blocked(|| u.recv(0), end), 0);
    assert_eq!((u.recv(DONTWAIT), u.recv(0)), (-EAGAIN, 0));
    let u = Fd::new(DGRAM);
    assert_eq!(u.shutdown(WR), -ENOTCONN);
    assert_eq!(u.send(1), -89); // EDESTADDRREQ
    let u = Fd::new(DGRAM);
    ok(u.connect(v.port()));
    ok(v.connect(u.port()));
    assert_eq!(u.recv(DONTWAIT), -EAGAIN);
    let end = || ok(u.shutdown(RD));
    assert_eq!(blocked(|| u.recv(0), end), 0);
    assert_eq!(u.poll(ALL, 0), IN | OUT | RDHUP);
    ok(u.shutdown(WR));
    assert_eq!((u.send(1), u.poll(ALL, 0)), (-EPIPE, IN | OUT | RDHUP | HUP));
    // what came before can still be read
    let w = Fd::new(DGRAM);
    ok(w.connect(v.port()));
    ok(v.connect(w.port()));
    ok(w.send(5));
    assert_eq!(v.poll(IN, 2000), IN);
    ok(v.shutdown(RD));
    assert_eq!((v.recv(0), v.recv(DONTWAIT)), (5, -EAGAIN));
}

fn main() {
    listeners();
    connects();
    full_queue();
    half_closed();
    resets();
    left_names();
    datagrams();
    println!("inet OK");
}
