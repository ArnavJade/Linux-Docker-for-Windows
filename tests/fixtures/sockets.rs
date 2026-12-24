// Socket arguments and options as Linux has them: connect and sendto to 0.0.0.0 and ::, the
// errors of socket, socketpair, bind, accept, getsockname and get/setsockopt, options that read
// back, multicast membership, MSG_MORE, SO_REUSEPORT, AF_UNIX autobind. Prints "sockets OK".

unsafe extern "C" {
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn bind(fd: i32, a: *const u8, l: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn accept(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn connect(fd: i32, a: *const u8, l: u32) -> i32;
    fn getsockname(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn getpeername(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn setsockopt(fd: i32, l: i32, n: i32, v: *const u8, len: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, n: i32, v: *mut u8, len: *mut u32) -> i32;
    fn send(fd: i32, b: *const u8, n: usize, fl: i32) -> isize;
    fn sendto(fd: i32, b: *const u8, n: usize, fl: i32, a: *const u8, l: u32) -> isize;
    fn recv(fd: i32, b: *mut u8, n: usize, fl: i32) -> isize;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn syscall(nr: i64, ...) -> i64;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
}

const INET: i32 = 2;
const INET6: i32 = 10;
const STREAM: i32 = 1;
const DGRAM: i32 = 2;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const EPROTONOSUPPORT: i32 = 93;
const ENOPROTOOPT: i32 = 92;
const EOPNOTSUPP: i32 = 95;
const EAFNOSUPPORT: i32 = 97;
const EADDRINUSE: i32 = 98;
const EADDRNOTAVAIL: i32 = 99;
const ENOTCONN: i32 = 107;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_MORE: i32 = 0x8000;

#[track_caller]
fn ok(r: impl Into<i64>) -> i64 {
    let r = r.into();
    assert!(r >= 0, "failed: errno {}", unsafe { *__errno_location() });
    r
}

#[track_caller]
fn fails(r: impl Into<i64>, errno: i32) {
    let r = r.into();
    let e = unsafe { *__errno_location() };
    assert!(r == -1 && e == errno, "got {r}, errno {e}, wanted {errno}");
}

/// sockaddr_in / sockaddr_in6 with `ip` (4 or 16 bytes) and `port`.
fn sa(ip: &[u8], port: u16) -> Vec<u8> {
    let v4 = ip.len() == 4;
    let mut a = vec![0u8; if v4 { 16 } else { 28 }];
    a[0] = if v4 { 2 } else { 10 };
    a[2..4].copy_from_slice(&port.to_be_bytes());
    let at = if v4 { 4 } else { 8 };
    a[at..at + ip.len()].copy_from_slice(ip);
    a
}

fn name(fd: i32, peer: bool) -> Vec<u8> {
    let mut a = vec![0u8; 128];
    let mut l = 128u32;
    ok(unsafe {
        if peer {
            getpeername(fd, a.as_mut_ptr(), &mut l)
        } else {
            getsockname(fd, a.as_mut_ptr(), &mut l)
        }
    });
    a.truncate(l as usize);
    a
}

fn port(fd: i32) -> u16 {
    let a = name(fd, false);
    u16::from_be_bytes([a[2], a[3]])
}

fn set(fd: i32, level: i32, opt: i32, v: i32) -> i32 {
    unsafe { setsockopt(fd, level, opt, v.to_le_bytes().as_ptr(), 4) }
}

fn get(fd: i32, level: i32, opt: i32) -> i32 {
    let (mut v, mut l) = (0i32, 4u32);
    ok(unsafe { getsockopt(fd, level, opt, (&raw mut v).cast(), &mut l) });
    v
}

/// A bound (and for STREAM listening) socket on the wildcard address.
fn server(domain: i32, ty: i32) -> (i32, u16) {
    let fd = ok(unsafe { socket(domain, ty, 0) }) as i32;
    let any = if domain == INET {
        sa(&[0; 4], 0)
    } else {
        sa(&[0; 16], 0)
    };
    ok(unsafe { bind(fd, any.as_ptr(), any.len() as u32) });
    if ty == STREAM {
        ok(unsafe { listen(fd, 8) });
    }
    (fd, port(fd))
}

/// A connected TCP pair: (client, accepted, listener).
fn pair() -> (i32, i32, i32) {
    let (l, p) = server(INET, STREAM);
    let c = ok(unsafe { socket(INET, STREAM, 0) }) as i32;
    let to = sa(&[127, 0, 0, 1], p);
    ok(unsafe { connect(c, to.as_ptr(), 16) });
    let a = ok(unsafe { accept(l, std::ptr::null_mut(), std::ptr::null_mut()) }) as i32;
    (c, a, l)
}

fn read_all(fd: i32, want: usize) -> usize {
    let mut b = [0u8; 256];
    let mut got = 0;
    while got < want {
        got += ok(unsafe { recv(fd, b.as_mut_ptr(), b.len(), 0) } as i64) as usize;
    }
    got
}

fn to_self() {
    // 0.0.0.0 and :: mean this host, for TCP and UDP
    for (domain, any, here) in [
        (INET, vec![0u8; 4], {
            let mut a = vec![127, 0, 0, 0];
            a[3] = 1;
            a
        }),
        (INET6, vec![0u8; 16], {
            let mut a = vec![0u8; 16];
            a[15] = 1;
            a
        }),
    ] {
        let (l, p) = server(domain, STREAM);
        let c = ok(unsafe { socket(domain, STREAM, 0) }) as i32;
        let to = sa(&any, p);
        ok(unsafe { connect(c, to.as_ptr(), to.len() as u32) });
        assert_eq!(name(c, true), sa(&here, p));
        let a = ok(unsafe { accept(l, std::ptr::null_mut(), std::ptr::null_mut()) }) as i32;
        ok(unsafe { send(c, b"x".as_ptr(), 1, 0) } as i64);
        assert_eq!(read_all(a, 1), 1);
        let (u, up) = server(domain, DGRAM);
        let s = ok(unsafe { socket(domain, DGRAM, 0) }) as i32;
        let to = sa(&any, up);
        ok(unsafe { sendto(s, b"yz".as_ptr(), 2, 0, to.as_ptr(), to.len() as u32) } as i64);
        assert_eq!(read_all(u, 2), 2);
        for fd in [l, c, a, u, s] {
            unsafe { close(fd) };
        }
    }
}

fn arguments() {
    unsafe {
        fails(socket(0, STREAM, 0), EAFNOSUPPORT);
        fails(socket(INET, 75, 0), EINVAL);
        fails(socket(INET, 3, 0), EPROTONOSUPPORT); // raw without a protocol
        fails(socket(INET, STREAM, 17), EPROTONOSUPPORT);
        fails(socket(INET, DGRAM, 6), EPROTONOSUPPORT);
        ok(socket(INET, DGRAM, 17));
        let mut sv = [0i32; 2];
        fails(socketpair(INET, DGRAM, 17, sv.as_mut_ptr()), EOPNOTSUPP);
        fails(socketpair(INET, STREAM, 6, sv.as_mut_ptr()), EOPNOTSUPP);
        fails(socketpair(INET, STREAM, 1, sv.as_mut_ptr()), EPROTONOSUPPORT);
        fails(socketpair(1, STREAM, 0, std::ptr::null_mut()), EFAULT);

        let t = socket(INET, STREAM, 0);
        let a = sa(&[0; 4], 0);
        fails(bind(t, a.as_ptr(), 3), EINVAL);
        let mut unix = [0u8; 110];
        unix[0] = 1;
        unix[2] = b'.';
        fails(bind(t, unix.as_ptr(), 110), EAFNOSUPPORT);
        ok(bind(t, a.as_ptr(), 16));
        fails(accept(t, std::ptr::null_mut(), std::ptr::null_mut()), EINVAL);
        let u = socket(INET, DGRAM, 0);
        fails(accept(u, std::ptr::null_mut(), std::ptr::null_mut()), EOPNOTSUPP);
        // open(2) itself: musl counts O_PATH as an access mode, which std strips
        let dir = ok(syscall(2, b"/\0".as_ptr(), 0o10000000)) as i32;
        fails(
            accept(dir, std::ptr::null_mut(), std::ptr::null_mut()),
            EBADF,
        );

        let mut b = [0u8; 128];
        let (mut l, mut neg) = (16u32, u32::MAX);
        fails(getsockname(t, std::ptr::null_mut(), &mut l), EFAULT);
        fails(getsockname(t, b.as_mut_ptr(), std::ptr::null_mut()), EFAULT);
        fails(getsockname(t, b.as_mut_ptr(), 1 as *mut u32), EFAULT);
        fails(getsockname(t, b.as_mut_ptr(), &mut neg), EINVAL);
        fails(getpeername(t, b.as_mut_ptr(), &mut l), ENOTCONN);

        fails(shutdown(t, 3), EINVAL);
        fails(shutdown(t, 0), ENOTCONN);
        fails(recv(t, b.as_mut_ptr(), 4, 0x2000 | MSG_DONTWAIT) as i64, EAGAIN); // MSG_ERRQUEUE
    }
    // urgent data that never came
    let (c, a, l) = pair();
    let mut b = [0u8; 8];
    fails(unsafe { recv(a, b.as_mut_ptr(), 8, 1) } as i64, EINVAL);
    for fd in [c, a, l] {
        unsafe { close(fd) };
    }
}

fn options() {
    let t = ok(unsafe { socket(INET, STREAM, 0) }) as i32;
    let u = ok(unsafe { socket(INET, DGRAM, 0) }) as i32;
    for (level, opt, value, back) in [
        (1, 2, 5, 1),      // SO_REUSEADDR
        (1, 15, 1, 1),     // SO_REUSEPORT
        (1, 9, 1, 1),      // SO_KEEPALIVE
        (1, 7, 8192, 16384), // SO_SNDBUF: doubled
        (1, 8, 8192, 16384), // SO_RCVBUF
        (1, 18, 7, 7),     // SO_RCVLOWAT
        (0, 2, 33, 33),    // IP_TTL
        (0, 11, 1, 1),     // IP_RECVERR
        (6, 1, 1, 1),      // TCP_NODELAY
        (6, 3, 1, 1),      // TCP_CORK
        (6, 4, 100, 100),  // TCP_KEEPIDLE
        (6, 5, 10, 10),    // TCP_KEEPINTVL
        (6, 6, 4, 4),      // TCP_KEEPCNT
    ] {
        ok(set(t, level, opt, value));
        assert_eq!(get(t, level, opt), back, "option {level}/{opt}");
    }
    assert_eq!(get(u, 1, 3), DGRAM);
    assert_eq!(get(t, 1, 38), 6);
    assert_eq!(get(t, 1, 39), INET);
    let linger = [1i32, 3];
    ok(unsafe { setsockopt(t, 1, 13, linger.as_ptr().cast(), 8) });
    let (mut got, mut len) = ([0i32; 2], 8u32);
    ok(unsafe { getsockopt(t, 1, 13, got.as_mut_ptr().cast(), &mut len) });
    assert_eq!((got, len), (linger, 8));

    fails(set(t, 500, 10, 1), ENOPROTOOPT);
    fails(set(t, 17, 10, 1), ENOPROTOOPT);
    fails(set(t, 0, -1, 1), ENOPROTOOPT);
    fails(set(t, 6, -1, 1), ENOPROTOOPT);
    let v = 1i32.to_le_bytes();
    unsafe {
        fails(setsockopt(t, 1, 10, std::ptr::null(), 4), EFAULT);
        fails(setsockopt(t, 1, 10, v.as_ptr(), 0), EINVAL);
        let mut b = [0u8; 4];
        let (mut l, mut neg) = (4u32, u32::MAX);
        fails(getsockopt(t, 500, 10, b.as_mut_ptr(), &mut l), EOPNOTSUPP);
        fails(getsockopt(t, 17, 10, b.as_mut_ptr(), &mut l), EOPNOTSUPP);
        fails(getsockopt(t, 0, -1, b.as_mut_ptr(), &mut l), ENOPROTOOPT);
        fails(getsockopt(t, 6, -1, b.as_mut_ptr(), &mut l), ENOPROTOOPT);
        fails(getsockopt(t, 1, 10, std::ptr::null_mut(), &mut l), EFAULT);
        fails(getsockopt(t, 1, 10, b.as_mut_ptr(), std::ptr::null_mut()), EFAULT);
        fails(getsockopt(t, 1, 10, b.as_mut_ptr(), &mut neg), EINVAL);
    }
    unsafe {
        close(t);
        close(u);
    }
}

fn inherited() {
    let (l, p) = server(INET, STREAM);
    ok(set(l, 6, 1, 1));
    // MCAST_JOIN_GROUP: {interface 1 (lo), sockaddr_storage with 224.0.0.0}
    let mut req = [0u8; 136];
    req[0] = 1;
    req[8] = 2;
    req[12] = 224;
    ok(unsafe { setsockopt(l, 0, 42, req.as_ptr(), 136) });
    let c = ok(unsafe { socket(INET, STREAM, 0) }) as i32;
    let to = sa(&[127, 0, 0, 1], p);
    ok(unsafe { connect(c, to.as_ptr(), 16) });
    let a = ok(unsafe { accept(l, std::ptr::null_mut(), std::ptr::null_mut()) }) as i32;
    assert_eq!(get(a, 6, 1), 1, "accept() keeps the listener's options");
    fails(unsafe { setsockopt(a, 0, 45, req.as_ptr(), 136) }, EADDRNOTAVAIL);
    ok(unsafe { setsockopt(l, 0, 45, req.as_ptr(), 136) });
    // and a forked child sees them
    let pid = ok(unsafe { fork() }) as i32;
    if pid == 0 {
        unsafe { _exit(if get(a, 6, 1) == 1 { 0 } else { 1 }) };
    }
    let mut st = 0;
    ok(unsafe { waitpid(pid, &mut st, 0) });
    assert_eq!(st, 0);
    for fd in [l, c, a] {
        unsafe { close(fd) };
    }
}

fn corked() {
    // MSG_MORE holds data back until a send without it: for UDP it is one datagram
    let (c, a, l) = pair();
    let mut b = [0u8; 64];
    ok(unsafe { send(c, [1u8; 16].as_ptr(), 16, MSG_MORE) } as i64);
    fails(unsafe { recv(a, b.as_mut_ptr(), 64, MSG_DONTWAIT) } as i64, EAGAIN);
    ok(unsafe { send(c, [2u8; 1].as_ptr(), 1, 0) } as i64);
    assert_eq!(read_all(a, 17), 17);
    // TCP_CORK: held until taken out
    ok(set(c, 6, 3, 1));
    ok(unsafe { send(c, b"abc".as_ptr(), 3, 0) } as i64);
    ok(set(c, 6, 3, 0));
    assert_eq!(read_all(a, 3), 3);
    for fd in [c, a, l] {
        unsafe { close(fd) };
    }
    let (u, p) = server(INET, DGRAM);
    let s = ok(unsafe { socket(INET, DGRAM, 0) }) as i32;
    let to = sa(&[127, 0, 0, 1], p);
    ok(unsafe { sendto(s, b"one ".as_ptr(), 4, MSG_MORE, to.as_ptr(), 16) } as i64);
    fails(unsafe { recv(u, b.as_mut_ptr(), 64, MSG_DONTWAIT) } as i64, EAGAIN);
    ok(unsafe { sendto(s, b"datagram".as_ptr(), 8, 0, to.as_ptr(), 16) } as i64);
    assert_eq!(ok(unsafe { recv(u, b.as_mut_ptr(), 64, 0) } as i64), 12);
    assert_eq!(&b[..12], b"one datagram");
    for fd in [u, s] {
        unsafe { close(fd) };
    }
}

fn shared_ports() {
    for (ty, opt) in [(STREAM, 15), (DGRAM, 2)] {
        let one = ok(unsafe { socket(INET, ty, 0) }) as i32;
        ok(set(one, 1, opt, 1));
        let a = sa(&[127, 0, 0, 1], 0);
        ok(unsafe { bind(one, a.as_ptr(), 16) });
        let a = sa(&[127, 0, 0, 1], port(one));
        let two = ok(unsafe { socket(INET, ty, 0) }) as i32;
        fails(unsafe { bind(two, a.as_ptr(), 16) }, EADDRINUSE);
        ok(set(two, 1, opt, 1));
        ok(unsafe { bind(two, a.as_ptr(), 16) });
        if ty == STREAM {
            ok(unsafe { listen(one, 4) });
            ok(unsafe { listen(two, 4) });
        }
        for fd in [one, two] {
            unsafe { close(fd) };
        }
    }
}

fn autobind() {
    // bind() with the family alone takes a free abstract name: \0 and 5 hex digits
    let fd = ok(unsafe { socket(1, DGRAM, 0) }) as i32;
    ok(unsafe { bind(fd, [1u8, 0].as_ptr(), 2) });
    let a = name(fd, false);
    assert_eq!((a.len(), a[2]), (8, 0));
    assert!(a[3..].iter().all(u8::is_ascii_hexdigit), "{a:?}");
    let s = ok(unsafe { socket(1, DGRAM, 0) }) as i32;
    ok(unsafe { sendto(s, b"hi".as_ptr(), 2, 0, a.as_ptr(), a.len() as u32) } as i64);
    assert_eq!(read_all(fd, 2), 2);
}

/// A netlink route dump: NLMSG_DONE is its own datagram, a zero length MSG_TRUNC receive says
/// how long each one is, and a request can be spliced in from a pipe.
fn netlink() {
    const TRUNC: i32 = 0x20;
    let fd = ok(unsafe { socket(16, 3, 0) }) as i32;
    // struct nlmsghdr + rtgenmsg: RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP
    let mut req = [0u8; 64]; // more than the request: zeros behind it are ignored
    req[0] = 20;
    req[4] = 22;
    req[6..8].copy_from_slice(&0x301u16.to_le_bytes());
    let dump = |first: &mut dyn FnMut()| {
        first();
        let mut lens = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            // SAFETY: a zero length receive touches no buffer.
            let full = ok(unsafe { recv(fd, buf.as_mut_ptr(), 0, TRUNC | 2) } as i64); // MSG_PEEK
            // SAFETY: valid buffer.
            let n = ok(unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) } as i64);
            assert_eq!(full, n, "MSG_TRUNC length");
            lens.push(n);
            if u16::from_le_bytes([buf[4], buf[5]]) == 3 {
                return lens; // NLMSG_DONE starts its datagram
            }
        }
    };
    let lens = dump(&mut || {
        // SAFETY: valid buffer.
        ok(unsafe { send(fd, req.as_ptr(), 64, 0) } as i64);
    });
    assert!(lens.len() >= 2 && lens[0] != lens[lens.len() - 1], "{lens:?}");
    let mut p = [0i32; 2];
    ok(unsafe { syscall(293, p.as_mut_ptr(), 0) }); // pipe2
    dump(&mut || {
        // SAFETY: valid fds and buffer; splice(2) without offsets.
        unsafe {
            ok(syscall(1, p[1], req.as_ptr(), 20usize)); // write
            assert_eq!(syscall(275, p[0], 0usize, fd, 0usize, 21usize, 0), 20, "splice");
        }
    });
    // SAFETY: our fds.
    unsafe { (close(fd), close(p[0]), close(p[1])) };
}

/// recvmsg() and recvfrom() of a datagram larger than the buffer.
fn truncated_datagrams() {
    const TRUNC: i32 = 0x20;
    const PEEK: i32 = 2;
    let r = ok(unsafe { socket(INET, DGRAM, 0) }) as i32;
    let mut a = sa(&[127, 0, 0, 1], 0);
    let mut len = a.len() as u32;
    // SAFETY: a valid sockaddr_in of `len` bytes.
    unsafe {
        ok(bind(r, a.as_ptr(), len));
        ok(getsockname(r, a.as_mut_ptr(), &mut len));
    }
    // (result, msg_flags) with `room` bytes of buffer
    let msg = |room: usize, fl: i32| {
        let mut buf = [0u8; 16];
        let mut iov = [buf.as_mut_ptr() as usize, room];
        // struct msghdr: name, namelen, iov, iovlen, control, controllen, flags
        let mut m = [0u64, 0, iov.as_mut_ptr() as u64, 1, 0, 0, u64::MAX];
        // SAFETY: m points at valid locals.
        let n = ok(unsafe { syscall(47, r as i64, m.as_mut_ptr(), fl as i64) });
        (n, m[6] as u32 as i32)
    };
    // SAFETY: valid buffer and sockaddr_in.
    let put = || ok(unsafe { sendto(r, b"0123456789".as_ptr(), 10, 0, a.as_ptr(), len) } as i64);
    put();
    assert_eq!(msg(0, TRUNC | PEEK), (10, TRUNC));
    assert_eq!(msg(4, PEEK), (4, TRUNC));
    assert_eq!(msg(16, TRUNC | PEEK), (10, 0));
    assert_eq!(msg(4, TRUNC), (10, TRUNC));
    put();
    assert_eq!(msg(4, 0), (4, TRUNC));
    put();
    let mut buf = [0u8; 4];
    // SAFETY: valid buffer.
    assert_eq!(ok(unsafe { recv(r, buf.as_mut_ptr(), 4, TRUNC) } as i64), 10);
    assert_eq!(&buf, b"0123");
    // SAFETY: our fd.
    unsafe { close(r) };
}

fn main() {
    truncated_datagrams();
    netlink();
    to_self();
    arguments();
    options();
    inherited();
    corked();
    shared_ports();
    autobind();
    println!("sockets OK");
}
