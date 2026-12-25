// Network fixture: TCP + UDP over loopback, IPv6 dual-stack, non-blocking accept,
// read timeouts, poll readiness, and a listening socket inherited by a forked
// child. Prints "net OK".
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn socket(family: i32, ty: i32, proto: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    fn bind(fd: i32, addr: *const u8, len: u32) -> i32;
    fn listen(fd: i32, queue: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, val: *mut u8, len: *mut u32) -> i32;
    fn lseek(fd: i32, at: i64, whence: i32) -> i64;
}

/// Asks `ip` with an ICMP socket of type `ty` (2 = datagram, 3 = raw), as ping does; the answer.
fn ping(ip: [u8; 4], ty: i32) -> Vec<u8> {
    use std::os::fd::FromRawFd;
    // SAFETY: a new socket, which the UdpSocket then owns: the same calls serve both.
    let s = unsafe {
        let fd = socket(2, ty, 1);
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        UdpSocket::from_raw_fd(fd)
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut ask = *b"\x08\0\0\0\x12\x34\0\x01who is there";
    let sum: u32 = ask.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    ask[2..4].copy_from_slice(&(!((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes());
    assert_eq!(s.send_to(&ask, SocketAddr::from((ip, 0))).unwrap(), ask.len());
    let mut b = [0u8; 100];
    loop {
        let (n, from) = s.recv_from(&mut b).unwrap();
        // a raw socket gives the IP header too, and sees the question on its way
        let icmp = &b[if ty == 3 { 20 } else { 0 }..n];
        if icmp[0] == 0 {
            assert_eq!(from.ip(), std::net::IpAddr::from(ip));
            assert!(ty == 2 || b[12..16] == ip && b[9] == 1);
            return icmp[8..].to_vec();
        }
    }
}

/// Listens on all addresses of the family, with SO_REUSEPORT.
fn listen_shared(family: i32, port: u16) -> std::io::Result<TcpListener> {
    let mut a = [0u8; 28];
    a[0] = family as u8;
    a[2..4].copy_from_slice(&port.to_be_bytes());
    // SAFETY: plain calls with buffers of the lengths given; the socket is ours.
    unsafe {
        let fd = socket(family, 1, 0);
        if fd < 0
            || setsockopt(fd, 1, 15, &1, 4) != 0
            || bind(fd, a.as_ptr(), if family == 2 { 16 } else { 28 }) != 0
            || listen(fd, 8) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(std::os::fd::FromRawFd::from_raw_fd(fd))
    }
}

fn main() {
    // TCP echo between threads
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    assert!(addr.port() != 0);
    let t = std::thread::spawn(move || {
        let (mut c, peer) = l.accept().unwrap();
        assert!(peer.ip().is_loopback());
        let mut b = [0u8; 64];
        let n = c.read(&mut b).unwrap();
        c.write_all(&b[..n]).unwrap();
        (l, c)
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_nodelay(true).unwrap();
    c.write_all(b"echo-me").unwrap();
    let mut b = [0u8; 7];
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"echo-me");
    let (l, srv) = t.join().unwrap();

    // read timeout (SO_RCVTIMEO), then EOF once the peer shuts down
    c.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let e = c.read(&mut b).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{e:?}");
    srv.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(c.read(&mut b).unwrap(), 0);

    // non-blocking accept
    l.set_nonblocking(true).unwrap();
    assert_eq!(l.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    l.set_nonblocking(false).unwrap();

    // connection refused
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    assert_eq!(TcpStream::connect(dead_addr).unwrap_err().kind(), ErrorKind::ConnectionRefused);

    // UDP
    let u1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let u2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    u1.send_to(b"dgram", u2.local_addr().unwrap()).unwrap();
    let mut ub = [0u8; 16];
    let (n, from) = u2.recv_from(&mut ub).unwrap();
    assert_eq!((&ub[..n], from), (&b"dgram"[..], u1.local_addr().unwrap()));

    // a sender on 0.0.0.0 is seen as 127.0.0.1 there, not as the host (unbound answers only
    // 127.0.0.0/8), and gets the answer
    for connects in [false, true] {
        let u3 = UdpSocket::bind("0.0.0.0:0").unwrap();
        let (port, to) = (u3.local_addr().unwrap().port(), u2.local_addr().unwrap());
        if connects {
            u3.connect(to).unwrap();
            assert_eq!(u3.local_addr().unwrap(), SocketAddr::from(([127, 0, 0, 1], port)));
            u3.send(b"ask").unwrap();
        } else {
            u3.send_to(b"ask", to).unwrap();
        }
        let (n, from) = u2.recv_from(&mut ub).unwrap();
        assert_eq!((&ub[..n], from), (&b"ask"[..], SocketAddr::from(([127, 0, 0, 1], port))));
        u2.send_to(b"answer", from).unwrap();
        u3.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let (n, from) = u3.recv_from(&mut ub).unwrap();
        assert_eq!((&ub[..n], from), (&b"answer"[..], to));
    }

    // IPv6 listener is dual-stack like Linux (v6only=0): an IPv4 client reaches it
    if let Ok(l6) = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        let port = l6.local_addr().unwrap().port();
        let c4 = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (_s, peer) = l6.accept().unwrap();
        assert!(peer.is_ipv6(), "v4-mapped peer {peer}");
        drop(c4);
    }

    // two listeners with SO_REUSEPORT share a port, also one for IPv4 and one for both (SQL Server)
    let share = |l: std::io::Result<TcpListener>| l.unwrap();
    // 135: on a bridge ours, though Windows itself has it on the host (where this is refused)
    for port in [0, 135] {
        let four = match listen_shared(2, port) {
            Err(e) if port != 0 => {
                eprintln!("port {port}: {e}");
                continue;
            }
            l => l.unwrap(),
        };
        let port = four.local_addr().unwrap().port();
        let six = match listen_shared(10, port) {
            Err(e) if e.raw_os_error() == Some(97) => continue, // there is no IPv6
            l => l.unwrap(),
        };
        let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let t = std::time::Instant::now();
        four.set_nonblocking(true).unwrap();
        six.set_nonblocking(true).unwrap();
        while four.accept().is_err() && six.accept().is_err() {
            assert!(t.elapsed().as_secs() < 5, "nobody was called");
        }
        drop(c);
    }

    // each address of a machine has its own ports (CrateDB listens on all three): the listener
    // on the address that is called answers
    let me = UdpSocket::bind("0.0.0.0:0").unwrap();
    me.connect("198.51.100.1:9").unwrap();
    let own = me.local_addr().unwrap().ip();
    assert!(!own.is_loopback() && !own.is_unspecified(), "{own}");
    let first = TcpListener::bind((own, 0)).unwrap();
    let port = first.local_addr().unwrap().port();
    let mut all = vec![first, TcpListener::bind(("127.0.0.1", port)).unwrap()];
    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
        Ok(l) => all.push(l),
        Err(e) => assert!(e.kind() != ErrorKind::AddrInUse, "::1: {e}"), // there is no IPv6
    }
    let taken = TcpListener::bind(("0.0.0.0", port)).unwrap_err();
    assert_eq!(taken.kind(), ErrorKind::AddrInUse);
    for l in &all {
        let at = l.local_addr().unwrap();
        assert_eq!(at.port(), port);
        let c = TcpStream::connect(at).unwrap();
        l.set_nonblocking(true).unwrap();
        let t = std::time::Instant::now();
        let s = loop {
            match l.accept() {
                Ok((s, _)) => break s,
                Err(e) => assert!(t.elapsed().as_secs() < 5, "{at}: {e}"),
            }
        };
        assert_eq!(c.peer_addr().unwrap(), at);
        drop((c, s));
    }
    let own_only = all.swap_remove(0);
    drop(all);
    let e = TcpStream::connect(("127.0.0.1", port)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ConnectionRefused);
    drop(own_only);
    let (u4, u5) = (UdpSocket::bind((own, 0)).unwrap(), UdpSocket::bind("0.0.0.0:0").unwrap());
    let port = u4.local_addr().unwrap().port();
    let u6 = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    for (u, ip) in [(&u4, own), (&u6, [127, 0, 0, 1].into())] {
        u5.send_to(ip.to_string().as_bytes(), (ip, port)).unwrap();
        u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (n, _) = u.recv_from(&mut ub).unwrap();
        assert_eq!(&ub[..n], ip.to_string().as_bytes());
    }

    let std::net::IpAddr::V4(own4) = own else { panic!("{own}") };
    for ty in [2, 3] {
        for ip in [[127, 0, 0, 1], own4.octets()] {
            assert_eq!(ping(ip, ty), b"who is there", "{ip:?} {ty}");
        }
    }

    // no IP options are none (sshd), and a socket has no position
    {
        use std::os::fd::AsRawFd;
        let (mut v, mut n) = ([1u8; 40], 40);
        // SAFETY: an open socket, a buffer of 40 bytes.
        let r = unsafe { getsockopt(l.as_raw_fd(), 0, 4, v.as_mut_ptr(), &mut n) };
        assert_eq!((r, n), (0, 0));
        // SAFETY: plain call.
        assert_eq!(unsafe { lseek(l.as_raw_fd(), 0, 1) }, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(29));
    }

    // listening socket inherited across fork: the child accepts, the parent connects
    // SAFETY: fork/waitpid/_exit with valid arguments.
    unsafe {
        let pid = fork();
        if pid == 0 {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(b"from-child").unwrap();
            _exit(0);
        }
        let mut c = TcpStream::connect(addr).unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got).unwrap();
        assert_eq!(got, "from-child");
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0);
    }

    // ... and still has the address that it was bound to (nginx finds its sockets by that)
    for any in ["0.0.0.0:0", "127.0.0.1:0"] {
        let l = TcpListener::bind(any).unwrap();
        let u = UdpSocket::bind(any).unwrap();
        let names = || (l.local_addr().unwrap(), u.local_addr().unwrap());
        let here = names();
        assert_eq!(here.0.ip().to_string() + ":0", any);
        // SAFETY: as above.
        unsafe {
            let pid = fork();
            if pid == 0 {
                _exit((names() != here) as i32);
            }
            let mut st = -1;
            assert_eq!(waitpid(pid, &mut st, 0), pid);
            assert_eq!(st, 0, "{here:?}");
        }
    }
    println!("net OK");
}
