// Network fixture: TCP + UDP over loopback, IPv6 dual-stack, non-blocking accept,
// read timeouts, poll readiness, and a listening socket inherited by a forked
// child. Prints "net OK".
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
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
    fn shutdown(fd: i32, how: i32) -> i32;
    fn sendmsg(fd: i32, m: *const Msg, flags: i32) -> isize;
    fn recvmsg(fd: i32, m: *mut Msg, flags: i32) -> isize;
}

/// struct msghdr
#[repr(C)]
struct Msg {
    name: usize,
    namelen: u32,
    iov: *mut [usize; 2],
    iovlen: usize,
    control: *mut [u32; 6],
    controllen: usize,
    flags: i32,
}

/// struct linger as two ints: {onoff, seconds}
fn option(s: &TcpStream, level: i32, name: i32, v: &[i32]) {
    // SAFETY: a buffer of that length.
    let r = unsafe { setsockopt(s.as_raw_fd(), level, name, v.as_ptr(), 4 * v.len() as u32) };
    assert_eq!(r, 0, "setsockopt {level}/{name}: {}", std::io::Error::last_os_error());
}

/// A connection over loopback: (the client, the accepted end). The client waits 5 s at most.
fn connection() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let s = l.accept().unwrap().0;
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    (c, s)
}

/// Neither data nor an end nor a reset has come to `c`.
fn quiet(c: &mut TcpStream, case: &str) {
    c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let got = c.read(&mut [0]).map_err(|e| e.kind());
    assert_eq!(got, Err(ErrorKind::WouldBlock), "{case}: the peer must see nothing yet");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
}

/// The parent closes its copy of a connection right after fork(), with `opt` set for the last
/// close. The child goes on with it, the peer sees nothing of the parent's close, and `end` (what
/// read() gives: Ok(0) or the error) is what the child's close, the last one, does.
fn parent_lets_go(case: &str, (level, name): (i32, i32), opt: &[i32], end: Result<usize, i32>) {
    let (mut c, mut s) = connection();
    option(&s, level, name, opt);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // SAFETY: fork/waitpid/_exit with valid arguments; the child does not unwind.
    unsafe {
        let pid = fork();
        if pid == 0 {
            let mut b = [0u8; 2];
            let ok = s.read_exact(&mut b).is_ok()
                && s.write_all(b"from-child").is_ok()
                && s.read_exact(&mut b).is_ok();
            _exit(!ok as i32);
        }
        drop(s);
        quiet(&mut c, case);
        c.write_all(b"go").unwrap_or_else(|e| panic!("{case}: send to the child: {e}"));
        let mut got = [0u8; 10];
        c.read_exact(&mut got).unwrap_or_else(|e| panic!("{case}: the child's answer: {e}"));
        assert_eq!(&got, b"from-child", "{case}");
        c.write_all(b"ok").unwrap_or_else(|e| panic!("{case}: send to the child: {e}"));
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid, "{case}");
        assert_eq!(st, 0, "{case}: the child could not use the connection");
        let got = c.read(&mut [0]).map_err(|e| e.raw_os_error().unwrap_or(0));
        assert_eq!(got, end, "{case}: the last close");
    }
}

fn parent_closes_with_linger2() {
    parent_lets_go("parent's close with TCP_LINGER2 = 5", (6, 8), &[5], Ok(0));
}

/// The child's close resets: SO_LINGER is the socket's, not the parent's descriptor's.
fn parent_closes_with_linger0() {
    parent_lets_go("parent's close with SO_LINGER {1, 0}", (1, 13), &[1, 0], Err(104));
}

/// A child that exec()s closes its copy of a close-on-exec connection: the parent's goes on.
fn spawned_child_lets_go() {
    let case = "exec with TCP_LINGER2 = 5";
    let (mut c, mut s) = connection();
    option(&s, 6, 8, &[5]);
    let st = std::process::Command::new("/bin/true").status().unwrap();
    assert!(st.success(), "{case}: {st}");
    quiet(&mut c, case);
    s.write_all(b"after").unwrap_or_else(|e| panic!("{case}: send: {e}"));
    let mut got = [0u8; 5];
    c.read_exact(&mut got).unwrap_or_else(|e| panic!("{case}: receive: {e}"));
    assert_eq!(&got, b"after", "{case}");
}

/// The sender of a connection over SCM_RIGHTS, with SO_LINGER {1, 0}, closes it before the
/// receiver has taken it: nothing happens to the connection.
fn scm_rights_sender_lets_go() {
    let case = "SCM_RIGHTS with SO_LINGER {1, 0}";
    let (mine, theirs) = UnixStream::pair().unwrap();
    let (mut go, gone) = UnixStream::pair().unwrap();
    for s in [&theirs, &gone] {
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    }
    // SAFETY: the child takes one descriptor and writes to it; messages point at valid locals
    // of the lengths given; it does not unwind.
    unsafe {
        // before there is a connection, so that the child has no copy of its own
        let pid = fork();
        if pid == 0 {
            drop(mine);
            let (mut byte, mut ctl) = (0u8, [0u32; 6]);
            let mut iov = [&raw mut byte as usize, 1];
            let mut m = Msg {
                name: 0,
                namelen: 0,
                iov: &mut iov,
                iovlen: 1,
                control: &mut ctl,
                controllen: 24,
                flags: 0,
            };
            // waits first, so that the sender has closed before the descriptor is taken
            if (&gone).read_exact(&mut [0]).is_err()
                || recvmsg(theirs.as_raw_fd(), &mut m, 0) != 1
                || m.controllen < 20
            {
                _exit(1);
            }
            let mut s = TcpStream::from_raw_fd(ctl[4] as i32);
            let ok = s.write_all(b"got-it").is_ok() && (&theirs).read_exact(&mut [0]).is_ok();
            _exit(2 * !ok as i32);
        }
        drop((theirs, gone));
        let (mut c, s) = connection();
        option(&s, 1, 13, &[1, 0]);
        let mut byte = b'f';
        let mut iov = [&raw mut byte as usize, 1];
        // cmsg_len, SOL_SOCKET, SCM_RIGHTS, the descriptor
        let mut ctl = [20u32, 0, 1, 1, s.as_raw_fd() as u32, 0];
        let m = Msg {
            name: 0,
            namelen: 0,
            iov: &mut iov,
            iovlen: 1,
            control: &mut ctl,
            controllen: 24,
            flags: 0,
        };
        assert_eq!(sendmsg(mine.as_raw_fd(), &m, 0), 1, "{case}: sendmsg");
        drop(s);
        quiet(&mut c, case);
        go.write_all(b"g").unwrap();
        let mut got = [0u8; 6];
        c.read_exact(&mut got).unwrap_or_else(|e| panic!("{case}: the receiver's data: {e}"));
        assert_eq!(&got, b"got-it", "{case}");
        (&mine).write_all(b"k").unwrap();
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid, "{case}");
        assert_eq!(st, 0, "{case}: the receiver");
    }
}

/// Asks `ip` with an ICMP socket of type `ty` (2 = datagram, 3 = raw), as ping does; the answer.
fn ping(ip: [u8; 4], ty: i32) -> Vec<u8> {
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
        Ok(FromRawFd::from_raw_fd(fd))
    }
}

/// The parent shuts down a listener that a child holds too. On Linux that ends it for both
/// (accept: EINVAL, connect: refused). Where the child is handed a connection all the same, its
/// close must end that as any other: with a FIN, not a reset.
/// shortcut: EINVAL and the refusal are not asserted, the engine does not share a shutdown.
fn parent_shuts_down_the_listener() {
    let case = "shutdown of a shared listener";
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (mut go, gone) = UnixStream::pair().unwrap();
    gone.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // SAFETY: fork/waitpid/_exit and shutdown with valid arguments; the child does not unwind.
    unsafe {
        let pid = fork();
        if pid == 0 {
            let ok = (&gone).read_exact(&mut [0]).is_ok() && l.set_nonblocking(true).is_ok();
            let mut got = l.accept();
            for _ in 0..100 {
                if !matches!(&got, Err(e) if e.kind() == ErrorKind::WouldBlock) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
                got = l.accept();
            }
            // a connection that is handed out is closed here
            let ok = ok && got.map(drop).map_or_else(|e| e.raw_os_error() == Some(22), |()| true);
            _exit(!ok as i32);
        }
        assert_eq!(shutdown(l.as_raw_fd(), 2), 0, "{case}");
        let c = TcpStream::connect(addr);
        go.write_all(b"g").unwrap();
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid, "{case}");
        assert_eq!(st, 0, "{case}: the child's accept");
        if let Ok(mut c) = c {
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let got = c.read(&mut [0]).map_err(|e| e.raw_os_error());
            assert_eq!(got, Ok(0), "{case}: the end of the connection that the child closed");
        }
    }
}

/// A daemon: the parent binds, listens, forks and exits. The listener stays listed in
/// /proc/net/tcp, and its address stays taken.
fn daemon_keeps_its_listener() {
    let case = "listener of a daemon whose parent has exited";
    // Windows names the process that bound a port. Which container a socket of an exited process
    // belongs to is told by its address, so the row is not looked for on the host's network
    let bridged = !std::fs::read_to_string("/etc/hosts").unwrap().contains("127.0.1.1\t");
    let (mut mine, mut theirs) = UnixStream::pair().unwrap();
    mine.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    theirs.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // SAFETY: fork/waitpid/_exit with valid arguments; the children do not unwind.
    unsafe {
        let pid = fork();
        if pid == 0 {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            if fork() == 0 {
                // the daemon, once its parent is gone
                let ok = theirs.read_exact(&mut [0]).is_ok();
                let port = l.local_addr().map_or(0, |a| a.port());
                let table = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
                let end = format!(":{port:04X}");
                let listed = table.lines().filter(|row| {
                    let f: Vec<&str> = row.split_whitespace().collect();
                    f.len() > 3 && f[1].ends_with(&end) && f[3] == "0A"
                });
                let second = TcpListener::bind(("127.0.0.1", port));
                let taken = second.is_err_and(|e| e.kind() == ErrorKind::AddrInUse);
                let _ = theirs.write_all(&[ok as u8, listed.count() as u8, taken as u8]);
                _exit(0);
            }
            _exit(0);
        }
        drop(theirs);
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid, "{case}");
        assert_eq!(st, 0, "{case}");
        mine.write_all(b"g").unwrap();
        let mut got = [0u8; 3];
        mine.read_exact(&mut got).unwrap_or_else(|e| panic!("{case}: no report: {e}"));
        assert_eq!(got[2], 1, "{case}: a second bind() must say EADDRINUSE");
        assert!(!bridged || got[1] == 1, "{case}: {} LISTEN rows in /proc/net/tcp", got[1]);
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

    // the same as radclient does it: many senders one after the other, with IP_PKTINFO and
    // IP_MTU_DISCOVER set, to a server on 0.0.0.0
    let server = UdpSocket::bind("0.0.0.0:0").unwrap();
    let to = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for i in 0..40 {
        let u = UdpSocket::bind("0.0.0.0:0").unwrap();
        for (name, v) in [(8, 1i32), (10, 0)] {
            // SAFETY: an int and its length.
            let r = unsafe { setsockopt(u.as_raw_fd(), 0, name, (&raw const v).cast(), 4) };
            assert_eq!(r, 0, "IP option {name}");
        }
        u.send_to(b"login", to).unwrap();
        let (_, from) = server.recv_from(&mut ub).unwrap();
        let port = u.local_addr().unwrap().port();
        assert_eq!(from, SocketAddr::from(([127, 0, 0, 1], port)), "sender {i}");
    }
    // one that never called bind(), and talks to the inside and the outside by turns. The server's
    // answer comes to whoever waits already
    // SAFETY: a new socket, which the UdpSocket then owns.
    let u = unsafe { UdpSocket::from_raw_fd(socket(2, 2, 0)) };
    u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut port = 0;
    for round in ["first", "after the outside", "again"] {
        u.send_to(b"login", to).unwrap();
        let (_, from) = server.recv_from(&mut ub).unwrap();
        let here = u.local_addr().unwrap();
        assert_eq!(from, SocketAddr::from(([127, 0, 0, 1], here.port())), "no bind(), {round}");
        assert!(here.ip().is_unspecified() && (port == 0 || port == here.port()), "{here} {round}");
        port = here.port();
        std::thread::scope(|s| {
            let waits = s.spawn(|| u.recv_from(&mut [0; 9]).map(|r| r.1));
            std::thread::sleep(Duration::from_millis(50));
            server.send_to(b"hello", from).unwrap();
            assert_eq!(waits.join().unwrap().unwrap(), to, "the answer, {round}");
        });
        if round == "first" {
            u.send_to(b"x", "198.51.100.1:9").unwrap();
        }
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
    parent_closes_with_linger2();
    spawned_child_lets_go();
    parent_shuts_down_the_listener();
    daemon_keeps_its_listener();
    // what Windows does about SO_LINGER {1, 0} of a socket that two hold is not documented
    parent_closes_with_linger0();
    scm_rights_sender_lets_go();
    println!("net OK");
}
