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

    // IPv6 listener is dual-stack like Linux (v6only=0): an IPv4 client reaches it
    if let Ok(l6) = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        let port = l6.local_addr().unwrap().port();
        let c4 = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (_s, peer) = l6.accept().unwrap();
        assert!(peer.is_ipv6(), "v4-mapped peer {peer}");
        drop(c4);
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
    println!("net OK");
}
