// What diagnostic programs ask about the network: refused datagrams in the error queue
// (IP_RECVERR, as tracepath) and at a raw ICMP socket (traceroute), socket inode numbers and
// counters in /proc/net, /sys/class/net/*/statistics, /proc/zoneinfo, netlink requests of `ip`,
// what a socket that is corked sends by itself, and what access() says of /proc/sys and /sys. Prints "netdiag OK".
// Run with `winlinux run --host-elf target/fixtures/netdiag alpine:3.20`.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn setsockopt(fd: i32, l: i32, n: i32, v: *const i32, len: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, n: i32, v: *mut i32, len: *mut u32) -> i32;
    fn recvmsg(fd: i32, m: *mut Msg, fl: i32) -> isize;
    fn send(fd: i32, b: *const u8, n: usize, fl: i32) -> isize;
    fn recv(fd: i32, b: *mut u8, n: usize, fl: i32) -> isize;
    fn poll(p: *mut [i16; 4], n: u64, ms: i32) -> i32;
    fn select(n: i32, r: *mut u64, w: *mut u64, e: *mut u64, t: *mut [i64; 2]) -> i32;
    fn fork() -> i32;
    fn bind(fd: i32, a: *const u32, len: u32) -> i32;
    fn connect(fd: i32, a: *const u32, len: u32) -> i32;
    fn getsockname(fd: i32, a: *mut u32, len: *mut u32) -> i32;
    fn getpeername(fd: i32, a: *mut u32, len: *mut u32) -> i32;
    fn access(path: *const u8, mode: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn __errno_location() -> *mut i32;
}

#[repr(C)]
struct Msg {
    name: *mut u8,
    namelen: u32,
    iov: *mut (*mut u8, usize),
    iovlen: usize,
    ctl: *mut u8,
    ctllen: usize,
    flags: i32,
}

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EAGAIN: i32 = 11;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const ENOPROTOOPT: i32 = 92;
const EPROTONOSUPPORT: i32 = 93;
const ESOCKTNOSUPPORT: i32 = 94;
const ECONNREFUSED: i32 = 111;
const DONTWAIT: i32 = 0x40;
const ERRQUEUE: i32 = 0x2000;
const ERR: i16 = 8;

fn errno() -> i32 {
    // SAFETY: always valid.
    unsafe { *__errno_location() }
}

fn set(fd: i32, level: i32, name: i32, v: i32) {
    // SAFETY: a valid int.
    assert_eq!(unsafe { setsockopt(fd, level, name, &v, 4) }, 0, "{level} {name}: {}", errno());
}

fn so_error(fd: i32) -> i32 {
    let (mut v, mut n) = (0, 4);
    // SAFETY: a valid int and its length.
    assert_eq!(unsafe { getsockopt(fd, 1, 4, &mut v, &mut n) }, 0);
    v
}

/// revents, waiting up to `ms`.
fn ready(fd: i32, events: i16, ms: i32) -> i16 {
    let mut p = [fd as i16, 0, events, 0];
    // SAFETY: one struct pollfd.
    unsafe { poll(&mut p, 1, ms) };
    p[3]
}

type Ctl = Vec<(i32, i32, Vec<u8>)>;

/// recvmsg(): data, sender, control messages, msg_flags.
fn take(fd: i32, room: usize, ctl_room: usize, fl: i32) -> Result<(Vec<u8>, Vec<u8>, Ctl, i32), i32> {
    let (mut b, mut name, mut ctl) = (vec![0u8; room], [0u8; 28], vec![0u8; ctl_room]);
    let mut iov = (b.as_mut_ptr(), room);
    let mut m = Msg {
        name: name.as_mut_ptr(),
        namelen: 28,
        iov: &mut iov,
        iovlen: 1,
        ctl: ctl.as_mut_ptr(),
        ctllen: ctl_room,
        flags: 0,
    };
    // SAFETY: everything in `m` points to live buffers of the given lengths.
    let n = unsafe { recvmsg(fd, &mut m, fl) };
    if n < 0 {
        return Err(errno());
    }
    let (mut c, mut out) = (&ctl[..m.ctllen], Vec::new());
    while c.len() >= 16 {
        let int = |at: usize| i32::from_le_bytes(c[at..at + 4].try_into().unwrap());
        let len = int(0) as usize;
        out.push((int(8), int(12), c[16..len].to_vec()));
        c = &c[((len + 7) & !7).min(c.len())..];
    }
    b.truncate(n as usize);
    Ok((b, name[..m.namelen as usize].to_vec(), out, m.flags))
}

/// A port of 127.0.0.1 that nobody has.
fn dead() -> (UdpSocket, u16) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    (s, port)
}

fn sin(port: u16) -> Vec<u8> {
    let mut a = vec![2, 0, 0, 0, 127, 0, 0, 1];
    a[2..4].copy_from_slice(&port.to_be_bytes());
    a.resize(16, 0);
    a
}

/// struct sock_extended_err of ICMP 3/3 from 127.0.0.1.
fn refusal() -> Vec<u8> {
    [&[111, 0, 0, 0, 2, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0][..], &sin(0)].concat()
}

fn error_queue() {
    let (gone, port) = dead();
    let (gone2, port2) = dead();
    drop((gone, gone2));
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_nonblocking(true).unwrap();
    let fd = s.as_raw_fd();
    let to = |port| s.send_to(b"hello", ("127.0.0.1", port)).map_err(|e| e.raw_os_error().unwrap());
    let read = || {
        // SAFETY: a valid buffer.
        let n = unsafe { recv(fd, [0u8; 9].as_mut_ptr(), 9, 0) };
        if n < 0 { Err(errno()) } else { Ok(n) }
    };
    // nobody asked: nobody hears
    to(port).unwrap();
    assert_eq!(ready(fd, 1, 200), 0);
    assert_eq!(take(fd, 9, 200, ERRQUEUE), Err(EAGAIN));

    set(fd, 0, 11, 1); // IP_RECVERR
    set(fd, 0, 12, 1); // IP_RECVTTL
    to(port).unwrap();
    assert_eq!(ready(fd, 0, 3000), ERR);
    // select() has it among the readable ones
    let (mut set_r, mut wait) = ([0u64; 16], [3, 0]);
    set_r[fd as usize / 64] = 1 << (fd % 64);
    let null = std::ptr::null_mut();
    // SAFETY: a set of 1024 bits and a struct timeval.
    assert_eq!(unsafe { select(fd + 1, set_r.as_mut_ptr(), null, null, &mut wait) }, 1);
    // the error is told once, the queue is still there
    assert_eq!((read(), read()), (Err(ECONNREFUSED), Err(EAGAIN)));
    assert_eq!(ready(fd, 1, 0), ERR);
    let (data, name, ctl, flags) = take(fd, 9, 200, ERRQUEUE).unwrap();
    assert_eq!((&data[..], name, flags), (&b"hello"[..], sin(port), ERRQUEUE));
    assert_eq!(ctl, [(0, 2, vec![64, 0, 0, 0]), (0, 11, refusal())]);
    assert_eq!((ready(fd, 1, 0), take(fd, 9, 200, ERRQUEUE)), (0, Err(EAGAIN)));

    // two in the queue; the call after the first reports it
    to(port).unwrap();
    assert_eq!(ready(fd, 0, 3000), ERR);
    assert_eq!(to(port2), Err(ECONNREFUSED));
    to(port2).unwrap();
    for _ in 0..300 {
        if so_error(fd) == ECONNREFUSED {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (data, name, _, flags) = take(fd, 2, 0, ERRQUEUE).unwrap();
    assert_eq!((&data[..], name, flags), (&b"he"[..], sin(port), ERRQUEUE | 0x28), "TRUNC, CTRUNC");
    assert_eq!(so_error(fd), ECONNREFUSED, "of the one that is left");
    assert_eq!(take(fd, 9, 200, ERRQUEUE).unwrap().1, sin(port2));
    assert_eq!((so_error(fd), ready(fd, 1, 0)), (0, 0));

    // switched off: the queue is empty
    to(port).unwrap();
    assert_eq!(ready(fd, 0, 3000), ERR);
    set(fd, 0, 11, 0);
    assert_eq!(take(fd, 9, 200, ERRQUEUE), Err(EAGAIN));
    assert_eq!((so_error(fd), ready(fd, 1, 0)), (ECONNREFUSED, 0));

    // the most that one datagram holds, as tracepath sends it; its first 520 bytes come back
    set(fd, 0, 11, 1);
    set(fd, 1, 7, 1 << 20);
    assert_eq!(s.send_to(&[7; 65507], ("127.0.0.1", port)).unwrap(), 65507);
    assert_eq!(ready(fd, 0, 3000), ERR);
    assert_eq!(take(fd, 1000, 200, ERRQUEUE).unwrap().0, [7; 520]);
    assert_eq!(so_error(fd), 0);

    // datagrams still come and go
    let (peer, live) = dead();
    to(live).unwrap();
    assert_eq!(peer.recv_from(&mut [0; 9]).unwrap(), (5, s.local_addr().unwrap()));
    peer.send_to(b"yes", s.local_addr().unwrap()).unwrap();
    assert_eq!((ready(fd, 1, 3000), read()), (1, Ok(3)));

    // connected, and a receiver that waits
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    set(c.as_raw_fd(), 0, 11, 1);
    c.connect(("127.0.0.1", port)).unwrap();
    c.send(b"one").unwrap();
    assert_eq!(c.recv(&mut [0; 9]).unwrap_err().raw_os_error(), Some(ECONNREFUSED));
    let (data, name, ctl, _) = take(c.as_raw_fd(), 9, 200, ERRQUEUE).unwrap();
    assert_eq!((&data[..], name, ctl), (&b"one"[..], sin(port), vec![(0, 11, refusal())]));
}

fn error_queue_v6() {
    let Ok(gone) = UdpSocket::bind("[::1]:0") else {
        return; // no IPv6 here
    };
    let to = gone.local_addr().unwrap();
    drop(gone);
    let s = UdpSocket::bind("[::1]:0").unwrap();
    let fd = s.as_raw_fd();
    set(fd, 41, 25, 1); // IPV6_RECVERR
    s.send_to(b"six", to).unwrap();
    assert_eq!(ready(fd, 1, 3000), ERR);
    let (data, name, ctl, _) = take(fd, 9, 200, ERRQUEUE).unwrap();
    assert_eq!((&data[..], &name[..2], &name[2..4]), (&b"six"[..], &[10, 0][..], &to.port().to_be_bytes()[..]));
    // ICMPv6 1/4 from ::1
    let mut e = vec![111, 0, 0, 0, 3, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0];
    e.resize(39, 0);
    e.extend([1, 0, 0, 0, 0]);
    assert_eq!(ctl, [(41, 25, e)]);
}

/// traceroute: a raw socket gets the ICMP message for the other one's datagram.
fn raw_icmp() {
    // SAFETY: no pointers.
    let raw = unsafe { socket(2, 3, 1) };
    assert!(raw >= 0, "raw ICMP socket: {}", errno());
    let (gone, port) = dead();
    drop(gone);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = s.local_addr().unwrap().port();
    s.send_to(b"0123456789", ("127.0.0.1", port)).unwrap();
    loop {
        assert_eq!(ready(raw, 1, 3000), 1, "no ICMP message");
        let (p, name, _, _) = take(raw, 1500, 0, 0).unwrap();
        // others may be about the machine's own traffic
        if p.len() < 56 || p[20..22] != [3, 3] || p[48..50] != from.to_be_bytes() {
            continue;
        }
        assert_eq!(name, sin(0));
        assert_eq!((p.len(), p[9], &p[12..20]), (66, 1, &[127, 0, 0, 1, 127, 0, 0, 1][..]));
        // the datagram's own headers
        assert_eq!((p[28], p[37], &p[50..52]), (0x45, 17, &port.to_be_bytes()[..]));
        assert_eq!(&p[56..], b"0123456789");
        break;
    }
    // SAFETY: our fd.
    unsafe { close(raw) };
}

fn text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn inode(fd: i32) -> u64 {
    let l = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
    let l = l.to_str().unwrap();
    l.strip_prefix("socket:[").unwrap().strip_suffix(']').unwrap().parse().unwrap()
}

/// The inode column of the row whose local port (and state) this is.
fn listed(file: &str, port: u16, state: &str) -> Option<u64> {
    let t = text(&format!("/proc/net/{file}"));
    t.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let here = f[1].ends_with(&format!(":{port:04X}")) && f[3] == state;
        here.then(|| f[9].parse().unwrap())
    })
}

fn inodes() {
    let port = |l: &TcpListener| l.local_addr().unwrap().port();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_eq!(listed("tcp", port(&l), "0A"), Some(inode(l.as_raw_fd())));
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (a, _) = l.accept().unwrap();
    let from = c.local_addr().unwrap().port();
    assert_eq!(listed("tcp", from, "01"), Some(inode(c.as_raw_fd())));
    assert_eq!(listed("tcp", port(&l), "01"), Some(inode(a.as_raw_fd())));
    let (u, p) = dead();
    assert_eq!(listed("udp", p, "07"), Some(inode(u.as_raw_fd())));

    let path = "/tmp/netdiag.sock";
    let x = UnixListener::bind(path).unwrap();
    let t = text("/proc/net/unix");
    let row = t.lines().find(|l| l.ends_with(path)).expect("the unix socket");
    let f: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(f[1..], ["00000002", "00000000", "00010000", "0001", "01", &inode(x.as_raw_fd()).to_string(), path]);

    // a socket of another process
    let (mut r, mut w) = std::io::pipe().unwrap();
    let (r2, w2) = std::io::pipe().unwrap();
    // SAFETY: one thread; the child ends with _exit.
    let pid = unsafe { fork() };
    if pid == 0 {
        drop(w2);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let ino = inode(l.as_raw_fd());
        w.write_all(&[&(port(&l) as u64).to_le_bytes()[..], &ino.to_le_bytes()].concat()).unwrap();
        let _ = (&r2).read(&mut [0]);
        // SAFETY: as above.
        unsafe { _exit(0) };
    }
    let mut b = [[0u8; 8]; 2];
    r.read_exact(b.as_flattened_mut()).unwrap();
    let [port, ino] = b.map(u64::from_le_bytes);
    assert_eq!(listed("tcp", port as u16, "0A"), Some(ino), "of a child");
    drop(w2);
    // SAFETY: our child.
    unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
}

fn counters() {
    let mut all = HashMap::new();
    for f in ["snmp", "netstat"] {
        let t = text(&format!("/proc/net/{f}"));
        let lines: Vec<Vec<&str>> = t.lines().map(|l| l.split(' ').collect()).collect();
        for l in lines.chunks(2) {
            assert_eq!((l[0][0], l[0].len()), (l[1][0], l[1].len()), "{f}");
            for (k, v) in l[0].iter().zip(&l[1]).skip(1) {
                all.insert(format!("{}{k}", l[0][0]), v.parse::<i64>().unwrap());
            }
        }
    }
    for k in ["Ip:InReceives", "Icmp:InMsgs", "Udp:NoPorts", "UdpLite:InErrors", "TcpExt:ListenDrops", "IpExt:InOctets"] {
        assert!(all.contains_key(k), "{k}");
    }
    assert_eq!((all["Ip:DefaultTTL"], all["Tcp:RtoMin"], all["Tcp:MaxConn"]), (64, 200, -1));

    let _l = TcpListener::bind("127.0.0.1:0").unwrap();
    let t = text("/proc/net/sockstat");
    let field = |line: &str, k: &str| -> i64 {
        let l = t.lines().find(|l| l.starts_with(line)).unwrap_or_else(|| panic!("{line} in {t}"));
        let mut w = l.split(' ').skip_while(|w| *w != k).skip(1);
        w.next().unwrap().parse().unwrap()
    };
    assert!(field("sockets:", "used") > 0 && field("TCP:", "inuse") > 0, "{t}");
    for k in ["UDP:", "UDPLITE:", "RAW:", "FRAG:"] {
        field(k, "inuse");
    }
    // a kernel without IPv6 has none of these
    if let Ok(t) = std::fs::read_to_string("/proc/net/snmp6") {
        assert!(t.starts_with("Ip6InReceives                   \t"), "{t}");
        assert!(text("/proc/net/sockstat6").starts_with("TCP6: inuse "));
    }
    let z = text("/proc/zoneinfo");
    assert!(z.starts_with("Node 0, zone ") && z.contains("\n  pages free     "));
    let low = z.lines().filter_map(|l| l.strip_prefix("        low      "));
    assert!(low.map(|n| n.parse::<u64>().unwrap()).sum::<u64>() > 0);

    let mut names: Vec<_> = std::fs::read_dir("/sys/class/net/lo/statistics")
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names.join(" "), "collisions multicast rx_bytes rx_compressed rx_crc_errors rx_dropped rx_errors rx_fifo_errors rx_frame_errors rx_length_errors rx_missed_errors rx_nohandler rx_over_errors rx_packets tx_aborted_errors tx_bytes tx_carrier_errors tx_compressed tx_dropped tx_errors tx_fifo_errors tx_heartbeat_errors tx_packets tx_window_errors");
    for n in names {
        let v = text(&format!("/sys/class/net/lo/statistics/{n}"));
        assert!(v.trim_end().parse::<u64>().is_ok(), "{n}: {v}");
    }
    assert_eq!(text("/sys/class/net/lo/tx_queue_len"), "1000\n");
}

fn attr(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut b = (4 + data.len() as u16).to_le_bytes().to_vec();
    b.extend(ty.to_le_bytes());
    b.extend(data);
    b.resize(b.len().next_multiple_of(4), 0);
    b
}

/// Sends a request; the types and bodies of the first answer.
fn ask(proto: i32, ty: u16, flags: u16, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut m = (16 + body.len() as u32).to_le_bytes().to_vec();
    m.extend(ty.to_le_bytes());
    m.extend((flags | 1).to_le_bytes());
    m.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    m.extend(body);
    let mut b = vec![0u8; 65536];
    // SAFETY: valid buffers, and a socket that is closed here.
    let n = unsafe {
        let fd = socket(16, 3, proto);
        assert!(fd >= 0, "netlink {proto}: {}", errno());
        assert_eq!(send(fd, m.as_ptr(), m.len(), 0), m.len() as isize);
        let n = recv(fd, b.as_mut_ptr(), b.len(), DONTWAIT);
        close(fd);
        n
    };
    assert!(n > 0, "no answer to {ty}");
    let (mut b, mut out) = (&b[..n as usize], Vec::new());
    while b.len() >= 16 {
        let len = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        out.push((u16::from_le_bytes([b[4], b[5]]), b[16..len].to_vec()));
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    out
}

fn netlink() {
    const ERROR: u16 = 2;
    const DONE: u16 = 3;
    let error = |a: Vec<(u16, Vec<u8>)>| {
        assert_eq!(a[0].0, ERROR);
        -i32::from_le_bytes(a[0].1[..4].try_into().unwrap())
    };
    let find = |mut b: &[u8], ty: u16| -> Option<Vec<u8>> {
        while b.len() >= 4 {
            let len = u16::from_le_bytes([b[0], b[1]]) as usize;
            if u16::from_le_bytes([b[2], b[3]]) == ty {
                return Some(b[4..len].to_vec());
            }
            b = &b[len.next_multiple_of(4).min(b.len())..];
        }
        None
    };
    // `ip neigh`: neighbours, if any, and an end
    let a = ask(0, 30, 0x300, &[0; 12]);
    assert!(a.iter().all(|m| [28, DONE].contains(&m.0)), "RTM_GETNEIGH: {a:?}");
    // one interface: by index, by name, none
    let link = |index: i32, name: &[u8]| {
        let mut b = vec![0; 16];
        b[4..8].copy_from_slice(&index.to_le_bytes());
        if !name.is_empty() {
            b.extend(attr(3, name));
        }
        ask(0, 18, 0, &b)
    };
    for a in [link(1, b""), link(0, b"lo\0")] {
        assert_eq!((a.len(), a[0].0, a[0].1[4]), (1, 16, 1));
        assert_eq!(find(&a[0].1[16..], 3).unwrap(), b"lo\0");
    }
    assert_eq!(error(link(987654, b"")), ENODEV);
    assert_eq!(error(link(0, b"nope\0")), ENODEV);
    assert_eq!(error(link(0, b"")), EINVAL);
    // `ip route get 127.0.0.1`
    let mut b = vec![2, 32, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0];
    b.extend(attr(1, &Ipv4Addr::LOCALHOST.octets()));
    let a = ask(0, 26, 0, &b);
    assert_eq!((a[0].0, a[0].1[7]), (24, 2), "a local route");
    assert_eq!(find(&a[0].1[12..], 4).unwrap(), [1, 0, 0, 0]);
    assert_eq!(find(&a[0].1[12..], 7).unwrap(), [127, 0, 0, 1]);
    // `ip rule`: local, main, default
    assert_eq!(ask(0, 34, 0x300, &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).iter().filter(|m| m.0 == 32).count(), 3);

    // generic netlink: the controller knows itself, and nobody of this name
    let family = |name: &[u8]| ask(16, 16, 0, &[&[3, 1, 0, 0][..], &attr(2, name)].concat());
    assert_eq!(error(family(b"no-such-family\0")), ENOENT);
    let a = family(b"nlctrl\0");
    assert_eq!((a[0].0, a[0].1[0]), (16, 1));
    assert_eq!(find(&a[0].1[4..], 1).unwrap(), [16, 0]);
    // SAFETY: no pointers.
    let bad = |ty, proto| unsafe { (socket(16, ty, proto), errno()) };
    assert_eq!(bad(3, 99), (-1, EPROTONOSUPPORT));
    assert_eq!(bad(1, 0), (-1, ESOCKTNOSUPPORT));
}

/// The socket itself, as libnl, libudev and libusb use it: names, options, groups, a time limit.
fn netlink_socket() {
    const NL: i32 = 270;
    let me = std::process::id();
    let is = |r: i32| if r == 0 { 0 } else { errno() };
    let new = |ty, proto| {
        // SAFETY: no pointers.
        let fd = unsafe { socket(16, ty, proto) };
        assert!(fd >= 0, "netlink {proto}: {}", errno());
        fd
    };
    // struct sockaddr_nl: family, port, groups
    let addr = |port: u32, groups: u32| [16u32, port, groups];
    // SAFETY (all of these): valid buffers and their lengths.
    let bound = |fd, port, groups| is(unsafe { bind(fd, addr(port, groups).as_ptr(), 12) });
    let to = |fd, port, groups| is(unsafe { connect(fd, addr(port, groups).as_ptr(), 12) });
    let name = |fd, peer: bool| {
        let (mut a, mut n) = ([0u32; 4], 16u32);
        let f = if peer { getpeername } else { getsockname };
        assert_eq!(unsafe { f(fd, a.as_mut_ptr(), &mut n) }, 0, "{}", errno());
        assert_eq!((n, a[0]), (12, 16));
        (a[1], a[2])
    };
    let get = |fd, level, name, room: u32| {
        let (mut v, mut n) = ([0i32; 4], room);
        assert_eq!(unsafe { getsockopt(fd, level, name, v.as_mut_ptr(), &mut n) }, 0, "{name}");
        (v, n)
    };
    let refused = |fd, level, name, v: i32| is(unsafe { setsockopt(fd, level, name, &v, 4) });

    let fd = new(2, 0);
    assert_eq!((name(fd, false), name(fd, true)), ((0, 0), (0, 0)), "not bound yet");
    assert_eq!((get(fd, 1, 3, 4).0[0], get(fd, 1, 38, 4).0[0]), (2, 0), "SO_TYPE, SO_PROTOCOL");
    assert_eq!(to(fd, 0, 0), 0);
    assert_eq!((name(fd, false), name(fd, true)), ((me, 0), (0, 0)), "connect() binds");
    assert_eq!((bound(fd, 0, 0), bound(fd, me + 1, 0), bound(fd, me, 1)), (EINVAL, EINVAL, 0));
    assert_eq!(name(fd, false), (me, 1));
    assert_eq!((to(fd, me + 1, 0), to(fd, 0, 1)), (EPERM, EPERM), "only the kernel");
    unsafe {
        assert_eq!((connect(fd, [0u32; 3].as_ptr(), 12), connect(fd, [2u32; 3].as_ptr(), 12)), (0, -1));
        assert_eq!(errno(), EINVAL);
        close(fd);
    }

    let fd = new(3, 0);
    assert_eq!((bound(fd, 4242, 1), name(fd, false)), (0, (4242, 1)));
    // groups: NETLINK_ADD_MEMBERSHIP, _DROP_MEMBERSHIP, _LIST_MEMBERSHIPS
    assert_eq!(get(fd, NL, 9, 16), ([1, 0, 0, 0], 8));
    assert_eq!((refused(fd, NL, 1, 0), refused(fd, NL, 1, 999)), (EINVAL, EINVAL));
    set(fd, NL, 1, 5);
    set(fd, NL, 1, 33);
    assert_eq!((name(fd, false), get(fd, NL, 9, 16)), ((4242, 0x11), ([0x11, 1, 0, 0], 8)));
    assert_eq!(get(fd, NL, 9, 6), ([0x11, 0, 0, 0], 8), "whole words, and the length it needs");
    for group in [1, 5, 33, 2] {
        set(fd, NL, 2, group);
    }
    assert_eq!(name(fd, false), (4242, 0));
    // NETLINK_CAP_ACK, _EXT_ACK, _GET_STRICT_CHK; SO_PASSCRED; nonsense
    for (level, name) in [(NL, 10), (NL, 11), (NL, 12), (1, 16)] {
        set(fd, level, name, 7);
        assert_eq!(get(fd, level, name, 4), ([1, 0, 0, 0], 4), "{level} {name}");
        set(fd, level, name, 0);
        assert_eq!(get(fd, level, name, 4).0[0], 0);
    }
    assert_eq!(refused(fd, NL, 77, 1), ENOPROTOOPT);

    // SO_PASSCRED and NETLINK_PKTINFO: the kernel says that it was the kernel
    set(fd, 1, 16, 1);
    set(fd, NL, 3, 1);
    let mut ask = vec![17u8, 0, 0, 0, 18, 0, 1, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ask[0] = ask.len() as u8;
    let (mut data, mut ctl) = (vec![0u8; 65536], [0u8; 64]);
    let mut iov = (data.as_mut_ptr(), data.len());
    let mut m = Msg {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        ctl: ctl.as_mut_ptr(),
        ctllen: ctl.len(),
        flags: 0,
    };
    unsafe {
        assert_eq!(send(fd, ask.as_ptr(), ask.len(), 0), ask.len() as isize);
        assert!(recvmsg(fd, &mut m, 0) > 0);
    }
    let word = |at: usize| i32::from_le_bytes(ctl[at..at + 4].try_into().unwrap());
    assert_eq!((m.ctllen, m.flags), (24 + 32, 0));
    assert_eq!([0, 8, 12, 16].map(word), [20, NL, 3, 0], "in no group");
    assert_eq!([24, 32, 36, 40, 44, 48].map(word), [28, 1, 2, 0, 0, 0], "pid, uid, gid");
    unsafe { close(fd) };

    // NETLINK_KOBJECT_UEVENT: nothing comes in a container; SO_RCVTIMEO ends the wait
    let fd = new(3, 15);
    assert_eq!((bound(fd, 0, 1), name(fd, false)), (0, (me, 1)));
    let limit = [0i64, 100_000];
    unsafe {
        assert_eq!(setsockopt(fd, 1, 20, limit.as_ptr().cast(), 16), 0);
        let t = Instant::now();
        assert_eq!((recv(fd, data.as_mut_ptr(), 100, 0), errno()), (-1, EAGAIN));
        assert!(t.elapsed() >= Duration::from_millis(90), "{:?}", t.elapsed());
        close(fd);
    }
}

/// Data that MSG_MORE or TCP_CORK holds back goes out after 200 ms, whatever the sender does.
fn corked() {
    const MORE: i32 = 0x8000;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    for (how, flags) in [("TCP_CORK", 0), ("MSG_MORE", MORE)] {
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut a = l.accept().unwrap().0;
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        if flags == 0 {
            set(c.as_raw_fd(), 6, 3, 1);
        }
        for round in 0..2 {
            let (t, mut b) = (Instant::now(), [0u8; 16]);
            for part in [&b"one "[..], b"two"] {
                // SAFETY: a valid buffer.
                let n = unsafe { send(c.as_raw_fd(), part.as_ptr(), part.len(), flags) };
                assert_eq!(n, part.len() as isize);
            }
            let n = a.read(&mut b).unwrap_or_else(|e| panic!("{how}, round {round}: {e}"));
            assert_eq!(&b[..n], b"one two", "{how}");
            assert!(t.elapsed() > Duration::from_millis(100), "{how} held nothing back");
        }
    }
}

/// Options of every socket, though they mean something to one type only.
fn booleans() {
    for (domain, ty) in [(2, 1), (2, 2), (10, 1), (10, 2)] {
        // SAFETY: a new socket, closed below.
        let fd = unsafe { socket(domain, ty, 0) };
        if domain == 10 && fd < 0 {
            continue; // no IPv6 here
        }
        // SO_DONTROUTE, SO_BROADCAST, SO_KEEPALIVE, SO_OOBINLINE
        for name in [5, 6, 9, 10] {
            for v in [1, 0, 7] {
                set(fd, 1, name, v);
                let (mut got, mut n) = (-1, 4);
                // SAFETY: an int and its length.
                assert_eq!(unsafe { getsockopt(fd, 1, name, &mut got, &mut n) }, 0);
                assert_eq!((got, n), ((v != 0) as i32, 4), "{domain} {ty}: {name}");
            }
        }
        // SAFETY: our own descriptor.
        unsafe { close(fd) };
    }
}

/// Docker mounts /proc/sys and /sys read-only, and access() tells so: who asks first leaves the
/// settings alone.
fn read_only() {
    let ask = |path: &[u8], mode| {
        // SAFETY: a path that ends in 0.
        match unsafe { access(path.as_ptr(), mode) } {
            0 => 0,
            _ => errno(),
        }
    };
    for path in [&b"/proc/sys/net/ipv4/ip_local_port_range\0"[..], b"/sys\0", b"/sys/class/net\0"] {
        let name = String::from_utf8_lossy(path);
        assert_eq!((ask(path, 4), ask(path, 2), ask(path, 6)), (0, EROFS, EROFS), "{name}");
    }
    // the mount does not matter to a device, nor to what lies elsewhere
    for path in [&b"/dev/null\0"[..], b"/tmp\0", b"/proc/self/comm\0"] {
        assert_eq!(ask(path, 2), 0, "{}", String::from_utf8_lossy(path));
    }
}

fn main() {
    corked();
    read_only();
    booleans();
    error_queue();
    error_queue_v6();
    raw_icmp();
    inodes();
    counters();
    netlink();
    netlink_socket();
    println!("netdiag OK");
}
