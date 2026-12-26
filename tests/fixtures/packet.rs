// Packet sockets as tcpdump uses them: AF_PACKET SOCK_RAW on `lo` sees the frames of this
// container's own TCP connections, through recvfrom, through a TPACKET_V2 ring with a socket
// filter and through a TPACKET_V3 ring of blocks, as suricata reads it. Prints "packet OK". Run with `winlinux run --network bridge --host-elf
// target/fixtures/packet alpine:3.20`; PACKET_LO_ONLY=1 where there is no eth0 (the host's network).
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;

unsafe extern "C" {
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn bind(fd: i32, a: *const u8, l: u32) -> i32;
    fn connect(fd: i32, a: *const u8, l: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn getsockname(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn getpeername(fd: i32, a: *mut u8, l: *mut u32) -> i32;
    fn setsockopt(fd: i32, l: i32, n: i32, v: *const u8, len: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, n: i32, v: *mut u8, len: *mut u32) -> i32;
    fn recvfrom(fd: i32, b: *mut u8, n: usize, fl: i32, a: *mut u8, l: *mut u32) -> isize;
    fn ioctl(fd: i32, req: i32, arg: *mut u8) -> i32;
    fn mmap(a: *mut u8, n: usize, prot: i32, fl: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(a: *mut u8, n: usize) -> i32;
    fn poll(p: *mut [i16; 4], n: u64, ms: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const AF_PACKET: i32 = 17;
const RAW: i32 = 3;
/// htons(ETH_P_ALL), htons(ETH_P_IP)
const ALL: u16 = 0x0300;
const IP: u16 = 0x0008;
const DONTWAIT: i32 = 0x40;
const TRUNC: i32 = 0x20;
const SOL_SOCKET: i32 = 1;
const SOL_PACKET: i32 = 263;
const RX_RING: i32 = 5;
const STATISTICS: i32 = 6;
const VERSION: i32 = 10;
const HDRLEN: i32 = 11;
const RESERVE: i32 = 12;
const TIMESTAMP: i32 = 17;
const ATTACH: i32 = 26;

fn errno() -> i32 {
    // SAFETY: always valid.
    unsafe { *__errno_location() }
}

fn failed(r: i32) -> i32 {
    assert_eq!(r, -1);
    errno()
}

fn packet(proto: u16) -> i32 {
    // SAFETY: no pointers.
    let s = unsafe { socket(AF_PACKET, RAW, proto as i32) };
    assert!(s >= 0, "socket: {}", errno());
    s
}

/// struct sockaddr_ll
fn ll(proto: u16, ifindex: i32) -> [u8; 20] {
    let mut a = [0; 20];
    a[0] = AF_PACKET as u8;
    a[2..4].copy_from_slice(&proto.to_le_bytes());
    a[4..8].copy_from_slice(&ifindex.to_le_bytes());
    a
}

fn bound(fd: i32, proto: u16) {
    let a = ll(proto, 1);
    // SAFETY: a sockaddr_ll.
    assert_eq!(unsafe { bind(fd, a.as_ptr(), 20) }, 0, "bind: {}", errno());
}

fn set(fd: i32, level: i32, name: i32, v: &[u8]) -> Result<(), i32> {
    // SAFETY: a valid buffer and its length.
    match unsafe { setsockopt(fd, level, name, v.as_ptr(), v.len() as u32) } {
        0 => Ok(()),
        _ => Err(errno()),
    }
}

fn int(fd: i32, level: i32, name: i32, ask: i32) -> i32 {
    let (mut v, mut n) = (ask.to_le_bytes(), 4u32);
    // SAFETY: an int and its length.
    let r = unsafe { getsockopt(fd, level, name, v.as_mut_ptr(), &mut n) };
    assert_eq!((r, n), (0, 4), "getsockopt {level} {name}: {}", errno());
    i32::from_le_bytes(v)
}

/// PACKET_STATISTICS: packets and drops since the last call.
fn statistics(fd: i32) -> (u32, u32) {
    let (mut v, mut n) = ([0u8; 8], 8u32);
    // SAFETY: a struct tpacket_stats and its length.
    let r = unsafe { getsockopt(fd, SOL_PACKET, STATISTICS, v.as_mut_ptr(), &mut n) };
    assert_eq!((r, n), (0, 8));
    let word = |i: usize| u32::from_le_bytes(v[i..i + 4].try_into().unwrap());
    (word(0), word(4))
}

/// recvfrom: the length and the sockaddr_ll with its length.
fn recv(fd: i32, b: &mut [u8], flags: i32) -> Result<(usize, Vec<u8>), i32> {
    let (mut a, mut l) = ([0u8; 64], 64u32);
    // SAFETY: valid buffers and lengths.
    let n = unsafe { recvfrom(fd, b.as_mut_ptr(), b.len(), flags, a.as_mut_ptr(), &mut l) };
    match n {
        -1 => Err(errno()),
        n => Ok((n as usize, a[..l as usize].to_vec())),
    }
}

/// One's complement sum of an IPv4 header: 0xffff if its checksum is right.
fn sum(b: &[u8]) -> u32 {
    let mut s: u32 = b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s
}

#[derive(Debug, Clone)]
struct Frame {
    kind: u8,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    flags: u8,
    seq: u32,
    ack: u32,
    len: usize,
    data: Vec<u8>,
}

/// A frame of TCP over IPv4 with the sockaddr_ll that came with it.
fn frame(f: &[u8], from: &[u8]) -> Option<Frame> {
    assert_eq!((from[0], &from[2..4]), (17, &[8u8, 0][..]), "{from:?}");
    assert_eq!(i32::from_le_bytes(from[4..8].try_into().unwrap()), 1);
    assert_eq!((u16::from_le_bytes([from[8], from[9]]), from[11]), (772, 6));
    assert_eq!((&f[..12], &f[12..14]), (&[0u8; 12][..], &[8u8, 0][..]));
    let ip = &f[14..];
    if ip[9] != 6 {
        return None;
    }
    assert_eq!((ip[0], sum(&ip[..20])), (0x45, 0xffff));
    assert_eq!(u16::from_be_bytes([ip[2], ip[3]]) as usize, ip.len());
    let tcp = &ip[20..];
    let be = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    let end = |at: usize, p: usize| {
        let a = Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]);
        (a, u16::from_be_bytes([tcp[p], tcp[p + 1]]))
    };
    Some(Frame {
        kind: from[10],
        src: end(12, 0),
        dst: end(16, 2),
        flags: tcp[13],
        seq: be(&tcp[4..8]),
        ack: be(&tcp[8..12]),
        len: f.len(),
        data: tcp[(tcp[12] >> 4) as usize * 4..].to_vec(),
    })
}

/// All frames of TCP port `port` that wait in the socket.
fn waiting(fd: i32, port: u16) -> Vec<Frame> {
    std::thread::sleep(std::time::Duration::from_millis(100));
    let (mut out, mut b) = (Vec::new(), vec![0u8; 1 << 16]);
    loop {
        match recv(fd, &mut b, DONTWAIT) {
            Ok((n, from)) => {
                assert_eq!(from.len(), 20);
                out.extend(frame(&b[..n], &from).filter(|f| f.src.1 == port || f.dst.1 == port));
            }
            Err(e) => {
                assert_eq!(e, EAGAIN);
                return out;
            }
        }
    }
}

/// Handshake, "abc" and its acknowledgement, each frame `copies` times (OUTGOING, then HOST).
fn check(all: &[Frame], copies: usize, from: Ipv4Addr, to: (Ipv4Addr, u16)) {
    assert_eq!(all.len(), 5 * copies, "{all:#?}");
    for (i, f) in all.iter().enumerate() {
        let kind = if copies == 2 && i % 2 == 0 { 4 } else { 0 };
        assert_eq!(f.kind, kind, "{i}: {all:#?}");
    }
    let one: Vec<&Frame> = all.iter().step_by(copies).collect();
    let [syn, synack, ack, data, got] = one[..] else {
        panic!("{all:#?}")
    };
    let shape: Vec<_> = one.iter().map(|f| (f.flags, f.len, f.data.len())).collect();
    assert_eq!(shape, [(0x02, 74, 0), (0x12, 74, 0), (0x10, 66, 0), (0x18, 69, 3), (0x10, 66, 0)]);
    assert_eq!((data.data.as_slice(), syn.dst, syn.src.0), (&b"abc"[..], to, from));
    for f in [ack, data] {
        assert_eq!((f.src, f.dst), (syn.src, syn.dst));
    }
    for f in [synack, got] {
        assert_eq!((f.src, f.dst), (syn.dst, syn.src));
    }
    let (c, s) = (syn.seq.wrapping_add(1), synack.seq.wrapping_add(1));
    assert_eq!((synack.ack, ack.seq, ack.ack), (c, c, s));
    assert_eq!((data.seq, data.ack, got.seq, got.ack), (c, s, s, c.wrapping_add(3)));
}

/// A connection over which the client has sent "abc".
fn talk(l: &TcpListener, to: Ipv4Addr) -> (TcpStream, TcpStream, u16) {
    let port = l.local_addr().unwrap().port();
    let mut c = TcpStream::connect((to, port)).unwrap();
    let (mut s, _) = l.accept().unwrap();
    c.write_all(b"abc").unwrap();
    let mut b = [0; 3];
    s.read_exact(&mut b).unwrap();
    (c, s, port)
}

/// `tcp port P` as tcpdump compiles it, for IPv4, keeping `snap` bytes.
fn filter(port: u16, snap: u32) -> Vec<(u16, u8, u8, u32)> {
    let p = port as u32;
    vec![
        (0x28, 0, 0, 12),       // ldh [12]
        (0x15, 0, 10, 0x800),   // jeq IPv4
        (0x30, 0, 0, 23),       // ldb [23]
        (0x15, 0, 8, 6),        // jeq TCP
        (0x28, 0, 0, 20),       // ldh [20]
        (0x45, 6, 0, 0x1fff),   // jset fragment
        (0xb1, 0, 0, 14),       // ldxb 4*([14]&0xf)
        (0x48, 0, 0, 14),       // ldh [x+14]
        (0x15, 2, 0, p),        // jeq source port
        (0x48, 0, 0, 16),       // ldh [x+16]
        (0x15, 0, 1, p),        // jeq destination port
        (0x06, 0, 0, snap),     // ret
        (0x06, 0, 0, 0),        // ret 0
    ]
}

fn attach(fd: i32, prog: &[(u16, u8, u8, u32)]) -> Result<(), i32> {
    let code: Vec<u8> = prog
        .iter()
        .flat_map(|&(c, t, f, k)| {
            let mut i = [c.to_le_bytes()[0], c.to_le_bytes()[1], t, f, 0, 0, 0, 0];
            i[4..].copy_from_slice(&k.to_le_bytes());
            i
        })
        .collect();
    // struct sock_fprog { u16 len; pad; u64 filter }
    let fprog = [prog.len() as u64, code.as_ptr() as u64];
    let bytes: Vec<u8> = fprog.iter().flat_map(|v| v.to_le_bytes()).collect();
    set(fd, SOL_SOCKET, ATTACH, &bytes)
}

fn request(block_size: u32, blocks: u32, frame_size: u32, frames: u32) -> Vec<u8> {
    [block_size, blocks, frame_size, frames].iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn ready(fd: i32, ms: i32) -> i16 {
    let mut p = [fd as i16, 0, 1, 0];
    // SAFETY: one struct pollfd.
    unsafe { poll(&mut p, 1, ms) };
    p[3]
}

/// struct ifreq of `name` after the ioctl.
fn ifreq(fd: i32, req: i32, name: &str) -> Result<[u8; 40], i32> {
    let mut r = [0u8; 40];
    r[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a struct ifreq.
    match unsafe { ioctl(fd, req, r.as_mut_ptr()) } {
        0 => Ok(r),
        _ => Err(errno()),
    }
}

fn the_socket() {
    let s = packet(0);
    assert_eq!((int(s, SOL_SOCKET, 3, 0), int(s, SOL_SOCKET, 39, 0)), (RAW, 17));
    assert_eq!(ifreq(s, 0x8933, "lo").unwrap()[16..20], 1i32.to_le_bytes());
    let hw = ifreq(s, 0x8927, "lo").unwrap();
    assert_eq!((u16::from_le_bytes([hw[16], hw[17]]), &hw[18..24]), (772, &[0u8; 6][..]));
    let mut b = [0u8; 100];
    // protocol 0 receives nothing
    assert_eq!(recv(s, &mut b, DONTWAIT).unwrap_err(), EAGAIN);
    let a = ll(ALL, 1);
    // SAFETY: a sockaddr_ll, or less.
    unsafe {
        assert_eq!(failed(bind(s, a.as_ptr(), 4)), EINVAL);
        assert_eq!(failed(bind(s, ll(ALL, 9999).as_ptr(), 20)), ENODEV);
        assert_eq!(failed(connect(s, a.as_ptr(), 20)), EOPNOTSUPP);
        assert_eq!(failed(listen(s, 1)), EOPNOTSUPP);
        let (mut name, mut n) = ([0u8; 64], 64u32);
        assert_eq!(failed(getpeername(s, name.as_mut_ptr(), &mut n)), EOPNOTSUPP);
        bound(s, ALL);
        assert_eq!(getsockname(s, name.as_mut_ptr(), &mut n), 0);
        assert_eq!((n, &name[..8]), (18, &a[..8]));
        assert_eq!((u16::from_le_bytes([name[8], name[9]]), name[11]), (772, 6));
    }
    // a wait with a limit
    let limit = [0u64, 100_000].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>();
    set(s, SOL_SOCKET, 20, &limit).unwrap();
    let start = std::time::Instant::now();
    assert_eq!(recv(s, &mut b, 0).unwrap_err(), EAGAIN);
    assert!(start.elapsed().as_millis() >= 90);
    // SAFETY: our own descriptor.
    unsafe { close(s) };
}

fn without_a_ring() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (every, ip_only) = (packet(ALL), packet(IP));
    bound(every, ALL);
    bound(ip_only, IP);
    let me = Ipv4Addr::LOCALHOST;
    let (mut c, mut s, _) = talk(&l, me);
    check(&waiting(every, port), 2, me, (me, port));
    // only ETH_P_ALL sees what is sent
    check(&waiting(ip_only, port), 1, me, (me, port));
    let (packets, drops) = statistics(every);
    assert!(packets >= 10 && drops == 0, "{packets} {drops}");
    assert_eq!(statistics(every), (0, 0), "reading resets");

    // a capture that starts later sees no handshake
    let late = packet(ALL);
    bound(late, ALL);
    c.write_all(b"de").unwrap();
    let mut two = [0; 2];
    s.read_exact(&mut two).unwrap();
    let frames = waiting(late, port);
    let shape: Vec<_> = frames.iter().step_by(2).map(|f| (f.flags, f.data.clone())).collect();
    assert_eq!(shape, [(0x18, b"de".to_vec()), (0x10, Vec::new())]);
    // MSG_TRUNC tells the whole length of a frame
    c.write_all(b"f").unwrap();
    s.read_exact(&mut two[..1]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut b = [0u8; 1];
    assert_eq!(recv(late, &mut b, DONTWAIT | TRUNC).unwrap().0, 67);
    assert_eq!(recv(late, &mut b, DONTWAIT).unwrap().0, 1);
    // SAFETY: our own descriptors.
    unsafe {
        close(every);
        close(ip_only);
        close(late);
    }
}

const BLOCK: usize = 8192;
const SLOT: usize = 4096;
const SLOTS: usize = 16;

/// The slots that the kernel has filled from `head` on: their frames, given back.
fn take(ring: *mut u8, head: &mut usize, snap: usize) -> Vec<Frame> {
    let mut out = Vec::new();
    loop {
        // SAFETY: the mapped ring; the slot lies inside it.
        unsafe {
            let at = ring.add(*head / (BLOCK / SLOT) * BLOCK + *head % (BLOCK / SLOT) * SLOT);
            let status = (at as *const u32).read_volatile();
            if status & 1 == 0 {
                return out;
            }
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            let word = |o: usize| (at.add(o) as *const u32).read_volatile();
            let half = |o: usize| (at.add(o) as *const u16).read_volatile() as usize;
            let (len, got, mac, net) = (word(4) as usize, word(8) as usize, half(12), half(14));
            assert_eq!((mac, net, got), (70, 84, len.min(snap)));
            assert!(word(16) > 1_600_000_000, "time");
            let from = std::slice::from_raw_parts(at.add(32), 20);
            let data = std::slice::from_raw_parts(at.add(mac), got);
            if got == len {
                out.extend(frame(data, from));
            }
            (at as *mut u32).write_volatile(0);
        }
        *head = (*head + 1) % SLOTS;
    }
}

fn with_a_ring() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let me = Ipv4Addr::LOCALHOST;
    let r = packet(0);
    assert_eq!(int(r, SOL_PACKET, HDRLEN, 1), 32);
    set(r, SOL_PACKET, VERSION, &1i32.to_le_bytes()).unwrap();
    assert_eq!(int(r, SOL_PACKET, VERSION, 0), 1);
    set(r, SOL_PACKET, RESERVE, &4i32.to_le_bytes()).unwrap();
    bound(r, ALL);
    assert_eq!(attach(r, &[]), Err(EINVAL));
    assert_eq!(attach(r, &[(0x28, 0, 0, 12)]), Err(EINVAL), "no ret at the end");
    assert_eq!(attach(r, &[(0x15, 5, 0, 0), (0x06, 0, 0, 0)]), Err(EINVAL), "jump out");
    attach(r, &[(0x06, 0, 0, 0)]).unwrap();
    let mut b = [0u8; 100];
    drop(talk(&l, me));
    assert_eq!(recv(r, &mut b, DONTWAIT).unwrap_err(), EAGAIN);
    assert_eq!(statistics(r), (0, 0), "a filtered frame is not counted");

    let ring_of = |v: Vec<u8>| set(r, SOL_PACKET, RX_RING, &v);
    assert_eq!(ring_of(request(100, 1, 100, 1)), Err(EINVAL));
    assert_eq!(ring_of(request(BLOCK as u32, 8, SLOT as u32, 15)), Err(EINVAL));
    ring_of(request(BLOCK as u32, 8, SLOT as u32, SLOTS as u32)).unwrap();
    // SAFETY: a new mapping of the socket, unmapped below.
    let map = |n: usize| unsafe { mmap(std::ptr::null_mut(), n, 3, 1, r, 0) };
    assert_eq!((map(BLOCK) as isize, errno()), (-1, EINVAL));
    let ring = map(SLOTS * SLOT);
    assert!(ring as isize != -1, "mmap: {}", errno());
    attach(r, &filter(port, 0x40000)).unwrap();
    assert_eq!(ready(r, 0), 0);
    let mut head = 0;
    let (c, s, _) = talk(&l, me);
    assert_eq!(ready(r, 1000), 1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(ready(r, 0), 1);
    check(&take(ring, &mut head, usize::MAX), 2, me, (me, port));
    assert_eq!(ready(r, 0), 0);
    assert_eq!(statistics(r), (10, 0));
    drop((c, s));
    std::thread::sleep(std::time::Duration::from_millis(100));
    take(ring, &mut head, usize::MAX);

    // the filter's result is the most that is kept
    attach(r, &filter(port, 40)).unwrap();
    let (mut c, mut s, _) = talk(&l, me);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(ready(r, 1000), 1);
    assert!(take(ring, &mut head, 40).is_empty());

    // a full ring drops and counts
    statistics(r);
    for i in 0..10u8 {
        c.write_all(&[i]).unwrap();
        s.read_exact(&mut b[..1]).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(ready(r, 1000), 1);
    let (packets, drops) = statistics(r);
    assert!(packets >= 40 && drops >= 40 - SLOTS as u32, "{packets} {drops}");

    let none = request(0, 0, 0, 0);
    assert_eq!(ring_of(none.clone()), Err(EBUSY), "while mapped");
    // SAFETY: the mapping above, not used afterwards.
    assert_eq!(unsafe { munmap(ring, SLOTS * SLOT) }, 0);
    ring_of(none).unwrap();
    // SAFETY: our own descriptor.
    unsafe { close(r) };
}

const BLOCKS: usize = 8;
/// What a block keeps for the program, and where the first frame lies behind it.
const PRIV: u32 = 100;
const FIRST: usize = 48 + 104;
/// TP_STATUS_USER, TP_STATUS_BLK_TMO
const USER: u32 = 1;
const TIMED_OUT: u32 = 32;

/// struct tpacket_req3
fn request3(block_size: u32, blocks: u32, frame_size: u32, frames: u32, retire: u32, private: u32) -> Vec<u8> {
    // the last: TP_FT_REQ_FILL_RXHASH
    [block_size, blocks, frame_size, frames, retire, private, 1].iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// PACKET_STATISTICS of a V3 ring: packets, drops and how often the ring was full.
fn statistics3(fd: i32) -> [u32; 3] {
    let (mut v, mut n) = ([0u8; 12], 12u32);
    // SAFETY: a struct tpacket_stats_v3 and its length.
    let r = unsafe { getsockopt(fd, SOL_PACKET, STATISTICS, v.as_mut_ptr(), &mut n) };
    assert_eq!((r, n), (0, 12), "{}", errno());
    [0, 4, 8].map(|i| u32::from_le_bytes(v[i..i + 4].try_into().unwrap()))
}

/// A block that was handed to the program: its status and the frames in it, each with the
/// length it had on the wire and the length that was kept.
struct Block {
    status: u32,
    seq: u64,
    frames: Vec<(usize, usize, Option<Frame>)>,
}

/// The next block, if it is the program's: read, checked and given back.
fn block(ring: *mut u8, head: &mut usize) -> Option<Block> {
    // SAFETY: the mapped ring; a block and what its headers name lie inside it.
    unsafe {
        let at = ring.add(*head * BLOCK);
        let word = |o: usize| (at.add(o) as *const u32).read_volatile();
        let status = word(8);
        if status & USER == 0 {
            return None;
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        // version, offset to the private part; offset to the first frame, length of the block
        assert_eq!((word(0), word(4), word(16)), (2, 48, FIRST as u32));
        let (count, len) = (word(12), word(20) as usize);
        let seq = (at.add(24) as *const u64).read_volatile();
        assert!(word(32) > 1_600_000_000 && word(40) >= word(32), "time of the block");
        let (mut frames, mut o) = (Vec::new(), FIRST);
        for i in 0..count {
            let half = |at: usize| (word(at & !3) >> (8 * (at & 2))) as u16 as usize;
            let next = word(o) as usize;
            let (snap, wire) = (word(o + 12) as usize, word(o + 16) as usize);
            let (mac, net) = (half(o + 24), half(o + 26));
            assert_eq!((mac, net, word(o + 20) & USER), (86, 100, USER));
            assert!(word(o + 4) >= word(32) - 1, "time of the frame");
            let size = (mac + snap).next_multiple_of(8);
            assert_eq!(next, if i + 1 < count { size } else { 0 }, "{i} of {count}");
            let from = std::slice::from_raw_parts(at.add(o + 48), 20);
            let data = std::slice::from_raw_parts(at.add(o + mac), snap);
            frames.push((wire, snap, (snap == wire).then(|| frame(data, from)).flatten()));
            o += size;
        }
        assert!(count == 0 || o == len, "{o} {len}");
        (at.add(8) as *mut u32).write_volatile(0);
        *head = (*head + 1) % BLOCKS;
        Some(Block { status, seq, frames })
    }
}

/// All blocks until none comes for a while, waiting as a program does.
fn blocks(fd: i32, ring: *mut u8, head: &mut usize) -> Vec<Block> {
    let mut out = Vec::new();
    loop {
        match block(ring, head) {
            Some(b) => out.push(b),
            None if ready(fd, 300) == 0 => return out,
            None => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
}

fn frames(blocks: Vec<Block>) -> Vec<Frame> {
    blocks.into_iter().flat_map(|b| b.frames).filter_map(|f| f.2).collect()
}

fn with_a_v3_ring() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let me = Ipv4Addr::LOCALHOST;
    let r = packet(0);
    assert_eq!(int(r, SOL_PACKET, HDRLEN, 2), 48);
    assert_eq!(set(r, SOL_PACKET, VERSION, &3i32.to_le_bytes()), Err(EINVAL));
    set(r, SOL_PACKET, VERSION, &2i32.to_le_bytes()).unwrap();
    assert_eq!(int(r, SOL_PACKET, VERSION, 0), 2);
    // SOF_TIMESTAMPING_RAW_HARDWARE: lo has no such clock, the time is the software's
    set(r, SOL_PACKET, TIMESTAMP, &64i32.to_le_bytes()).unwrap();
    assert_eq!(int(r, SOL_PACKET, TIMESTAMP, 0), 64);
    assert_eq!(set(r, SOL_PACKET, TIMESTAMP, &[64, 0]), Err(EINVAL));
    set(r, SOL_PACKET, RESERVE, &4i32.to_le_bytes()).unwrap();
    bound(r, ALL);
    attach(r, &filter(port, 0x40000)).unwrap();

    let ring_of = |v: Vec<u8>| set(r, SOL_PACKET, RX_RING, &v);
    let (size, count) = (BLOCK as u32, BLOCKS as u32);
    assert_eq!(ring_of(request(size, count, SLOT as u32, SLOTS as u32)), Err(EINVAL), "too short");
    assert_eq!(ring_of(request3(size, count, SLOT as u32, SLOTS as u32, 60, size)), Err(EINVAL), "no room");
    ring_of(request3(size, count, SLOT as u32, SLOTS as u32, 60, PRIV)).unwrap();
    assert_eq!(set(r, SOL_PACKET, VERSION, &1i32.to_le_bytes()), Err(EBUSY));
    // SAFETY: a new mapping of the socket, unmapped below.
    let ring = unsafe { mmap(std::ptr::null_mut(), BLOCKS * BLOCK, 3, 1, r, 0) };
    assert!(ring as isize != -1, "mmap: {}", errno());
    let mut head = 0;
    // a block without frames is not handed over, however long it waits
    assert_eq!(ready(r, 200), 0);
    assert!(block(ring, &mut head).is_none());

    // a block that does not fill up is handed over after its time
    let (c, s, _) = talk(&l, me);
    assert_eq!(ready(r, 1000), 1);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let got = blocks(r, ring, &mut head);
    for (i, b) in got.iter().enumerate() {
        assert_eq!((b.status, b.seq), (USER | TIMED_OUT, i as u64 + 1));
    }
    check(&frames(got), 2, me, (me, port));
    assert_eq!(ready(r, 0), 0);
    assert_eq!(statistics3(r), [10, 0, 0]);
    drop((c, s));
    std::thread::sleep(std::time::Duration::from_millis(100));
    blocks(r, ring, &mut head);

    // one that fills up is handed over at once
    let (mut c, mut s, _) = talk(&l, me);
    let mut b = vec![0u8; 10000];
    for _ in 0..10 {
        c.write_all(&b[..1000]).unwrap();
        s.read_exact(&mut b[..1000]).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let got = blocks(r, ring, &mut head);
    assert!(got.iter().any(|b| b.status == USER), "none was full");
    assert_eq!(frames(got).iter().filter(|f| f.data.len() == 1000).count(), 20);
    // what is longer than a block is cut to it
    c.write_all(&b).unwrap();
    s.read_exact(&mut b).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let got = blocks(r, ring, &mut head);
    let long: Vec<_> = got.iter().flat_map(|b| &b.frames).filter(|f| f.0 > BLOCK).map(|f| (f.0, f.1)).collect();
    assert_eq!(long, [(10066, BLOCK - FIRST - 86); 2]);

    // a full ring drops and counts, and goes on when blocks are given back
    statistics3(r);
    for _ in 0..60 {
        c.write_all(&b[..1000]).unwrap();
        s.read_exact(&mut b[..1000]).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(ready(r, 1000), 1);
    let [packets, drops, froze] = statistics3(r);
    assert!(packets >= 240 && drops >= 100 && froze >= 1, "{packets} {drops} {froze}");
    let got = blocks(r, ring, &mut head);
    assert!(got.len() >= BLOCKS - 1, "{}", got.len());
    c.write_all(b"xyz").unwrap();
    s.read_exact(&mut b[..3]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(frames(blocks(r, ring, &mut head)).iter().any(|f| f.data == b"xyz"));

    let none = request3(0, 0, 0, 0, 0, 0);
    assert_eq!(ring_of(none.clone()), Err(EBUSY), "while mapped");
    // SAFETY: the mapping above, not used afterwards.
    assert_eq!(unsafe { munmap(ring, BLOCKS * BLOCK) }, 0);
    ring_of(none).unwrap();
    // SAFETY: our own descriptor.
    unsafe { close(r) };
}

/// The container's own address: its traffic goes over lo with that address at both ends.
fn own_address() {
    let p = packet(ALL);
    bound(p, ALL);
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let r = ifreq(l.as_raw_fd(), 0x8915, "eth0").expect("eth0");
    let own = Ipv4Addr::new(r[20], r[21], r[22], r[23]);
    let _open = talk(&l, own);
    check(&waiting(p, port), 2, own, (own, port));
    // SAFETY: our own descriptor.
    unsafe { close(p) };
}

fn main() {
    the_socket();
    without_a_ring();
    with_a_ring();
    with_a_v3_ring();
    if std::env::var_os("PACKET_LO_ONLY").is_none() {
        own_address();
    }
    println!("packet OK");
}
