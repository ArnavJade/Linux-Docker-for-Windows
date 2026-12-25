// AF_UNIX fixture: stream listener/connect/accept over a path, error codes,
// nonblocking accept + poll on a listener, abstract names (EADDRINUSE), SOCK_DGRAM
// boundaries + MSG_TRUNC + sender address, SOCK_SEQPACKET socketpair, SO_PEERCRED,
// shutdown EOF, and SCM_RIGHTS from a forked child (the child exits after sending).
// Run with `winlinux run --host-elf target/fixtures/unix alpine:3.20`.
use std::ffi::c_void;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut [usize; 2],
    iovlen: usize,
    control: *mut u8,
    controllen: usize,
    flags: i32,
}

unsafe extern "C" {
    fn fork() -> i32;
    fn syscall(nr: i64, ...) -> i64;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn sendmsg(fd: i32, m: *const MsgHdr, fl: i32) -> isize;
    fn recvmsg(fd: i32, m: *mut MsgHdr, fl: i32) -> isize;
    fn recv(fd: i32, b: *mut c_void, n: usize, fl: i32) -> isize;
    fn send(fd: i32, b: *const c_void, n: usize, fl: i32) -> isize;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const c_void, n: usize) -> isize;
    fn poll(fds: *mut [i32; 2], n: u64, timeout: i32) -> i32;
    fn getpid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn connect(fd: i32, a: *const u8, len: u32) -> i32;
    fn setsockopt(fd: i32, l: i32, o: i32, v: *const u8, len: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn mmap(at: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn bind(fd: i32, a: *const u8, len: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn accept(fd: i32, a: *mut u8, len: *mut u32) -> i32;
    fn sendto(fd: i32, b: *const c_void, n: usize, fl: i32, a: *const u8, len: u32) -> isize;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn ioctl(fd: i32, req: u64, arg: *mut i32) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut u8) -> i32;
    fn epoll_wait(ep: i32, ev: *mut u8, n: i32, timeout: i32) -> i32;
    #[link_name = "getsockopt"]
    fn getsockopt_(fd: i32, l: i32, o: i32, v: *mut u8, len: *mut u32) -> i32;
}

const EDOM: i32 = 33;
const ENXIO: i32 = 6;
const EFAULT: i32 = 14;
const EISCONN: i32 = 106;
const ENOTCONN: i32 = 107;
const ECONNREFUSED: i32 = 111;
const PEEK: i32 = 2;
const TRUNC: i32 = 0x20;
const EMSGSIZE: i32 = 90;
const DONTWAIT: i32 = 0x40;
const EPERM: i32 = 1;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const ENOPROTOOPT: i32 = 92;
const EOPNOTSUPP: i32 = 95;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// A client's connect() has returned: accept() and poll() must see it at once.
fn accept_right_after_connect() {
    let l = UnixListener::bind("/tmp/now.sock").unwrap();
    l.set_nonblocking(true).unwrap();
    for i in 0..300 {
        let c = UnixStream::connect("/tmp/now.sock").unwrap();
        if i % 2 == 0 {
            let mut pfd = [l.as_raw_fd(), 1];
            // SAFETY: valid pollfd.
            assert_eq!(unsafe { poll(&mut pfd, 1, 0) }, 1, "poll after connect {i}");
        }
        l.accept().unwrap_or_else(|e| panic!("accept after connect {i}: {e}"));
        drop(c);
    }
    // several non-blocking connects before the first accept all get through
    let mut sa = [0u8; 110];
    sa[0] = 1;
    sa[2..15].copy_from_slice(b"/tmp/now.sock");
    for round in 0..50 {
        let fds: Vec<i32> = (0..3)
            .map(|i| {
                // SAFETY: AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, a sockaddr_un.
                unsafe {
                    let c = socket(1, 1 | 0x800, 0);
                    assert_eq!(connect(c, sa.as_ptr(), 110), 0, "connect {round}/{i}: {}", errno());
                    c
                }
            })
            .collect();
        for c in fds {
            l.accept().unwrap_or_else(|e| panic!("accept {round}: {e}"));
            // SAFETY: our fd.
            unsafe { close(c) };
        }
    }
    std::fs::remove_file("/tmp/now.sock").unwrap();
}

fn pair(ty: i32) -> [i32; 2] {
    let mut sv = [0i32; 2];
    // SAFETY: valid out array.
    assert_eq!(unsafe { socketpair(1, ty, 0, sv.as_mut_ptr()) }, 0, "socketpair {ty}");
    sv
}

fn opt(fd: i32, level: i32, name: i32) -> Result<Vec<u8>, i32> {
    let mut v = [0u8; 32];
    let mut len = 32u32;
    // SAFETY: valid buffer and length.
    match unsafe { getsockopt_(fd, level, name, v.as_mut_ptr(), &mut len) } {
        0 => Ok(v[..len as usize].to_vec()),
        _ => Err(errno()),
    }
}

fn int(fd: i32, name: i32) -> i32 {
    i32::from_le_bytes(opt(fd, 1, name).unwrap().try_into().unwrap())
}

fn set(fd: i32, name: i32, v: &[u8]) {
    // SAFETY: valid buffer of that length.
    assert_eq!(unsafe { setsockopt(fd, 1, name, v.as_ptr(), v.len() as u32) }, 0, "set {name}");
}

fn say(fd: i32, b: &[u8]) {
    // SAFETY: valid buffer.
    assert_eq!(unsafe { send(fd, b.as_ptr().cast(), b.len(), 0) }, b.len() as isize);
}

/// recvmsg of up to `room` bytes: (data, control bytes, msg_flags).
fn hear(fd: i32, room: usize, ctl_room: usize, fl: i32) -> (Vec<u8>, Vec<u8>, i32) {
    let mut buf = vec![0u8; room];
    let mut iov = [buf.as_mut_ptr() as usize, buf.len()];
    let mut ctl = vec![0u8; ctl_room];
    let mut m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: ctl.as_mut_ptr(),
        controllen: ctl_room,
        flags: 0,
    };
    // SAFETY: m points at valid locals.
    let n = unsafe { recvmsg(fd, &mut m, fl) };
    assert!(n >= 0, "recvmsg: {}", errno());
    buf.truncate(n as usize);
    ctl.truncate(m.controllen);
    (buf, ctl, m.flags)
}

/// (pid, uid, gid) of an SCM_CREDENTIALS message.
fn creds(ctl: &[u8]) -> [u32; 3] {
    assert_eq!(&ctl[8..16], [1, 0, 0, 0, 2, 0, 0, 0], "SCM_CREDENTIALS");
    [16, 20, 24].map(|i| u32::from_le_bytes(ctl[i..i + 4].try_into().unwrap()))
}

fn send_creds(fd: i32, c: [u32; 3], cmsg_len: u64) -> Result<isize, i32> {
    let mut data = *b"c";
    let mut iov = [data.as_mut_ptr() as usize, 1];
    let mut ctl = [0u8; 32];
    ctl[..8].copy_from_slice(&cmsg_len.to_le_bytes());
    ctl[8..12].copy_from_slice(&1i32.to_le_bytes());
    ctl[12..16].copy_from_slice(&2i32.to_le_bytes());
    for (i, v) in c.iter().enumerate() {
        ctl[16 + i * 4..20 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    let m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: ctl.as_mut_ptr(),
        controllen: 32,
        flags: 0,
    };
    // SAFETY: m points at valid locals.
    match unsafe { sendmsg(fd, &m, 0) } {
        -1 => Err(errno()),
        n => Ok(n),
    }
}

fn credentials() {
    let [a, b] = pair(1);
    let me = [unsafe { getpid() } as u32, 0, 0];
    say(a, b"early");
    set(b, 16, &1i32.to_le_bytes()); // SO_PASSCRED
    let (d, c, _) = hear(b, 16, 64, 0);
    assert_eq!((&d[..], creds(&c)), (&b"early"[..], [0, 65534, 65534]), "sent before SO_PASSCRED");
    say(a, b"late");
    // MSG_CMSG_CLOEXEC comes back in msg_flags
    let (d, c, fl) = hear(b, 16, 64, 0x4000_0000);
    assert_eq!((&d[..], creds(&c), fl & 0x4000_0008), (&b"late"[..], me, 0x4000_0000));
    // a short control buffer cuts the message off and says so (MSG_CTRUNC)
    for room in [20, 16] {
        say(a, b"x");
        let (_, c, fl) = hear(b, 16, room, 0);
        assert_eq!((c.len(), fl & 8), (room, 8), "control of {room} bytes");
        assert_eq!(u64::from_le_bytes(c[..8].try_into().unwrap()), room as u64);
    }
    assert_eq!(send_creds(a, me, 28), Ok(1));
    assert_eq!(creds(&hear(b, 16, 64, 0).1), me);
    assert_eq!(send_creds(a, [999_999, 0, 0], 28), Err(EPERM), "another pid");
    assert_eq!(send_creds(a, me, 24), Err(EINVAL), "short credentials");
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
}

/// A writer that waits for EPOLLOUT with EPOLLET hears of every time the reader makes room.
fn edge_when_room() {
    let [a, b] = pair(1 | 0x800); // SOCK_NONBLOCK
    set_int(a, 7, 16384); // SO_SNDBUF
    const TOTAL: usize = 16 << 20;
    let reader = std::thread::spawn(move || {
        let (mut buf, mut got) = (vec![0u8; 1 << 16], 0);
        while got < TOTAL {
            // SAFETY: valid buffer.
            match unsafe { read(b, buf.as_mut_ptr().cast(), buf.len()) } {
                -1 => assert_eq!(errno(), EAGAIN),
                n => got += n as usize,
            }
        }
        b
    });
    // struct epoll_event: u32 events, then u64 data, packed
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(4u32 | 1 << 31).to_le_bytes()); // EPOLLOUT | EPOLLET
    // SAFETY: valid fds and event.
    let ep = unsafe { epoll_create1(0) };
    assert_eq!(unsafe { epoll_ctl(ep, 1, a, ev.as_mut_ptr()) }, 0);
    let (data, mut sent) = (vec![7u8; 1 << 14], 0);
    while sent < TOTAL {
        let n = data.len().min(TOTAL - sent);
        // SAFETY: valid buffer.
        match unsafe { write(a, data.as_ptr().cast(), n) } {
            -1 => {
                assert_eq!(errno(), EAGAIN);
                // SAFETY: room for one event.
                let woke = unsafe { epoll_wait(ep, ev.as_mut_ptr(), 1, 5000) };
                assert_eq!(woke, 1, "no EPOLLOUT after {sent} bytes");
            }
            n => sent += n as usize,
        }
    }
    let b = reader.join().unwrap();
    // SAFETY: our fds.
    unsafe { (close(ep), close(a), close(b)) };
}

/// A datagram of a socket without a name comes with an address of length 0.
fn unnamed_sender() {
    let rx = UnixDatagram::bind("/tmp/unnamed.sock").unwrap();
    let tx = UnixDatagram::unbound().unwrap();
    tx.send_to(b"u", "/tmp/unnamed.sock").unwrap();
    let (mut b, mut from, mut len) = ([0u8; 4], [0u8; 110], 110u32);
    // SAFETY: valid buffers of the given lengths.
    let n = unsafe { syscall(45, rx.as_raw_fd(), b.as_mut_ptr(), 4usize, 0, from.as_mut_ptr(), &mut len) };
    assert_eq!((n, len), (1, 0));
    std::fs::remove_file("/tmp/unnamed.sock").unwrap();
}

/// A stream read takes all that is there; MSG_TRUNC and msg_flags know no truncation.
fn stream_reads() {
    let [a, b] = pair(1);
    say(a, b"ab");
    say(a, b"cd");
    let (d, _, fl) = hear(b, 16, 0, 0);
    assert_eq!((&d[..], fl & 0x20), (&b"abcd"[..], 0));
    say(a, b"efgh");
    let (d, _, fl) = hear(b, 2, 0, 0x20);
    assert_eq!((&d[..], fl & 0x20), (&b"ef"[..], 0));
    assert_eq!(hear(b, 16, 0, 0).0, b"gh", "the rest stays");
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
}

fn options() {
    let [a, b] = pair(3); // SOCK_RAW is a datagram socket on AF_UNIX
    assert_eq!(int(a, 3), 2, "SO_TYPE");
    say(a, b"raw");
    assert_eq!(hear(b, 16, 0, 0).0, b"raw");
    set(a, 8, &0i32.to_le_bytes());
    assert_eq!(int(a, 8), 2304, "SO_RCVBUF minimum");
    set(a, 7, &10_000i32.to_le_bytes());
    assert_eq!(int(a, 7), 20_000, "SO_SNDBUF is doubled");
    assert_eq!((int(a, 18), int(a, 19)), (1, 1), "SO_RCVLOWAT, SO_SNDLOWAT");
    assert_eq!(opt(a, 1, 13), Ok(vec![0; 8]), "SO_LINGER");
    set(a, 13, &[1, 0, 0, 0, 7, 0, 0, 0]);
    assert_eq!(opt(a, 1, 13), Ok(vec![1, 0, 0, 0, 7, 0, 0, 0]));
    assert_eq!(opt(a, 263, 3), Err(EOPNOTSUPP));
    assert_eq!(opt(a, 1, -1), Err(ENOPROTOOPT));
    // timeouts: 50 ms, as a struct timeval
    let tv: Vec<u8> = [0i64, 50_000].iter().flat_map(|v| v.to_le_bytes()).collect();
    set(a, 20, &tv);
    assert_eq!(opt(a, 1, 20), Ok(tv.clone()));
    let t0 = std::time::Instant::now();
    let mut buf = [0u8; 4];
    // SAFETY: valid buffer.
    let r = unsafe { recv(a, buf.as_mut_ptr().cast(), 4, 0) };
    assert_eq!((r, errno()), (-1, EAGAIN), "SO_RCVTIMEO");
    assert!(t0.elapsed().as_millis() >= 45);
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    let [a, b] = pair(1);
    set(a, 21, &tv);
    let big = vec![0u8; 65536];
    // fill the buffer until a blocking send gives up
    let mut sent = 0;
    loop {
        // SAFETY: valid buffer.
        let n = unsafe { send(a, big.as_ptr().cast(), big.len(), 0) };
        if n < 0 {
            assert_eq!(errno(), EAGAIN, "SO_SNDTIMEO");
            break;
        }
        sent += n;
        assert!(sent < 1 << 26, "nothing bounds the buffer");
    }
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    let l = UnixListener::bind("/tmp/timeo.sock").unwrap();
    set(l.as_raw_fd(), 20, &tv);
    assert_eq!(l.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "accept timeout");
    std::fs::remove_file("/tmp/timeo.sock").unwrap();
}

/// Sends `data` with one fd attached (SCM_RIGHTS).
fn send_fd(sock: i32, data: &[u8], fd: i32) {
    let mut iov = [data.as_ptr() as usize, data.len()];
    let mut ctl = [0u8; 24];
    ctl[..8].copy_from_slice(&20u64.to_le_bytes()); // cmsg_len = 16 + 4
    ctl[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
    ctl[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
    ctl[16..20].copy_from_slice(&fd.to_le_bytes());
    let m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: ctl.as_mut_ptr(),
        controllen: 24,
        flags: 0,
    };
    // SAFETY: m points at valid locals.
    assert_eq!(unsafe { sendmsg(sock, &m, 0) }, data.len() as isize, "sendmsg");
}

/// Receives into `buf`; returns (bytes, received fd or -1).
fn recv_fd(sock: i32, buf: &mut [u8]) -> (usize, i32) {
    let mut iov = [buf.as_mut_ptr() as usize, buf.len()];
    let mut ctl = [0u8; 64];
    let mut m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: ctl.as_mut_ptr(),
        controllen: 64,
        flags: 0,
    };
    // SAFETY: m points at valid locals.
    let n = unsafe { recvmsg(sock, &mut m, 0) };
    assert!(n >= 0, "recvmsg");
    let fd = if m.controllen >= 20 && ctl[12..16] == 1i32.to_le_bytes() {
        i32::from_le_bytes(ctl[16..20].try_into().unwrap())
    } else {
        -1
    };
    (n as usize, fd)
}

/// Threads that poll a new connection while another one receives: nobody hangs in a poll
/// that must not wait, and no byte gets lost.
fn poll_while_receiving() {
    let l = UnixListener::bind("/tmp/race.sock").unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    // A hang is a round that never ends; how long 2000 rounds take depends on the load.
    static ROUND: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    std::thread::spawn(|| {
        let mut last = u32::MAX;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(20));
            let now = ROUND.load(std::sync::atomic::Ordering::SeqCst);
            if now == 2000 {
                return;
            }
            if now == last {
                eprintln!("poll_while_receiving hangs in round {now}");
                std::process::exit(1);
            }
            last = now;
        }
    });
    for i in 0..2000u32 {
        ROUND.store(i, std::sync::atomic::Ordering::SeqCst);
        let (mut c, mut a) = (UnixStream::connect("/tmp/race.sock").unwrap(), l.accept().unwrap().0);
        c.set_nonblocking(true).unwrap();
        let fd = c.as_raw_fd();
        done.store(false, std::sync::atomic::Ordering::SeqCst);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    while !done.load(std::sync::atomic::Ordering::SeqCst) {
                        // SAFETY: a valid pollfd.
                        unsafe { poll(&mut [fd, 1], 1, 0) };
                    }
                });
            }
            s.spawn(move || a.write_all(&i.to_le_bytes()).unwrap());
            let (mut b, mut n) = ([0u8; 4], 0);
            while n < 4 {
                match c.read(&mut b[n..]) {
                    Ok(0) => panic!("end of file, bytes lost"),
                    Ok(k) => n += k,
                    Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock),
                }
            }
            assert_eq!(b, i.to_le_bytes());
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
    }
    ROUND.store(2000, std::sync::atomic::Ordering::SeqCst);
    std::fs::remove_file("/tmp/race.sock").unwrap();
}

const IN: i32 = 1;
const OUT: i32 = 4;
const HUP: i32 = 0x10;
const RDHUP: i32 = 0x2000;
const EPIPE: i32 = 32;
const ECONNRESET: i32 = 104;
const NOSIGNAL: i32 = 0x4000;

fn revents(fd: i32, events: i32, ms: i32) -> i32 {
    let mut pfd = [fd, events];
    // SAFETY: a valid pollfd (events and revents share the second word).
    let n = unsafe { poll(&mut pfd, 1, ms) };
    assert!(n >= 0, "poll: {}", errno());
    pfd[1] >> 16
}

fn get(fd: i32) -> Result<Vec<u8>, i32> {
    let mut b = [0u8; 16];
    // SAFETY: valid buffer.
    match unsafe { recv(fd, b.as_mut_ptr().cast(), 16, 0) } {
        -1 => Err(errno()),
        n => Ok(b[..n as usize].to_vec()),
    }
}

fn put(fd: i32) -> Result<isize, i32> {
    // SAFETY: valid buffer.
    match unsafe { send(fd, b"y".as_ptr().cast(), 1, NOSIGNAL) } {
        -1 => Err(errno()),
        n => Ok(n),
    }
}

fn shut(fd: i32, how: i32) {
    // SAFETY: plain syscall.
    assert_eq!(unsafe { shutdown(fd, how) }, 0, "shutdown {how}: {}", errno());
}

fn later(f: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        f()
    })
}

fn shutdowns() {
    let all = IN | OUT | RDHUP;
    // SHUT_WR: the peer reads what is there, then the end; the other direction works
    let [a, b] = pair(1);
    say(a, b"x");
    shut(a, 1);
    assert_eq!(revents(b, all, 1000), IN | OUT | RDHUP);
    assert_eq!((get(b), get(b)), (Ok(b"x".to_vec()), Ok(vec![])));
    assert_eq!(put(a), Err(EPIPE));
    assert_eq!((put(b), get(a)), (Ok(1), Ok(b"y".to_vec())));
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    // SHUT_RD: the peer may not send any more
    let [a, b] = pair(1);
    shut(a, 0);
    assert_eq!(put(b), Err(EPIPE));
    assert_eq!(revents(a, all, 0), IN | OUT | RDHUP);
    assert_eq!(revents(b, all, 0), OUT);
    assert_eq!(get(a), Ok(vec![]));
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    // both ways: hangup at both ends, which also wakes who asks for nothing else
    let [a, b] = pair(1);
    let t = later(move || shut(a, 2));
    assert_eq!(revents(b, 0, 5000), HUP, "peer's shutdown");
    t.join().unwrap();
    assert_eq!(revents(a, 0, 0), HUP);
    assert_eq!((get(b), put(b)), (Ok(vec![]), Err(EPIPE)));
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    // a blocked recv is woken by our own SHUT_RD and by the peer's SHUT_WR
    for (own, how) in [(true, 0), (false, 1)] {
        let [a, b] = pair(1);
        let t = later(move || shut(if own { a } else { b }, how));
        assert_eq!(get(a), Ok(vec![]), "woken (own {own})");
        t.join().unwrap();
        // SAFETY: our fds.
        unsafe { (close(a), close(b)) };
    }
    // a close with unread data resets the peer, once
    let [a, b] = pair(1);
    say(a, b"q");
    // SAFETY: our fd.
    unsafe { close(b) };
    assert_eq!((get(a), get(a)), (Err(ECONNRESET), Ok(vec![])));
    // SAFETY: our fd.
    unsafe { close(a) };
    let [a, b] = pair(1);
    // SAFETY: our fd.
    unsafe { close(b) };
    assert_eq!(get(a), Ok(vec![]));
    assert_eq!(revents(a, all, 0), IN | OUT | HUP | RDHUP);
    assert_eq!(revents(a, 0, 0), HUP);
    // SAFETY: our fd; then an unconnected socket.
    unsafe {
        close(a);
        let s = socket(1, 1, 0);
        assert_eq!(revents(s, IN | OUT, 0), OUT | HUP);
        assert_eq!(revents(s, 0, 0), HUP);
        shut(s, 2);
        assert_eq!((shutdown(s, 3), errno()), (-1, EINVAL));
        close(s);
    }
    // a listener that was shut down refuses, and its accept() does not block
    let l = UnixListener::bind("/tmp/shut.sock").unwrap();
    let fd = l.as_raw_fd();
    let t = later(move || shut(fd, 2));
    assert_eq!(l.accept().unwrap_err().raw_os_error(), Some(EINVAL), "blocked accept");
    t.join().unwrap();
    std::fs::remove_file("/tmp/shut.sock").unwrap();
}

/// A datagram is there for a non-blocking receiver as soon as sendto() returned.
fn datagram_at_once() {
    use std::os::unix::net::UnixDatagram;
    let r = UnixDatagram::bind("/tmp/dg.sock").unwrap();
    r.set_nonblocking(true).unwrap();
    let senders = [UnixDatagram::unbound().unwrap(), UnixDatagram::unbound().unwrap()];
    let mut b = [0u8; 8];
    for i in 0..600 {
        senders[i % 2].send_to(b"d", "/tmp/dg.sock").unwrap();
        assert_eq!(r.recv(&mut b).unwrap_or_else(|e| panic!("datagram {i}: {e}")), 1);
        assert_eq!(r.recv(&mut b).unwrap_err().kind(), ErrorKind::WouldBlock);
    }
    std::fs::remove_file("/tmp/dg.sock").unwrap();
}

/// A blocking send that the peer's close cuts short reports what went through.
fn partial_write() {
    let [a, b] = pair(1);
    assert!(int(a, 7) > 0, "SO_SNDBUF");
    let t = std::thread::spawn(move || {
        let data = vec![0u8; 8 << 20];
        // SAFETY: valid buffer.
        unsafe { send(a, data.as_ptr().cast(), data.len(), NOSIGNAL) }
    });
    let mut buf = vec![0u8; 1 << 16];
    let mut got = 0;
    while got < 1 << 20 {
        // SAFETY: valid buffer.
        let n = unsafe { recv(b, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0, "recv: {n}");
        got += n;
    }
    // SAFETY: our fds.
    unsafe { close(b) };
    let sent = t.join().unwrap();
    assert!(sent >= 1 << 19 && sent < 8 << 20, "partial send: {sent}");
    // SAFETY: our fd.
    unsafe { close(a) };
}

/// Descriptors that are passed to a socket that closes without receiving them go away.
fn unreceived_fds() {
    let [a, b] = pair(1);
    let mut p = [0i32; 2];
    // SAFETY: valid out array.
    assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
    send_fd(a, b"f", p[1]);
    // SAFETY: our fds.
    unsafe { (close(p[1]), close(b)) };
    assert_eq!(revents(p[0], IN, 5000), HUP, "the passed write end is closed");
    // SAFETY: our fds.
    unsafe { (close(a), close(p[0])) };
}

/// A negative tv_sec means "do not block", {0,0} "wait for ever", a bad tv_usec is EDOM.
fn timeouts() {
    let tv = |sec: i64, usec: i64| [sec.to_le_bytes(), usec.to_le_bytes()].concat();
    let [a, b] = pair(1);
    let [d, e] = pair(2);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for fd in [a, d, udp.as_raw_fd()] {
        for name in [20, 21] {
            for usec in [-1, 2_000_000] {
                let v = tv(0, usec);
                // SAFETY: valid buffer of that length.
                let r = unsafe { setsockopt(fd, 1, name, v.as_ptr(), 16) };
                assert_eq!((r, errno()), (-1, EDOM), "tv_usec {usec}");
            }
            set(fd, name, &tv(-1, 0));
            assert_eq!(opt(fd, 1, name).unwrap(), tv(0, 0), "read back of a negative timeout");
        }
        let mut buf = [0u8; 4];
        // SAFETY: valid buffer.
        let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), 4, 0) };
        assert_eq!((n, errno()), (-1, EAGAIN), "recv does not block");
        // SAFETY: valid buffer.
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), 4) };
        assert_eq!((n, errno()), (-1, EAGAIN), "read does not block");
    }
    // a send that has no room does not wait either
    let data = vec![0u8; 1 << 16];
    // SAFETY: valid buffer.
    while unsafe { send(a, data.as_ptr().cast(), data.len(), 0) } > 0 {}
    assert_eq!(errno(), EAGAIN, "send does not block");
    // SAFETY: our fds.
    unsafe { (close(a), close(b), close(d), close(e)) };
}

const NONBLOCK: i32 = 0x800;

fn set_int(fd: i32, name: i32, v: i32) {
    set(fd, name, &v.to_le_bytes());
}

/// SO_SNDBUF limits what is on the way to the peer; a sender that waits for room goes on
/// when there is some, and no message is ever cut in pieces.
fn send_buffer() {
    // data queued above a smaller new limit stops further sends
    let [a, b] = pair(1);
    let buf = vec![0u8; 16384];
    let dontwait = |fd: i32, b: &[u8]| {
        // SAFETY: valid buffer.
        let n = unsafe { send(fd, b.as_ptr().cast(), b.len(), DONTWAIT) };
        if n < 0 { Err(errno()) } else { Ok(n as usize) }
    };
    assert_eq!(dontwait(a, &buf), Ok(16384));
    set_int(a, 7, 4096);
    assert_eq!(dontwait(a, &buf), Err(EAGAIN), "over the new SO_SNDBUF");
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
    // a bigger limit lets a full socket send again
    for ty in [1, 2, 5] {
        let [a, b] = pair(ty | NONBLOCK);
        let size = int(a, 7);
        let buf = vec![0u8; size as usize / 4];
        while dontwait(a, &buf).is_ok() {}
        assert_eq!(errno(), EAGAIN, "type {ty}");
        assert_eq!(revents(a, OUT, 0), 0, "type {ty}: full, so not writable");
        set_int(a, 7, size * 2);
        assert_eq!(dontwait(a, &buf), Ok(buf.len()), "type {ty}: after SO_SNDBUF grew");
        // drained, it is writable again
        let mut into = vec![0u8; size as usize];
        // SAFETY: valid buffer.
        while unsafe { recv(b, into.as_mut_ptr().cast(), into.len(), 0) } > 0 {}
        assert_eq!(revents(a, OUT, 0), OUT, "type {ty}: drained");
        // SAFETY: our fds.
        unsafe { (close(a), close(b)) };
    }
    // a datagram must fit the send buffer
    for ty in [2, 5] {
        let [a, b] = pair(ty);
        let size = int(a, 7) as usize;
        let mut buf = vec![7u8; 3 * size];
        assert_eq!(dontwait(a, &buf), Err(EMSGSIZE), "type {ty}");
        assert_eq!(dontwait(a, &buf[..size - 31]), Err(EMSGSIZE), "type {ty}: one too big");
        assert_eq!(dontwait(a, &buf[..size - 32]), Ok(size - 32), "type {ty}: the biggest");
        // SAFETY: valid buffer.
        let n = unsafe { recv(b, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n as usize, size - 32, "type {ty}");
        // SAFETY: our fds.
        unsafe { (close(a), close(b)) };
    }
    // a stream takes any length, in pieces, whatever is still unread when it starts
    let [a, b] = pair(1);
    let data: Vec<u8> = (0..700_000u32).map(|i| i.wrapping_mul(7) as u8).collect();
    let want: Vec<u8> = [&data[..1000], &data[..100_000], &data[..]].concat();
    let t = std::thread::spawn(move || {
        for part in [&data[..1000], &data[..100_000], &data[..]] {
            // SAFETY: valid buffer.
            let n = unsafe { send(a, part.as_ptr().cast(), part.len(), 0) };
            assert_eq!(n as usize, part.len(), "blocking send");
        }
        a
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut got = vec![0u8; want.len()];
    let mut n = 0;
    while n < want.len() {
        // SAFETY: valid buffer.
        let r = unsafe { recv(b, got[n..].as_mut_ptr().cast(), 30_000.min(want.len() - n), 0) };
        assert!(r > 0, "recv at {n}: {r}");
        n += r as usize;
    }
    assert!(got == want, "the bytes of the stream arrive in order and whole");
    let a = t.join().unwrap();
    // a sender waiting in poll() is woken by the reader
    set_int(a, 7, 4096);
    while dontwait(a, &buf).is_ok() {}
    let t = later(move || {
        let mut into = vec![0u8; 1 << 16];
        // SAFETY: valid buffer.
        while unsafe { recv(b, into.as_mut_ptr().cast(), into.len(), DONTWAIT) } > 0 {}
    });
    assert_eq!(revents(a, OUT, 5000), OUT, "woken when there is room");
    t.join().unwrap();
    // SAFETY: our fds.
    unsafe { (close(a), close(b)) };
}

fn close_fd(fd: i32) {
    // SAFETY: our fd.
    assert_eq!(unsafe { close(fd) }, 0);
}

/// A receive of at most `room` bytes: (result or errno, msg_flags).
fn peek_len(fd: i32, room: usize, fl: i32) -> (Result<usize, i32>, i32) {
    let mut buf = vec![0u8; room];
    let mut iov = [buf.as_mut_ptr() as usize, room];
    let mut m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: std::ptr::null_mut(),
        controllen: 0,
        flags: -1,
    };
    // SAFETY: m points at valid locals.
    let n = unsafe { recvmsg(fd, &mut m, fl) };
    if n < 0 { (Err(errno()), 0) } else { (Ok(n as usize), m.flags) }
}

fn rd(fd: i32) -> Result<usize, i32> {
    let mut b = [0u8; 16];
    // SAFETY: valid buffer.
    let n = unsafe { read(fd, b.as_mut_ptr().cast(), 16) };
    if n < 0 { Err(errno()) } else { Ok(n as usize) }
}

fn wr(fd: i32) -> Result<usize, i32> {
    // SAFETY: valid buffer.
    let n = unsafe { send(fd, b"abc".as_ptr().cast(), 3, NOSIGNAL) };
    if n < 0 { Err(errno()) } else { Ok(n as usize) }
}

/// What the end of one side does to the other, and the smaller rules of AF_UNIX.
fn peer_end() {
    // datagrams: a gone peer refuses, and reading finds nothing rather than an end
    let [a, b] = pair(2 | NONBLOCK);
    close_fd(a);
    assert_eq!(rd(b), Err(EAGAIN), "dgram read, peer closed");
    assert_eq!(revents(b, IN, 0), 0, "nothing to read");
    assert_eq!(wr(b), Err(ECONNREFUSED), "dgram write, peer closed");
    assert_eq!(wr(b), Err(ENOTCONN), "and then there is no peer");
    close_fd(b);
    // a socket without a peer, whatever its type
    for ty in [1, 2, 5] {
        // SAFETY: valid buffer; no address.
        let r = unsafe {
            let s = socket(1, ty, 0);
            let r = sendto(s, b"abc".as_ptr().cast(), 3, NOSIGNAL, std::ptr::null(), 0);
            let r = (r, errno());
            close(s);
            r
        };
        assert_eq!(r, (-1, ENOTCONN), "type {ty}");
    }
    // unread data at the close resets the peer, also after an end of file
    let [a, b] = pair(1);
    assert_eq!(wr(b), Ok(3));
    // SAFETY: our fd.
    assert_eq!(unsafe { shutdown(a, 2) }, 0);
    assert_eq!(rd(b), Ok(0));
    close_fd(a);
    assert_eq!(rd(b), Err(ECONNRESET));
    close_fd(b);
    // sendto() on a connected stream
    let [a, b] = pair(1);
    let mut sa = [0u8; 20];
    sa[0] = 1;
    sa[3..14].copy_from_slice(b"nonexistent");
    // SAFETY: valid buffer and sockaddr_un.
    let r = unsafe { sendto(a, b"abc".as_ptr().cast(), 3, 0, sa.as_ptr(), 14) };
    assert_eq!((r, errno()), (-1, EISCONN));
    // zero length receives on a stream say nothing is cut off
    assert_eq!(wr(b), Ok(3));
    for fl in [0, PEEK, TRUNC, PEEK | TRUNC] {
        assert_eq!(peek_len(a, 0, fl), (Ok(0), 0), "stream, flags {fl:#x}");
    }
    assert_eq!(peek_len(a, 8, PEEK | TRUNC), (Ok(3), 0), "the data is still there");
    close_fd(a);
    close_fd(b);
    // on packets they do
    let [a, b] = pair(5);
    assert_eq!(wr(b), Ok(3));
    assert_eq!(peek_len(a, 0, PEEK), (Ok(0), TRUNC));
    assert_eq!(peek_len(a, 0, PEEK | TRUNC), (Ok(3), TRUNC));
    assert_eq!(peek_len(a, 0, 0), (Ok(0), TRUNC));
    assert_eq!(peek_len(a, 8, DONTWAIT).0, Err(EAGAIN), "consumed");
    close_fd(a);
    close_fd(b);
    // an edge triggered watcher hears of data that arrives on top of unread data
    let [a, b] = pair(1);
    // SAFETY: a new epoll instance; `ev` is a struct epoll_event (packed on x86-64).
    unsafe {
        let ep = epoll_create1(0);
        let mut ev = [1u32 | 1 << 31, b as u32, 0]; // EPOLLIN | EPOLLET
        assert_eq!(epoll_ctl(ep, 1, b, ev.as_mut_ptr().cast()), 0);
        let mut got = [0u32; 3];
        for round in 0..2 {
            assert_eq!(wr(a), Ok(3));
            assert_eq!(epoll_wait(ep, got.as_mut_ptr().cast(), 1, 1000), 1, "round {round}");
            assert_eq!(epoll_wait(ep, got.as_mut_ptr().cast(), 1, 100), 0, "once");
        }
        close_fd(ep);
    }
    // TIOCOUTQ: what the peer has not taken; nothing once it is gone
    let queued = |fd: i32| {
        let mut n = -1i32;
        // SAFETY: TIOCOUTQ writes an int.
        assert_eq!(unsafe { ioctl(fd, 0x5411, &mut n) }, 0, "TIOCOUTQ: {}", errno());
        n
    };
    assert!(queued(a) > 0);
    close_fd(b);
    assert_eq!(queued(a), 0);
    // a socket cannot be opened through /proc
    let e = std::fs::File::options().write(true).open(format!("/proc/self/fd/{a}")).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(ENXIO));
    // forcing a buffer size needs CAP_NET_ADMIN, which a container does not have
    for name in [32, 33] {
        let v = 1i32 << 20;
        // SAFETY: a valid int.
        let r = unsafe { setsockopt(a, 1, name, (&v as *const i32).cast(), 4) };
        assert_eq!((r, errno()), (-1, EPERM));
    }
    close_fd(a);
    // a passed descriptor is closed with the receiver that never took it
    for _ in 0..3 {
        let [a, b] = pair(1);
        let mut p = [0i32; 2];
        // SAFETY: valid out array; O_NONBLOCK.
        assert_eq!(unsafe { pipe2(p.as_mut_ptr(), NONBLOCK) }, 0);
        send_fd(a, b"f", p[1]);
        close_fd(p[1]);
        assert_eq!(rd(p[0]), Err(EAGAIN), "still on its way");
        close_fd(b);
        assert_eq!(rd(p[0]), Ok(0), "closed at once");
        close_fd(a);
        close_fd(p[0]);
    }
}

/// Socket options, bad arguments, and passed files that nobody takes out.
fn options_and_edges() {
    let [a, b] = pair(1);
    // SO_REUSEADDR, SO_BROADCAST, SO_KEEPALIVE, SO_NO_CHECK, SO_PASSCRED
    for name in [2, 6, 9, 11, 16] {
        let get = || i32::from_le_bytes(opt(a, 1, name).unwrap().try_into().unwrap());
        assert_eq!(get(), 0, "option {name}");
        set_int(a, name, 1);
        assert_eq!(get(), 1, "option {name}");
    }
    assert_eq!(opt(a, 1, -1), Err(ENOPROTOOPT));
    assert_eq!(opt(a, 263, 3), Err(EOPNOTSUPP));
    set_int(a, 16, 0);
    close_fd(a);
    close_fd(b);
    // MSG_WAITALL gives up with what it has when SO_RCVTIMEO passes
    let [a, b] = pair(1);
    let tv = [0i64, 100_000];
    // SAFETY: a struct timeval.
    assert_eq!(unsafe { setsockopt(b, 1, 20, tv.as_ptr().cast(), 16) }, 0);
    assert_eq!(wr(a), Ok(3));
    assert_eq!(peek_len(b, 16, 0x100).0, Ok(3), "MSG_WAITALL");
    // what was queued is still there after both sides shut down
    assert_eq!(wr(a), Ok(3));
    // SAFETY: our fds.
    unsafe { assert_eq!((shutdown(a, 2), shutdown(b, 2)), (0, 0)) };
    assert_eq!(rd(b), Ok(3));
    close_fd(a);
    close_fd(b);
    // read() takes the bytes and closes the files that came with them
    for ty in [1, 2, 5] {
        let [a, b] = pair(ty);
        let mut p = [0i32; 2];
        // SAFETY: valid out array; O_NONBLOCK.
        assert_eq!(unsafe { pipe2(p.as_mut_ptr(), NONBLOCK) }, 0);
        send_fd(a, b"f", p[1]);
        close_fd(p[1]);
        assert_eq!(rd(b), Ok(1));
        assert_eq!(rd(p[0]), Ok(0), "type {ty}");
        close_fd(p[0]);
        // a receive without any buffer gets the files
        send_fd(a, b"f", a);
        let (n, got) = recv_fd(b, &mut []);
        assert!(n == 0 && got >= 0, "type {ty}: {n} {got}");
        close_fd(got);
        if ty == 1 {
            assert_eq!(rd(b), Ok(1), "the byte stays in a stream");
        } else {
            assert_eq!(peek_len(b, 8, DONTWAIT).0, Err(EAGAIN), "the packet is gone");
        }
        close_fd(a);
        close_fd(b);
    }
    // a mapping beyond the end of its file cannot be sent
    let [a, b] = pair(1);
    let f = std::fs::File::create_new("/tmp-mapped").unwrap();
    // SAFETY: a new read-only shared mapping of one page.
    let m = unsafe { mmap(std::ptr::null_mut(), 4096, 1, 1, f.as_raw_fd(), 0) };
    assert_ne!(m as isize, -1);
    // SAFETY: the kernel checks the buffer.
    let r = unsafe { send(a, m.cast(), 4096, NOSIGNAL) };
    assert_eq!((r, errno()), (-1, EFAULT), "beyond the end of the file");
    std::fs::remove_file("/tmp-mapped").unwrap();
    close_fd(a);
    close_fd(b);
}

/// Shutdown on datagram and packet pairs, and what wakes a poll() that waits for it.
fn packet_shutdowns() {
    const OUT: i32 = 4;
    const HUP: i32 = 0x10;
    const RDHUP: i32 = 0x2000;
    // revents of a poll() in another thread while `trigger` runs
    let blocked = |fd: i32, events: i32, trigger: &dyn Fn()| {
        let t = std::thread::spawn(move || revents(fd, events, 1000));
        std::thread::sleep(std::time::Duration::from_millis(100));
        trigger();
        t.join().unwrap()
    };
    // SAFETY: our fds.
    let down = |fd: i32, how: i32| unsafe { assert_eq!(shutdown(fd, how), 0) };
    for ty in [2, 5] {
        let [a, b] = pair(ty);
        down(a, 2);
        assert_eq!(revents(a, IN | OUT | RDHUP, 0), IN | OUT | RDHUP | HUP, "type {ty}");
        close_fd(a);
        close_fd(b);
        let [a, b] = pair(ty);
        assert_eq!(blocked(a, 0, &|| down(a, 2)), HUP, "type {ty}: own shutdown");
        close_fd(a);
        close_fd(b);
        let [a, b] = pair(ty);
        assert_eq!(blocked(a, RDHUP, &|| down(a, 0)), RDHUP, "type {ty}: own SHUT_RD");
        close_fd(a);
        close_fd(b);
        let [a, b] = pair(ty);
        let seen = blocked(a, RDHUP, &|| down(b, 1));
        assert_eq!(seen, if ty == 5 { RDHUP } else { 0 }, "type {ty}: peer's SHUT_WR");
        // nothing to read: a packet socket sees the end, a datagram socket does not
        for fl in [0, PEEK, TRUNC, PEEK | TRUNC] {
            let want = if ty == 5 { (Ok(0), 0) } else { (Err(EAGAIN), 0) };
            assert_eq!(peek_len(a, 0, fl | DONTWAIT), want, "type {ty}, flags {fl:#x}");
        }
        close_fd(a);
        close_fd(b);
        // empty messages are messages
        let [a, b] = pair(ty);
        for _ in 0..2 {
            // SAFETY: a zero length send touches no buffer.
            assert_eq!(unsafe { send(b, std::ptr::null(), 0, 0) }, 0);
        }
        assert_eq!(peek_len(a, 1, DONTWAIT).0, Ok(0));
        assert_eq!(peek_len(a, 1, DONTWAIT).0, Ok(0));
        assert_eq!(peek_len(a, 1, DONTWAIT).0, Err(EAGAIN));
        close_fd(a);
        close_fd(b);
    }
    // a full datagram sender is not writable after SHUT_WR either, only once read
    let [a, b] = pair(2);
    let buf = [b'x'; 4096];
    // SAFETY: a valid buffer.
    let fill = || unsafe { send(a, buf.as_ptr().cast(), buf.len(), DONTWAIT) };
    let mut sent = 0;
    while fill() > 0 {
        sent += 1;
        assert!(sent < 1 << 16);
    }
    assert_eq!(errno(), EAGAIN);
    assert_eq!(revents(a, OUT, 0), 0, "full");
    down(a, 1);
    assert_eq!(revents(a, OUT, 0), 0, "full, shut down");
    while peek_len(b, 4096, DONTWAIT).0.is_ok() {}
    assert_eq!(revents(a, OUT, 0), OUT, "drained");
    close_fd(a);
    close_fd(b);
}

/// A socket has a mode (bind() uses it), its own filesystem, and connect() needs to write it.
fn modes() {
    let path = "/tmp-mode.sock";
    let mut sa = [0u8; 110];
    sa[0] = 1;
    sa[2..2 + path.len()].copy_from_slice(path.as_bytes());
    let len = 2 + path.len() as u32 + 1;
    // SAFETY: AF_UNIX sockets, a sockaddr_un of `len` bytes, a 120 byte struct statfs.
    unsafe {
        let l = socket(1, 1, 0);
        let mut fs = [0i64; 15];
        assert_eq!(syscall(138, l, fs.as_mut_ptr()), 0); // fstatfs
        assert_eq!((fs[0], fs[1], fs[8]), (0x534F_434B, 4096, 255), "SOCKFS_MAGIC");
        assert_eq!(syscall(91, l, 0o765), 0, "fchmod: {}", errno());
        let old = syscall(95, 0o123); // umask
        assert_eq!(bind(l, sa.as_ptr(), len), 0, "bind: {}", errno());
        syscall(95, old);
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).unwrap();
        assert_eq!(m.permissions().mode(), 0o140644);
        assert!(m.atime() != 0 && m.atime() == m.mtime() && m.atime() == m.ctime());
        assert_eq!(listen(l, 4), 0);
        let pid = fork();
        if pid == 0 {
            // 0644: somebody else may not write it
            let ok = syscall(106, 1000) == 0
                && syscall(105, 1000) == 0
                && connect(socket(1, 1, 0), sa.as_ptr(), len) == -1
                && errno() == 13;
            _exit(!ok as i32);
        }
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "connect without write permission is EACCES");
        close_fd(l);
    }
    std::fs::remove_file(path).unwrap();
}

/// listen(), credentials and what a listener's close does to those still waiting.
fn listeners() {
    let name = b"\0winlinux-fixture-listen";
    let mut sa = [0u8; 110];
    sa[0] = 1;
    sa[2..2 + name.len()].copy_from_slice(name);
    let len = 2 + name.len() as u32;
    // SAFETY: AF_UNIX sockets and a sockaddr_un of `len` bytes.
    let new = |ty: i32| unsafe {
        let fd = socket(1, ty, 0);
        assert!(fd >= 0);
        fd
    };
    // SAFETY: as above.
    let conn = |fd: i32| match unsafe { connect(fd, sa.as_ptr(), len) } {
        0 => Ok(()),
        _ => Err(errno()),
    };
    let listener = |backlog: i32| {
        let l = new(1);
        // SAFETY: as above.
        unsafe {
            assert_eq!(bind(l, sa.as_ptr(), len), 0, "bind: {}", errno());
            assert_eq!(listen(l, backlog), 0);
        }
        l
    };
    let cred = |fd: i32| {
        let v = opt(fd, 1, 17).unwrap();
        [0, 4, 8].map(|i| u32::from_le_bytes(v[i..i + 4].try_into().unwrap()))
    };
    // a backlog of 0 holds one connection
    let l = listener(0);
    // SAFETY: plain syscall.
    let me = unsafe { getpid() } as u32;
    assert_eq!(cred(l), [me, 0, 0], "a listener's own credentials");
    let (c, d) = (new(1 | NONBLOCK), new(1 | NONBLOCK));
    assert_eq!(conn(c), Ok(()));
    assert_eq!(conn(d), Err(EAGAIN), "backlog full");
    close_fd(d);
    // SO_PEERCRED of a client is the listener's, before anybody accepted
    assert_eq!(cred(c), [me, 0, 0], "before accept");
    // SAFETY: the child only connects, looks and exits.
    unsafe {
        close_fd(c);
        let _ = accept(l, std::ptr::null_mut(), std::ptr::null_mut());
        let pid = fork();
        if pid == 0 {
            let c = new(1);
            let ok = conn(c).is_ok() && cred(c)[0] == me;
            _exit(!ok as i32);
        }
        let mut st = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "the child sees its parent as the peer");
    }
    close_fd(l);
    // closing a listener resets who still waits to be accepted
    let l = listener(5);
    let c = new(1);
    assert_eq!(conn(c), Ok(()));
    close_fd(l);
    assert_eq!(revents(c, IN, 1000) & 0x18, 0x18, "EPOLLERR and EPOLLHUP");
    assert_eq!(i32::from_le_bytes(opt(c, 1, 4).unwrap().try_into().unwrap()), ECONNRESET);
    assert_eq!(rd(c), Ok(0), "the error was taken by SO_ERROR");
    close_fd(c);
    let l = listener(5);
    let c = new(1);
    assert_eq!(conn(c), Ok(()));
    close_fd(l);
    assert_eq!(rd(c), Err(ECONNRESET));
    assert_eq!(rd(c), Ok(0));
    close_fd(c);
    // a connection that was accepted keeps neither the name nor the listener alive
    let l = listener(5);
    let c = new(1);
    assert_eq!(conn(c), Ok(()));
    // SAFETY: as above.
    let a = unsafe { accept(l, std::ptr::null_mut(), std::ptr::null_mut()) };
    assert!(a >= 0);
    close_fd(l);
    let d = new(1);
    assert_eq!(conn(d), Err(ECONNREFUSED), "nobody listens any more");
    close_fd(d);
    let l = listener(5); // binds the same name
    close_fd(l);
    close_fd(a);
    close_fd(c);
    // datagram sockets do not accept
    let d = new(2);
    // SAFETY: as above.
    assert_eq!(unsafe { accept(d, std::ptr::null_mut(), std::ptr::null_mut()) }, -1);
    assert_eq!(errno(), EOPNOTSUPP);
    close_fd(d);
}

/// The listener is left to a child and closed at once (python's forkserver, daemons).
fn handed_on() {
    use std::io::{Read, Write};
    for round in 0..5 {
        let l = UnixListener::bind("/tmp/hand.sock").unwrap();
        // SAFETY: the child accepts one connection and exits.
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            let _ = l.accept().unwrap().0.write_all(b"k");
            // SAFETY: plain exit.
            unsafe { _exit(0) };
        }
        drop(l);
        let mut c = UnixStream::connect("/tmp/hand.sock").unwrap_or_else(|e| panic!("{round}: {e}"));
        let mut b = [0u8; 1];
        c.read_exact(&mut b).unwrap();
        let mut st = 0;
        // SAFETY: our child.
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        std::fs::remove_file("/tmp/hand.sock").unwrap();
    }
}

/// A server that listens and leaves accepting to the workers it forks (nginx, postgres).
fn prefork() {
    use std::io::{Read, Write};
    let l = UnixListener::bind("/tmp/prefork.sock").unwrap();
    let ask = |i: i32| {
        let c = UnixStream::connect("/tmp/prefork.sock").unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
        (i, c)
    };
    let answered = |(i, mut c): (i32, UnixStream)| {
        let mut b = [0u8; 1];
        c.read_exact(&mut b).unwrap_or_else(|e| panic!("client {i} got no worker: {e}"));
    };
    // these wait in the queue before there is any worker
    let early: Vec<_> = (0..5).map(ask).collect();
    let workers: Vec<i32> = (0..3)
        .map(|w| {
            // SAFETY: the child serves until it is killed.
            let pid = unsafe { fork() };
            assert!(pid >= 0, "fork");
            if pid == 0 {
                l.set_nonblocking(w == 0).unwrap(); // shared with the others: all poll first
                loop {
                    assert!(revents(l.as_raw_fd(), IN, -1) & IN != 0);
                    if let Ok((mut c, _)) = l.accept() {
                        let _ = c.write_all(b"k");
                    }
                }
            }
            pid
        })
        .collect();
    early.into_iter().for_each(answered);
    (5..60).map(ask).for_each(answered);
    for w in workers {
        // SAFETY: our child.
        unsafe {
            assert_eq!(kill(w, 9), 0);
            let mut st = 0;
            assert_eq!(waitpid(w, &mut st, 0), w);
        }
    }
    std::fs::remove_file("/tmp/prefork.sock").unwrap();
}

/// Only the last close with unread data resets the peer: not that of a parent whose child holds
/// the socket too, but the child's, when it ends without reading.
fn closed_by_one_of_two() {
    let [a, b] = pair(1);
    let [go, gone] = pair(1);
    say(b, b"unread");
    // SAFETY: the child waits for one byte and exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let mut x = 0u8;
        // SAFETY: room for one byte; plain close and exit.
        unsafe {
            close(b);
            close(go);
            _exit((read(gone, (&raw mut x).cast(), 1) != 1) as i32);
        }
    }
    close_fd(a);
    assert_eq!(int(b, 4), 0, "SO_ERROR after the close of one of two holders");
    assert_eq!(revents(b, IN, 100), 0, "poll after the close of one of two holders");
    say(go, b"g");
    let mut st = -1;
    // SAFETY: our child.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 0);
    assert_eq!(rd(b), Err(ECONNRESET), "read after the last holder ended with unread data");
    for fd in [b, go, gone] {
        close_fd(fd);
    }
}

fn main() {
    timeouts();
    send_buffer();
    peer_end();
    options_and_edges();
    packet_shutdowns();
    modes();
    listeners();
    prefork();
    handed_on();
    unreceived_fds();
    closed_by_one_of_two();
    partial_write();
    datagram_at_once();
    shutdowns();
    poll_while_receiving();
    accept_right_after_connect();
    credentials();
    unnamed_sender();
    edge_when_room();
    stream_reads();
    options();
    // stream over a path; socket file type; errors for missing / non-listening names
    let l = UnixListener::bind("/tmp/a.sock").unwrap();
    let md = std::fs::metadata("/tmp/a.sock").unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::mode(&md) & 0o170000, 0o140000, "S_IFSOCK");
    assert_eq!(UnixListener::bind("/tmp/a.sock").unwrap_err().kind(), ErrorKind::AddrInUse);
    assert_eq!(UnixStream::connect("/tmp/missing.sock").unwrap_err().kind(), ErrorKind::NotFound);
    let _bound = UnixDatagram::bind("/tmp/dg-only.sock").unwrap();
    let e = UnixStream::connect("/tmp/dg-only.sock").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(91), "EPROTOTYPE: {e}");
    let mut c = UnixStream::connect("/tmp/a.sock").unwrap();
    let (mut s, _) = l.accept().unwrap();
    c.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
    s.write_all(&vec![7u8; 200_000]).unwrap(); // > 64 KiB, < Linux's socket buffer
    let mut big = vec![0u8; 200_000];
    c.read_exact(&mut big).unwrap();
    assert!(big.iter().all(|&x| x == 7));
    // SO_PEERCRED: the peer is this process
    let mut cred = [0i32; 3];
    let mut len = 12u32;
    // SAFETY: valid fd and buffers.
    unsafe {
        unsafe extern "C" {
            fn getsockopt(fd: i32, l: i32, o: i32, v: *mut c_void, len: *mut u32) -> i32;
        }
        assert_eq!(getsockopt(s.as_raw_fd(), 1, 17, cred.as_mut_ptr().cast(), &mut len), 0);
        assert_eq!(cred[0], getpid(), "SO_PEERCRED pid");
    }
    c.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(s.read(&mut b).unwrap(), 0, "EOF after shutdown(SHUT_WR)");

    // nonblocking accept + poll on the listener
    l.set_nonblocking(true).unwrap();
    assert_eq!(l.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    let _c2 = UnixStream::connect("/tmp/a.sock").unwrap();
    let mut pfd = [l.as_raw_fd(), 1];
    // SAFETY: valid pollfd.
    assert_eq!(unsafe { poll(&mut pfd, 1, 2000) }, 1, "listener readable");
    assert!(l.accept().is_ok());

    // abstract names
    let a = SocketAddr::from_abstract_name(b"winlinux-test").unwrap();
    let al = UnixListener::bind_addr(&a).unwrap();
    assert_eq!(UnixListener::bind_addr(&a).unwrap_err().kind(), ErrorKind::AddrInUse);
    let mut ac = UnixStream::connect_addr(&a).unwrap();
    ac.write_all(b"abs").unwrap();
    let (mut asv, _) = al.accept().unwrap();
    let mut b3 = [0u8; 3];
    asv.read_exact(&mut b3).unwrap();
    assert_eq!(&b3, b"abs");

    // datagrams over paths: boundaries, sender address, MSG_TRUNC
    let rx = UnixDatagram::bind("/tmp/rx.sock").unwrap();
    let tx = UnixDatagram::bind("/tmp/tx.sock").unwrap();
    tx.send_to(b"first", "/tmp/rx.sock").unwrap();
    tx.send_to(b"second!", "/tmp/rx.sock").unwrap();
    let mut d = [0u8; 16];
    let (n, from) = rx.recv_from(&mut d).unwrap();
    assert_eq!(&d[..n], b"first");
    assert_eq!(from.as_pathname().unwrap().to_str(), Some("/tmp/tx.sock"));
    // SAFETY: valid fd/buffer; MSG_TRUNC (0x20) returns the real datagram length.
    let n = unsafe { recv(rx.as_raw_fd(), d.as_mut_ptr().cast(), 3, 0x20) };
    assert_eq!(n, 7, "MSG_TRUNC length");
    assert_eq!(&d[..3], b"sec");
    rx.set_nonblocking(true).unwrap();
    assert_eq!(rx.recv(&mut d).unwrap_err().kind(), ErrorKind::WouldBlock, "rest discarded");

    // SOCK_SEQPACKET socketpair keeps boundaries
    let mut sv = [0i32; 2];
    // SAFETY: valid out array; AF_UNIX SOCK_SEQPACKET.
    unsafe {
        assert_eq!(socketpair(1, 5, 0, sv.as_mut_ptr()), 0);
        send(sv[0], b"ab".as_ptr().cast(), 2, 0);
        send(sv[0], b"cde".as_ptr().cast(), 3, 0);
        assert_eq!(recv(sv[1], d.as_mut_ptr().cast(), 16, 0), 2);
        assert_eq!(recv(sv[1], d.as_mut_ptr().cast(), 16, 0), 3);
    }

    // SCM_RIGHTS across processes: the child sends one end of its own pipe, exits
    // only after we confirm, and we read what it wrote through the received fd.
    // SAFETY: plain libc; the child only uses its own locals and _exit()s.
    unsafe {
        let mut sp = [0i32; 2];
        assert_eq!(socketpair(1, 1, 0, sp.as_mut_ptr()), 0);
        let pid = fork();
        if pid == 0 {
            let mut p = [0i32; 2];
            assert_eq!(pipe(p.as_mut_ptr()), 0);
            write(p[1], b"through".as_ptr().cast(), 7);
            send_fd(sp[1], b"F", p[0]);
            let mut ack = [0u8; 1];
            read(sp[1], ack.as_mut_ptr().cast(), 1);
            _exit(0);
        }
        let mut b1 = [0u8; 1];
        let (n, fd) = recv_fd(sp[0], &mut b1);
        assert_eq!((n, b1[0]), (1, b'F'));
        assert!(fd >= 0, "SCM_RIGHTS fd received");
        let mut got = [0u8; 7];
        assert_eq!(read(fd, got.as_mut_ptr().cast(), 7), 7);
        assert_eq!(&got, b"through");
        write(sp[0], b"k".as_ptr().cast(), 1);
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0);
        drop(std::fs::File::from_raw_fd(fd));
    }
    // A received fd must not leak into processes spawned meanwhile (the warm fork
    // spare): once we close the pipe's write end, the reader sees EOF (Erlang ports).
    // SAFETY: plain libc on our own fds; the child only _exit()s.
    unsafe {
        let (mut sp, mut p) = ([0i32; 2], [0i32; 2]);
        assert_eq!(socketpair(1, 1, 0, sp.as_mut_ptr()), 0);
        assert_eq!(pipe(p.as_mut_ptr()), 0);
        send_fd(sp[1], b"W", p[1]);
        drop(std::fs::File::from_raw_fd(p[1]));
        let mut b1 = [0u8; 1];
        let (_, w) = recv_fd(sp[0], &mut b1);
        assert!(w >= 0);
        let pid = fork();
        if pid == 0 {
            _exit(0);
        }
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        std::thread::sleep(std::time::Duration::from_millis(500)); // the spare spawns now
        drop(std::fs::File::from_raw_fd(w));
        let mut pf = [p[0], 1];
        assert_eq!(poll(&mut pf, 1, 3000), 1, "EOF after the last writer closed");
        assert_eq!(read(p[0], b1.as_mut_ptr().cast(), 1), 0);
    }
    std::fs::remove_file("/tmp/a.sock").unwrap();
    assert_eq!(UnixStream::connect("/tmp/a.sock").unwrap_err().kind(), ErrorKind::NotFound);
    println!("unix OK");
}
