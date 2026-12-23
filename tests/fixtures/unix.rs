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

fn main() {
    poll_while_receiving();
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
