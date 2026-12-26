// What the two ends of an AF_UNIX socket know of each other. Datagram sockets with a name: a full
// receiver stops its senders, its close and shutdown reach them at once, an edge for each message.
// Credentials as they were asked for when a message was sent. The names of both ends of an accepted
// connection, and its reset. Signals end a read().
// Run with `winlinux run --host-elf target/fixtures/unix_peers alpine:3.20`.
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::time::{Duration, Instant};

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
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn bind(fd: i32, a: *const u8, len: u32) -> i32;
    fn listen(fd: i32, n: i32) -> i32;
    fn connect(fd: i32, a: *const u8, len: u32) -> i32;
    fn accept(fd: i32, a: *mut u8, len: *mut u32) -> i32;
    fn getpeername(fd: i32, a: *mut u8, len: *mut u32) -> i32;
    fn getsockname(fd: i32, a: *mut u8, len: *mut u32) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn sendmsg(fd: i32, m: *const MsgHdr, fl: i32) -> isize;
    fn recvmsg(fd: i32, m: *mut MsgHdr, fl: i32) -> isize;
    fn send(fd: i32, b: *const c_void, n: usize, fl: i32) -> isize;
    fn sendto(fd: i32, b: *const c_void, n: usize, fl: i32, a: *const u8, len: u32) -> isize;
    fn recvfrom(fd: i32, b: *mut c_void, n: usize, fl: i32, a: *mut u8, len: *mut u32) -> isize;
    fn read(fd: i32, b: *mut c_void, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn poll(fds: *mut [i32; 2], n: u64, timeout: i32) -> i32;
    fn setsockopt(fd: i32, l: i32, o: i32, v: *const u8, len: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, o: i32, v: *mut u8, len: *mut u32) -> i32;
    fn ioctl(fd: i32, req: u64, arg: *mut i32) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut u8) -> i32;
    fn epoll_wait(ep: i32, ev: *mut u8, n: i32, timeout: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn kill(pid: i32, sig: i32) -> i32;
    fn getpid() -> i32;
    fn sigaction(sig: i32, new: *const [u64; 19], old: *mut [u64; 19]) -> i32;
    fn setitimer(which: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
}

const STREAM: i32 = 1;
const DGRAM: i32 = 2;
const PACKET: i32 = 5;
const NONBLOCK: i32 = 0x800;
const DONTWAIT: i32 = 0x40;
const NOSIGNAL: i32 = 0x4000;
const IN: i32 = 1;
const OUT: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_PASSCRED: i32 = 16;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EPIPE: i32 = 32;
const ECONNRESET: i32 = 104;
const EISCONN: i32 = 106;
const ECONNREFUSED: i32 = 111;
/// What a message says that was sent when nobody had asked for credentials.
const NOBODY: [u32; 3] = [0, 65534, 65534];

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn res(n: isize) -> Result<usize, i32> {
    if n < 0 { Err(errno()) } else { Ok(n as usize) }
}

/// A sockaddr_un and its length: abstract if the name begins with a zero.
fn addr(name: &str) -> (Vec<u8>, u32) {
    let mut a = vec![1u8, 0];
    a.extend(name.as_bytes());
    if !name.starts_with('\0') {
        a.push(0);
    }
    let n = a.len() as u32;
    (a, n)
}

fn new(ty: i32) -> i32 {
    // SAFETY: plain call.
    let fd = unsafe { socket(1, ty, 0) };
    assert!(fd >= 0);
    fd
}

fn pair(ty: i32) -> [i32; 2] {
    let mut sv = [0i32; 2];
    // SAFETY: valid out array.
    assert_eq!(unsafe { socketpair(1, ty, 0, sv.as_mut_ptr()) }, 0);
    sv
}

fn bound(ty: i32, name: &str) -> i32 {
    let fd = new(ty);
    let (a, n) = addr(name);
    // SAFETY: a sockaddr_un of n bytes.
    assert_eq!(unsafe { bind(fd, a.as_ptr(), n) }, 0, "bind {name:?}: {}", errno());
    fd
}

fn conn(fd: i32, name: &str) -> Result<usize, i32> {
    let (a, n) = addr(name);
    // SAFETY: a sockaddr_un of n bytes.
    res(unsafe { connect(fd, a.as_ptr(), n) } as isize)
}

fn shut(fd: i32) {
    // SAFETY: our fd.
    unsafe { close(fd) };
}

fn put(fd: i32, b: &[u8]) -> Result<usize, i32> {
    // SAFETY: valid buffer.
    res(unsafe { send(fd, b.as_ptr().cast(), b.len(), NOSIGNAL) })
}

fn put_to(fd: i32, b: &[u8], name: &str, fl: i32) -> Result<usize, i32> {
    let (a, n) = addr(name);
    // SAFETY: valid buffer and sockaddr_un.
    res(unsafe { sendto(fd, b.as_ptr().cast(), b.len(), NOSIGNAL | fl, a.as_ptr(), n) })
}

/// recvfrom() of up to `room` bytes: how many, and the sender's address.
fn get(fd: i32, room: usize, fl: i32) -> Result<(usize, Vec<u8>), i32> {
    let (mut b, mut a, mut n) = (vec![0u8; room], [0u8; 110], 110u32);
    // SAFETY: valid buffers of the lengths given.
    let r = unsafe { recvfrom(fd, b.as_mut_ptr().cast(), room, fl, a.as_mut_ptr(), &mut n) };
    res(r).map(|r| (r, a[..n as usize].to_vec()))
}

fn got(fd: i32) -> Result<usize, i32> {
    get(fd, 1 << 17, DONTWAIT).map(|r| r.0)
}

fn set(fd: i32, name: i32, v: &[u8]) {
    // SAFETY: valid buffer of that length.
    assert_eq!(unsafe { setsockopt(fd, 1, name, v.as_ptr(), v.len() as u32) }, 0, "set {name}");
}

fn int(fd: i32, name: i32) -> i32 {
    let (mut v, mut n) = ([0u8; 4], 4);
    // SAFETY: valid buffer and length.
    assert_eq!(unsafe { getsockopt(fd, 1, name, v.as_mut_ptr(), &mut n) }, 0);
    i32::from_le_bytes(v)
}

fn revents(fd: i32, events: i32, ms: i32) -> i32 {
    let mut pfd = [fd, events];
    // SAFETY: a valid pollfd (events and revents share the second word).
    assert!(unsafe { poll(&mut pfd, 1, ms) } >= 0);
    pfd[1] >> 16
}

/// TIOCOUTQ (0x5411) or FIONREAD (0x541b).
fn count(fd: i32, what: u64) -> i32 {
    let mut n = -1;
    // SAFETY: both write an int.
    assert_eq!(unsafe { ioctl(fd, what, &mut n) }, 0);
    n
}

/// Sends `b` with a control message (SOL_SOCKET, `ty`).
fn put_ctl(fd: i32, b: &[u8], ty: i32, data: &[u8]) {
    let mut iov = [b.as_ptr() as usize, b.len()];
    let mut ctl = [0u8; 32];
    ctl[..8].copy_from_slice(&(16 + data.len() as u64).to_le_bytes());
    ctl[8] = 1;
    ctl[12..16].copy_from_slice(&ty.to_le_bytes());
    ctl[16..16 + data.len()].copy_from_slice(data);
    let m = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: ctl.as_mut_ptr(),
        controllen: (16 + data.len()).next_multiple_of(8),
        flags: 0,
    };
    // SAFETY: m points at valid locals.
    assert_eq!(unsafe { sendmsg(fd, &m, 0) }, b.len() as isize, "sendmsg: {}", errno());
}

/// recvmsg: how many bytes and whose they are.
fn whose(fd: i32, room: usize) -> (usize, [u32; 3]) {
    let mut b = vec![0u8; room];
    let mut iov = [b.as_mut_ptr() as usize, room];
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
    let n = unsafe { recvmsg(fd, &mut m, DONTWAIT) };
    assert!(n >= 0, "recvmsg: {}", errno());
    assert_eq!(ctl[8..16], [1, 0, 0, 0, 2, 0, 0, 0], "SCM_CREDENTIALS");
    let at = |i: usize| u32::from_le_bytes(ctl[i..i + 4].try_into().unwrap());
    (n as usize, [at(16), at(20), at(24)])
}

fn child(f: impl FnOnce() -> bool) -> i32 {
    // SAFETY: the child runs `f` and exits.
    unsafe {
        let pid = fork();
        assert!(pid >= 0, "fork");
        if pid == 0 {
            _exit(!f() as i32);
        }
        pid
    }
}

fn ended(pid: i32) -> i32 {
    let mut st = -1;
    // SAFETY: our child.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}

/// Two datagram sockets with names, connected to each other.
fn friends(names: [&str; 2], fl: i32) -> [i32; 2] {
    let [a, b] = names.map(|n| bound(DGRAM | fl, n));
    assert_eq!((conn(a, names[1]), conn(b, names[0])), (Ok(0), Ok(0)));
    [a, b]
}

fn unlink(names: [&str; 2]) {
    for n in names.iter().filter(|n| !n.starts_with('\0')) {
        std::fs::remove_file(n).unwrap();
    }
}

/// A receiver that does not read stops its senders.
fn full() {
    for names in [["\0peers-a", "\0peers-b"], ["/tmp/peers-a", "/tmp/peers-b"]] {
        let [a, b] = friends(names, NONBLOCK);
        let room = int(a, SO_SNDBUF);
        let part = vec![1u8; room as usize / 4];
        let fill = || {
            let mut n = 0;
            while put(a, &part).is_ok() {
                n += 1;
                assert!(n < 100, "a sender without a limit");
            }
            assert_eq!(errno(), EAGAIN);
            n
        };
        let n = fill();
        assert!(n >= 2, "{n} fit");
        assert_eq!(revents(a, OUT, 0), 0, "no room");
        // a larger buffer lets it send again
        set(a, SO_SNDBUF, &(room * 2).to_le_bytes());
        assert_eq!(put(a, &part), Ok(part.len()));
        let n = n + 1 + fill();
        // and so does a reader, whom a blocked sender or poll() hears of
        let t = std::thread::spawn(move || revents(a, OUT, 5000));
        std::thread::sleep(Duration::from_millis(50));
        for i in 0..n {
            assert_eq!(got(b), Ok(part.len()), "{i} of {n}");
        }
        assert_eq!(got(b), Err(EAGAIN));
        assert_eq!(t.join().unwrap(), OUT);
        assert_eq!(put(a, b"x"), Ok(1));
        assert_eq!(got(b), Ok(1));
        shut(a);
        shut(b);
        unlink(names);
    }
    // small messages have a limit too, also without a connection
    let (a, b) = (new(DGRAM), bound(DGRAM, "\0peers-small"));
    let mut n = 0;
    while put_to(a, b"small", "\0peers-small", DONTWAIT).is_ok() {
        n += 1;
        assert!(n < 100_000, "a sender without a limit");
    }
    assert_eq!(errno(), EAGAIN);
    let t = std::thread::spawn(move || put_to(a, b"last", "\0peers-small", 0));
    std::thread::sleep(Duration::from_millis(50));
    for i in 0..n {
        assert_eq!(got(b), Ok(5), "{i} of {n}");
    }
    assert_eq!(t.join().unwrap(), Ok(4));
    assert_eq!(get(b, 9, 0).unwrap().0, 4);
    // a sender that waits hears of the close
    while put_to(a, b"small", "\0peers-small", DONTWAIT).is_ok() {}
    let t = std::thread::spawn(move || put_to(a, b"last", "\0peers-small", 0));
    std::thread::sleep(Duration::from_millis(50));
    shut(b);
    assert_eq!(t.join().unwrap(), Err(ECONNREFUSED), "blocked while the receiver closed");
    shut(a);
}

/// What the end of a named datagram socket does to those who send to it.
fn gone() {
    let names = ["\0peers-a", "\0peers-b"];
    for _ in 0..20 {
        let [a, b] = friends(names, NONBLOCK);
        shut(a);
        assert_eq!(put(b, b"abc"), Err(ECONNREFUSED), "the first write after the close");
        shut(b);
    }
    // what it had not read is gone, passed files too
    let [a, b] = friends(names, NONBLOCK);
    let mut p = [0i32; 2];
    // SAFETY: valid out array.
    assert_eq!(unsafe { pipe2(p.as_mut_ptr(), NONBLOCK) }, 0);
    put_ctl(b, b"f", 1, &p[1].to_le_bytes());
    shut(p[1]);
    let mut x = [0u8; 1];
    // SAFETY: room for one byte.
    let mut rd = || res(unsafe { read(p[0], x.as_mut_ptr().cast(), 1) });
    assert_eq!(rd(), Err(EAGAIN), "still on its way");
    assert!(count(b, 0x5411) > 0);
    assert_eq!(revents(b, OUT, 0), OUT);
    shut(a);
    assert_eq!(rd(), Ok(0), "closed at once");
    assert_eq!(count(b, 0x5411), 0, "nothing is on its way to nobody");
    shut(p[0]);
    shut(b);
    // a full sender can write again: to be told that nobody is there
    let [a, b] = friends(names, NONBLOCK);
    while put(b, &[0; 9000]).is_ok() {}
    assert_eq!(revents(b, OUT, 0), 0);
    shut(a);
    assert_eq!(revents(b, OUT, 1000), OUT);
    assert_eq!(put(b, b"abc"), Err(ECONNREFUSED));
    shut(b);
    // SHUT_RD: nobody may send, but what is there can be read
    let (a, b, c) = (bound(DGRAM, names[0]), bound(DGRAM, names[1]), new(DGRAM));
    assert_eq!(conn(b, names[0]), Ok(0));
    assert_eq!((put(b, b"abc"), put_to(c, b"abcd", names[0], 0)), (Ok(3), Ok(4)));
    // SAFETY: our fd.
    assert_eq!(unsafe { shutdown(a, 0) }, 0);
    assert_eq!(put(b, b"abc"), Err(EPIPE));
    assert_eq!(put_to(c, b"abc", names[0], 0), Err(EPIPE));
    assert_eq!((got(a), got(a)), (Ok(3), Ok(4)));
    assert_eq!((put_to(a, b"abcd", names[1], 0), got(b)), (Ok(4), Ok(4)));
    // a new socket under the same name is a new start, for one who knew the old one too
    shut(a);
    assert_eq!(put_to(c, b"abc", names[0], 0), Err(ECONNREFUSED));
    for _ in 0..20 {
        let a = bound(DGRAM, names[0]);
        assert_eq!(put_to(c, b"abc", names[0], 0), Ok(3), "a receiver that came back");
        assert_eq!(get(a, 9, 0).unwrap().0, 3);
        shut(a);
    }
    shut(b);
    shut(c);
    // the receiver is left to a child
    let a = bound(DGRAM, names[0]);
    let b = new(DGRAM);
    assert_eq!(conn(b, names[0]), Ok(0));
    let [go, ready] = pair(STREAM);
    let pid = child(|| {
        assert_eq!(revents(a, IN, 0), 0);
        assert_eq!(put(ready, b"r"), Ok(1));
        (0..3).all(|_| get(a, 9, 0).is_ok_and(|r| r.0 == 3))
    });
    assert_eq!(get(go, 1, 0).unwrap().0, 1);
    shut(a);
    for i in 0..3 {
        assert_eq!(put(b, b"abc"), Ok(3), "message {i} to the child");
    }
    assert_eq!(ended(pid), 0);
    for fd in [b, go, ready] {
        shut(fd);
    }
}

/// An edge for each message, and what FIONREAD says of several.
fn arrivals() {
    let [a, b] = friends(["\0peers-a", "\0peers-b"], 0);
    // SAFETY: a new epoll instance; `ev` is a struct epoll_event (packed on x86-64).
    unsafe {
        let ep = epoll_create1(0);
        let mut ev = [1u32 | 1 << 31, b as u32, 0]; // EPOLLIN | EPOLLET
        assert_eq!(epoll_ctl(ep, 1, b, ev.as_mut_ptr().cast()), 0);
        let mut seen = [0u32; 3];
        for (round, m) in [&b"one"[..], b"seven"].into_iter().enumerate() {
            assert_eq!(put(a, m), Ok(m.len()));
            assert_eq!(epoll_wait(ep, seen.as_mut_ptr().cast(), 1, 1000), 1, "round {round}");
            assert_eq!(epoll_wait(ep, seen.as_mut_ptr().cast(), 1, 100), 0, "once");
        }
        shut(ep);
    }
    assert_eq!(count(b, 0x541b), 3, "the first message");
    assert_eq!((got(b), count(b, 0x541b)), (Ok(3), 5));
    assert_eq!((got(b), count(b, 0x541b)), (Ok(5), 0));
    shut(a);
    shut(b);
    // a stream and SOCK_SEQPACKET count all of them, also behind one that is read in part
    for (ty, want) in [(STREAM, [15, 13, 10]), (PACKET, [15, 12, 7]), (DGRAM, [3, 5, 7])] {
        let [a, b] = pair(ty);
        for m in [&b"one"[..], b"seven", b"longest"] {
            assert_eq!(put(a, m), Ok(m.len()));
        }
        let mut seen = [count(b, 0x541b), 0, 0];
        for (i, room) in [2, 3].into_iter().enumerate() {
            _ = get(b, if ty == STREAM { room } else { 9 }, 0).unwrap();
            seen[i + 1] = count(b, 0x541b);
        }
        assert_eq!(seen, want, "FIONREAD, type {ty}");
        shut(a);
        shut(b);
    }
}

/// Credentials go with a message if one side wants them when it is sent, not when it is read.
fn credentials() {
    // SAFETY: plain call.
    let me = [unsafe { getpid() } as u32, 0, 0];
    let on = |fd: i32, v: i32| set(fd, SO_PASSCRED, &v.to_le_bytes());
    let accepted = |ty: i32| {
        let l = bound(ty, "\0peers-l");
        let c = new(ty);
        // SAFETY: our listener; no address wanted.
        let s = unsafe {
            assert_eq!(listen(l, 1), 0);
            assert_eq!(conn(c, "\0peers-l"), Ok(0));
            accept(l, std::ptr::null_mut(), std::ptr::null_mut())
        };
        shut(l);
        [c, s]
    };
    let kinds: [(i32, &dyn Fn() -> [i32; 2]); 8] = [
        (STREAM, &|| pair(STREAM)),
        (DGRAM, &|| pair(DGRAM)),
        (PACKET, &|| pair(PACKET)),
        (STREAM, &|| accepted(STREAM)),
        (PACKET, &|| accepted(PACKET)),
        (STREAM, &|| {
            let [c, s] = accepted(STREAM);
            [s, c]
        }),
        (DGRAM, &|| friends(["\0peers-a", "\0peers-b"], 0)),
        (DGRAM, &|| {
            let b = bound(DGRAM, "\0peers-b");
            let a = new(DGRAM);
            assert_eq!(conn(a, "\0peers-b"), Ok(0));
            [a, b]
        }),
    ];
    for (i, (ty, make)) in kinds.into_iter().enumerate() {
        // before anybody asked; the next with; then without again
        let [a, b] = make();
        assert_eq!(put(a, b"before"), Ok(6));
        on(b, 1);
        assert_eq!(put(a, b"with"), Ok(4));
        on(b, 0);
        assert_eq!(put(a, b"out"), Ok(3));
        on(b, 1);
        assert_eq!(whose(b, 3), (3, NOBODY), "kind {i}");
        if ty == STREAM {
            assert_eq!(whose(b, 99), (3, NOBODY), "kind {i}: the rest");
        }
        assert_eq!(whose(b, 99), (4, me), "kind {i}");
        assert_eq!(whose(b, 99), (3, NOBODY), "kind {i}");
        // the sender's own option does the same, and what it says itself always goes along
        on(b, 0);
        on(a, 1);
        assert_eq!(put(a, b"mine"), Ok(4));
        on(a, 0);
        assert_eq!(put(a, b"no"), Ok(2));
        let mine: Vec<u8> = me.iter().flat_map(|v| v.to_le_bytes()).collect();
        put_ctl(a, b"told", 2, &mine);
        on(b, 1);
        assert_eq!(whose(b, 99), (4, me), "kind {i}");
        assert_eq!(whose(b, 99), (2, NOBODY), "kind {i}");
        assert_eq!(whose(b, 99), (4, me), "kind {i}");
        shut(a);
        shut(b);
    }
}

/// What an accepted connection knows of its client.
fn accepted() {
    let name = |peer: bool, fd: i32| {
        let (mut a, mut n) = ([0u8; 110], 110u32);
        // SAFETY: room for a sockaddr_un.
        let r = unsafe {
            if peer {
                getpeername(fd, a.as_mut_ptr(), &mut n)
            } else {
                getsockname(fd, a.as_mut_ptr(), &mut n)
            }
        };
        assert_eq!(r, 0, "name: {}", errno());
        a[..n as usize].to_vec()
    };
    for ty in [STREAM, PACKET] {
        let l = bound(ty, "\0peers-l");
        // SAFETY: our fd.
        assert_eq!(unsafe { listen(l, 5) }, 0);
        for who in ["\0peers-client", "/tmp/peers-client", ""] {
            let c = if who.is_empty() { new(ty) } else { bound(ty, who) };
            let want = if who.is_empty() { vec![1, 0] } else { addr(who).0 };
            assert_eq!(conn(c, "\0peers-l"), Ok(0));
            let (mut a, mut n) = ([0u8; 110], 110u32);
            // SAFETY: room for a sockaddr_un.
            let s = unsafe { accept(l, a.as_mut_ptr(), &mut n) };
            assert!(s >= 0);
            assert_eq!(a[..n as usize], want, "accept, type {ty}");
            assert_eq!(name(true, s), want, "getpeername of the server, type {ty}");
            assert_eq!(name(false, s), addr("\0peers-l").0);
            assert_eq!(name(true, c), addr("\0peers-l").0);
            assert_eq!(name(false, c), want);
            assert_eq!(conn(c, "\0peers-l"), Err(EISCONN));
            // a client that never read resets the server
            assert_eq!(put(s, b"unread"), Ok(6));
            shut(c);
            assert_eq!(get(s, 9, 0).map(|r| r.0), Err(ECONNRESET), "type {ty}");
            assert_eq!(get(s, 9, 0).map(|r| r.0), Ok(0));
            shut(s);
            // and one that had nothing to read does not, not even the end
            for end in [false, true] {
                let c = new(ty);
                assert_eq!(conn(c, "\0peers-l"), Ok(0));
                // SAFETY: no address wanted; our fd.
                let s = unsafe {
                    let s = accept(l, std::ptr::null_mut(), std::ptr::null_mut());
                    assert!(!end || shutdown(s, 1) == 0);
                    s
                };
                shut(c);
                assert_eq!(get(s, 9, 0).map(|r| r.0), Ok(0), "type {ty}, end {end}");
                shut(s);
            }
        }
        std::fs::remove_file("/tmp/peers-client").unwrap();
        assert_eq!(conn(l, "\0peers-l"), Err(EINVAL), "a listener connects to nobody");
        shut(l);
    }
}

static RANG: AtomicI32 = AtomicI32::new(0);

extern "C" fn ring(_: i32) {
    RANG.fetch_add(1, SeqCst);
}

/// A signal ends a read() of a socket, with SO_RCVTIMEO and without, and kills who waits there.
fn interrupted() {
    let mut act = [0u64; 19];
    act[0] = ring as extern "C" fn(i32) as usize as u64; // no SA_RESTART
    // SAFETY: a struct sigaction of musl, zero but for its handler.
    assert_eq!(unsafe { sigaction(14, &act, std::ptr::null_mut()) }, 0);
    let named = || {
        let fd = bound(DGRAM, "\0peers-read");
        [fd, fd]
    };
    let kinds: [&dyn Fn() -> [i32; 2]; 4] =
        [&|| pair(STREAM), &|| pair(DGRAM), &|| pair(PACKET), &named];
    for (i, make) in kinds.into_iter().enumerate() {
        for timeout in [0i64, 5] {
            let [a, b] = make();
            let tv: Vec<u8> = [timeout, 0].iter().flat_map(|v| v.to_le_bytes()).collect();
            set(a, 20, &tv);
            let before = RANG.load(SeqCst);
            // in a child: its only thread gets the signal
            let pid = child(|| {
                let start = Instant::now();
                let mut x = [0u8; 4];
                // SAFETY: a struct itimerval of 100 ms, once; room for four bytes.
                let r = unsafe {
                    setitimer(0, &[0, 0, 0, 100_000], std::ptr::null_mut());
                    res(read(a, x.as_mut_ptr().cast(), 4))
                };
                r == Err(EINTR)
                    && RANG.load(SeqCst) == before + 1
                    && start.elapsed() < Duration::from_secs(4)
            });
            assert_eq!(ended(pid), 0, "kind {i}, SO_RCVTIMEO {timeout}");
            let pid = child(|| {
                let mut x = [0u8; 4];
                // SAFETY: room for four bytes.
                unsafe { read(a, x.as_mut_ptr().cast(), 4) };
                false
            });
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: our child.
            assert_eq!(unsafe { kill(pid, 15) }, 0);
            assert_eq!(ended(pid), 15, "kind {i}, SO_RCVTIMEO {timeout}: killed");
            shut(a);
            if b != a {
                shut(b);
            }
        }
    }
}

fn main() {
    for (name, f) in [
        ("full", full as fn()),
        ("gone", gone),
        ("arrivals", arrivals),
        ("credentials", credentials),
        ("accepted", accepted),
        ("interrupted", interrupted),
    ] {
        f();
        println!("{name}");
    }
    println!("unix_peers OK");
}
