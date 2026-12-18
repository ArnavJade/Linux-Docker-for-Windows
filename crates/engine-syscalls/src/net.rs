//! Linux sockets on Winsock (S3-02). AF_INET/AF_INET6 sockets are real Winsock
//! sockets on the host network stack (like `docker run --network host`): a guest
//! listening on :80 listens on the host's :80. The Windows socket is always
//! non-blocking; Linux blocking semantics (and SO_RCVTIMEO/SO_SNDTIMEO, EINTR) are
//! emulated with WSAPoll so a blocked thread still notices signals.
//! socketpair(AF_UNIX) is the pipe pair from vfs (FileKind::SockPair).
use crate::guest::{read_val, slice, slice_mut, write, write_val};
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock as ws;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const WIN_AF_INET6: u16 = 23;
const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;
const WSAEWOULDBLOCK: i32 = 10035;
const POLLRD: i16 = 0x100; // POLLRDNORM
const POLLWR: i16 = 0x10; // POLLWRNORM

thread_local! {
    /// Sockets the current poll/select/epoll wait is interested in (see `wait_set_poll`).
    static WAIT_SET: std::cell::RefCell<Vec<ws::WSAPOLLFD>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn wait_set_clear() {
    WAIT_SET.with_borrow_mut(|w| w.clear());
}

/// Sleeps up to `d`, returning early when a socket recorded by `poll_now` since the
/// last `wait_set_clear` becomes ready.
pub fn wait_set_poll(d: Duration) {
    let ms = d.as_millis().clamp(1, 1000) as i32;
    WAIT_SET.with_borrow_mut(|w| {
        if w.is_empty() {
            std::thread::sleep(d);
        } else {
            // SAFETY: w is a valid WSAPOLLFD array.
            unsafe { ws::WSAPoll(w.as_mut_ptr(), w.len() as u32, ms) };
        }
    });
}

pub struct Sock {
    pub s: ws::SOCKET,
    /// Linux SOCK_STREAM(1) / SOCK_DGRAM(2) / SOCK_RAW(3)
    pub ty: u32,
    pub family: u16,
    rcvtimeo_ms: AtomicU64,
    sndtimeo_ms: AtomicU64,
}

impl Drop for Sock {
    fn drop(&mut self) {
        // SAFETY: we own the socket.
        unsafe { ws::closesocket(self.s) };
    }
}

fn init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: WSADATA is plain data; WSAStartup fills it.
        unsafe {
            let mut d: ws::WSADATA = std::mem::zeroed();
            ws::WSAStartup(0x202, &mut d);
        }
    });
}

fn last() -> i32 {
    // SAFETY: no preconditions.
    unsafe { ws::WSAGetLastError() }
}

/// Winsock error -> Linux errno.
pub fn map_err(e: i32) -> i32 {
    match e {
        10004 => EINTR,
        10009 => EBADF,
        10013 => EACCES,
        10014 => EFAULT,
        10022 => EINVAL,
        10024 => EMFILE,
        10035 => EAGAIN,
        10036 => EINPROGRESS,
        10037 => EALREADY,
        10038 => ENOTSOCK,
        10039 => EDESTADDRREQ,
        10040 => EMSGSIZE,
        10041 => EPROTOTYPE,
        10042 => ENOPROTOOPT,
        10043 => EPROTONOSUPPORT,
        10044 => ESOCKTNOSUPPORT,
        10045 => EOPNOTSUPP,
        10046 | 10047 => EAFNOSUPPORT,
        10048 => EADDRINUSE,
        10049 => EADDRNOTAVAIL,
        10050 => ENETDOWN,
        10051 => ENETUNREACH,
        10052 => ENETRESET,
        10053 => ECONNABORTED,
        10054 => ECONNRESET,
        10055 => ENOBUFS,
        10056 => EISCONN,
        10057 => ENOTCONN,
        10058 => EPIPE,
        10060 => ETIMEDOUT,
        10061 => ECONNREFUSED,
        10064 => EHOSTDOWN,
        10065 => EHOSTUNREACH,
        _ => EIO,
    }
}

/// Linux sockaddr bytes -> Windows sockaddr bytes (only the family differs).
fn to_win(mut a: Vec<u8>) -> R<Vec<u8>> {
    if a.len() < 2 {
        return Err(EINVAL);
    }
    match u16::from_le_bytes([a[0], a[1]]) as u64 {
        AF_INET => a.truncate(16),
        AF_INET6 => {
            if a.len() < 24 {
                return Err(EINVAL);
            }
            a.resize(28, 0);
            a[..2].copy_from_slice(&WIN_AF_INET6.to_le_bytes());
        }
        0 => {} // AF_UNSPEC (UDP disconnect)
        _ => return Err(EAFNOSUPPORT),
    }
    Ok(a)
}

fn from_win(mut a: Vec<u8>) -> Vec<u8> {
    if a.len() >= 2 && u16::from_le_bytes([a[0], a[1]]) == WIN_AF_INET6 {
        a[..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
    }
    a
}

/// Writes a sockaddr to the guest (truncated to *lenp like Linux) and stores the real length.
fn put_addr(p: &Process, addr: u64, lenp: u64, a: &[u8]) -> R<()> {
    if addr == 0 || lenp == 0 {
        return Ok(());
    }
    let cap: u32 = read_val(&p.mem, lenp)?;
    let n = (cap as usize).min(a.len());
    write(&p.mem, addr, &a[..n])?;
    write_val(&p.mem, lenp, &(a.len() as u32))
}

impl Sock {
    pub fn new(domain: u64, ty: u32, proto: i32) -> R<Sock> {
        init();
        let af = match domain {
            AF_INET => 2,
            AF_INET6 => WIN_AF_INET6 as i32,
            _ => return Err(EAFNOSUPPORT),
        };
        let base = ty & 0xf;
        if !matches!(base, 1..=3) {
            return Err(EINVAL);
        }
        // SAFETY: plain Winsock call.
        let s = unsafe {
            ws::WSASocketW(
                af,
                base as i32,
                proto,
                std::ptr::null(),
                0,
                ws::WSA_FLAG_OVERLAPPED | ws::WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if s == ws::INVALID_SOCKET {
            return Err(map_err(last()));
        }
        let sock = Sock::wrap(s, base, domain as u16);
        if domain == AF_INET6 {
            // Linux default is dual-stack (v6only=0); Windows defaults to v6only=1.
            let zero = 0i32;
            // SAFETY: valid socket, 4-byte option.
            unsafe {
                ws::setsockopt(
                    s,
                    ws::IPPROTO_IPV6,
                    ws::IPV6_V6ONLY,
                    &zero as *const i32 as _,
                    4,
                )
            };
        }
        Ok(sock)
    }

    fn wrap(s: ws::SOCKET, ty: u32, family: u16) -> Sock {
        let mut on = 1u32;
        // SAFETY: valid socket.
        unsafe { ws::ioctlsocket(s, ws::FIONBIO, &mut on) };
        Sock {
            s,
            ty,
            family,
            rcvtimeo_ms: AtomicU64::new(0),
            sndtimeo_ms: AtomicU64::new(0),
        }
    }

    /// Current readiness as Linux poll bits (EPOLLIN 1, EPOLLOUT 4, EPOLLERR 8, EPOLLHUP 0x10).
    pub fn poll_now(&self, events: u32) -> u32 {
        let want = match (events & 1 != 0, events & 4 != 0) {
            (_, false) => POLLRD, // also the only way to learn about HUP/ERR
            (false, true) => POLLWR,
            (true, true) => POLLRD | POLLWR,
        };
        let mut fd = ws::WSAPOLLFD {
            fd: self.s,
            events: want,
            revents: 0,
        };
        // SAFETY: one valid WSAPOLLFD.
        if unsafe { ws::WSAPoll(&mut fd, 1, 0) } <= 0 {
            WAIT_SET.with_borrow_mut(|w| {
                if w.len() < 1024 {
                    w.push(ws::WSAPOLLFD {
                        fd: self.s,
                        events: want,
                        revents: 0,
                    });
                }
            });
            return 0;
        }
        let r = fd.revents;
        let mut out = 0;
        if r & (POLLRD | ws::POLLHUP) != 0 {
            out |= events & 1;
        }
        if r & POLLWR != 0 {
            out |= events & 4;
        }
        if r & ws::POLLERR != 0 {
            out |= 8;
        }
        if r & ws::POLLHUP != 0 {
            out |= 0x10;
        }
        out
    }

    /// Runs `op` until it stops returning WSAEWOULDBLOCK (unless non-blocking),
    /// waiting on `ev` with WSAPoll and giving up with EINTR on a pending signal.
    fn block<T>(
        &self,
        nonblock: bool,
        ev: i16,
        timeout_ms: u64,
        mut op: impl FnMut() -> Result<T, i32>,
    ) -> R<T> {
        let start = Instant::now();
        loop {
            match op() {
                Ok(v) => return Ok(v),
                Err(WSAEWOULDBLOCK) if !nonblock => {}
                Err(e) => return Err(map_err(e)),
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            if timeout_ms != 0 && start.elapsed() >= Duration::from_millis(timeout_ms) {
                return Err(EAGAIN);
            }
            let mut fd = ws::WSAPOLLFD {
                fd: self.s,
                events: ev,
                revents: 0,
            };
            // SAFETY: one valid WSAPOLLFD.
            unsafe { ws::WSAPoll(&mut fd, 1, 50) };
        }
    }

    pub fn recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        from: Option<&mut Vec<u8>>,
    ) -> R<usize> {
        let nb = nonblock || flags & MSG_DONTWAIT != 0;
        let wflags = (flags & 3) as i32 | if flags & MSG_WAITALL != 0 { 8 } else { 0 };
        let len = buf.len().min(i32::MAX as usize) as i32;
        let mut addr = [0u8; 128];
        let mut alen = 128i32;
        let n = self.block(nb, POLLRD, self.rcvtimeo_ms.load(Ordering::Relaxed), || {
            // SAFETY: buffers are valid for the given lengths.
            let n = unsafe {
                ws::recvfrom(
                    self.s,
                    buf.as_mut_ptr(),
                    len,
                    wflags,
                    addr.as_mut_ptr() as _,
                    &mut alen,
                )
            };
            match n {
                -1 if last() == 10040 && self.ty == 2 => Ok(len as usize), // WSAEMSGSIZE: datagram truncated
                -1 => Err(last()),
                n => Ok(n as usize),
            }
        })?;
        if let Some(f) = from {
            *f = from_win(addr[..(alen.max(0) as usize).min(128)].to_vec());
        }
        Ok(n)
    }

    pub fn send(&self, buf: &[u8], flags: u32, nonblock: bool, to: Option<&[u8]>) -> R<usize> {
        let nb = nonblock || flags & MSG_DONTWAIT != 0;
        let wflags = (flags & 1) as i32; // MSG_OOB; MSG_NOSIGNAL is implicit on Windows
        let len = buf.len().min(i32::MAX as usize) as i32;
        self.block(nb, POLLWR, self.sndtimeo_ms.load(Ordering::Relaxed), || {
            let (tp, tl) = to.map_or((std::ptr::null(), 0), |t| (t.as_ptr(), t.len() as i32));
            // SAFETY: buffers are valid for the given lengths.
            match unsafe { ws::sendto(self.s, buf.as_ptr(), len, wflags, tp as _, tl) } {
                -1 => Err(last()),
                n => Ok(n as usize),
            }
        })
    }

    /// Bytes ready to read (FIONREAD).
    pub fn available(&self) -> u64 {
        let mut n = 0u32;
        // SAFETY: valid socket.
        unsafe { ws::ioctlsocket(self.s, ws::FIONREAD, &mut n) };
        n as u64
    }

    fn name(&self, peer: bool) -> R<Vec<u8>> {
        let mut a = [0u8; 128];
        let mut l = 128i32;
        // SAFETY: valid buffer.
        let r = unsafe {
            if peer {
                ws::getpeername(self.s, a.as_mut_ptr() as _, &mut l)
            } else {
                ws::getsockname(self.s, a.as_mut_ptr() as _, &mut l)
            }
        };
        if r != 0 {
            return Err(map_err(last()));
        }
        Ok(from_win(a[..l as usize].to_vec()))
    }

    /// Serialized WSAPROTOCOL_INFOW for `pid` (fork inheritance).
    pub fn duplicate_for(&self, pid: u32) -> Option<Vec<u8>> {
        // SAFETY: info is plain data filled by Winsock.
        unsafe {
            let mut info: ws::WSAPROTOCOL_INFOW = std::mem::zeroed();
            if ws::WSADuplicateSocketW(self.s, pid, &mut info) != 0 {
                return None;
            }
            let p = &info as *const _ as *const u8;
            Some(std::slice::from_raw_parts(p, std::mem::size_of_val(&info)).to_vec())
        }
    }

    pub fn from_duplicate(info: &[u8], ty: u32, family: u16) -> Option<Sock> {
        init();
        if info.len() != std::mem::size_of::<ws::WSAPROTOCOL_INFOW>() {
            return None;
        }
        // SAFETY: info has exactly the struct's size (written by duplicate_for).
        let s = unsafe {
            let pi = info.as_ptr() as *const ws::WSAPROTOCOL_INFOW;
            ws::WSASocketW(
                -1,
                -1,
                -1,
                pi,
                0,
                ws::WSA_FLAG_OVERLAPPED | ws::WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        (s != ws::INVALID_SOCKET).then(|| Sock::wrap(s, ty, family))
    }

    fn setopt(&self, level: u64, name: u64, val: &[u8]) -> R<()> {
        let int = || -> R<i32> {
            Ok(i32::from_le_bytes(
                val.get(..4).ok_or(EINVAL)?.try_into().unwrap(),
            ))
        };
        let (wl, wn) = match (level, name) {
            (1, 20) | (1, 21) => {
                // SO_RCVTIMEO / SO_SNDTIMEO: struct timeval
                if val.len() < 16 {
                    return Err(EINVAL);
                }
                let sec = i64::from_le_bytes(val[..8].try_into().unwrap()).max(0) as u64;
                let usec = i64::from_le_bytes(val[8..16].try_into().unwrap()).max(0) as u64;
                let t = if name == 20 {
                    &self.rcvtimeo_ms
                } else {
                    &self.sndtimeo_ms
                };
                t.store(sec * 1000 + usec.div_ceil(1000), Ordering::Relaxed);
                return Ok(());
            }
            (1, 13) => {
                // SO_LINGER: Linux {int onoff; int linger} -> Windows {u16; u16}
                if val.len() < 8 {
                    return Err(EINVAL);
                }
                let on = int()? as u16;
                let secs = i32::from_le_bytes(val[4..8].try_into().unwrap()).clamp(0, 65535) as u16;
                let l = [on.to_le_bytes(), secs.to_le_bytes()].concat();
                // SAFETY: valid socket, 4-byte LINGER.
                unsafe { ws::setsockopt(self.s, 0xffff, ws::SO_LINGER, l.as_ptr(), 4) };
                return Ok(());
            }
            (1, 1) => (0xffff, 1),      // SO_DEBUG
            (1, 5) => (0xffff, 0x10),   // SO_DONTROUTE
            (1, 6) => (0xffff, 0x20),   // SO_BROADCAST
            (1, 7) => (0xffff, 0x1001), // SO_SNDBUF
            (1, 8) => (0xffff, 0x1002), // SO_RCVBUF
            (1, 9) => (0xffff, 8),      // SO_KEEPALIVE
            (1, 10) => (0xffff, 0x100), // SO_OOBINLINE
            (0, 1) => (0, 3),           // IP_TOS
            (0, 2) => (0, 4),           // IP_TTL
            (6, 1) => (6, 1),           // TCP_NODELAY
            (6, 4) => (6, 3),           // TCP_KEEPIDLE -> TCP_KEEPALIVE
            (6, 5) => (6, 17),          // TCP_KEEPINTVL
            (6, 6) => (6, 16),          // TCP_KEEPCNT
            (41, 26) => (41, 27),       // IPV6_V6ONLY
            // shortcut: other options (SO_REUSEADDR/REUSEPORT, multicast, TCP_CORK,
            // IP_RECVERR, ...) are accepted and ignored; map them when a program needs them.
            _ => return Ok(()),
        };
        let v = int()?;
        // SAFETY: valid socket, 4-byte int option.
        if unsafe { ws::setsockopt(self.s, wl, wn, &v as *const i32 as _, 4) } != 0 {
            return Err(map_err(last()));
        }
        Ok(())
    }

    fn getopt(&self, level: u64, name: u64) -> R<Vec<u8>> {
        let win = |l: i32, n: i32| -> R<i32> {
            let mut v = 0i32;
            let mut len = 4i32;
            // SAFETY: valid socket, 4-byte buffer.
            if unsafe { ws::getsockopt(self.s, l, n, &mut v as *mut i32 as _, &mut len) } != 0 {
                return Err(map_err(last()));
            }
            Ok(v)
        };
        let v = match (level, name) {
            (1, 3) => self.ty as i32, // SO_TYPE
            (1, 4) => win(0xffff, 0x1007).map(|e| if e == 0 { 0 } else { map_err(e) })?, // SO_ERROR
            (1, 38) => {
                if self.ty == 2 {
                    17
                } else {
                    6
                }
            } // SO_PROTOCOL
            (1, 39) => {
                if self.family == WIN_AF_INET6 {
                    AF_INET6 as i32
                } else {
                    AF_INET as i32
                }
            } // SO_DOMAIN
            (1, 30) => win(0xffff, 2)?, // SO_ACCEPTCONN
            (1, 7) => win(0xffff, 0x1001)?,
            (1, 8) => win(0xffff, 0x1002)?,
            (1, 9) => win(0xffff, 8)?,
            (1, 20) | (1, 21) => {
                let ms = if name == 20 {
                    &self.rcvtimeo_ms
                } else {
                    &self.sndtimeo_ms
                }
                .load(Ordering::Relaxed);
                return Ok([
                    ((ms / 1000) as i64).to_le_bytes(),
                    (((ms % 1000) * 1000) as i64).to_le_bytes(),
                ]
                .concat());
            }
            (6, 1) => win(6, 1)?,
            (41, 26) => win(41, 27)?,
            _ => 0,
        };
        Ok(v.to_le_bytes().to_vec())
    }
}

/// Windows-format sockaddr is 127.0.0.0/8, ::1 or v4-mapped 127.x.
fn is_loopback(a: &[u8]) -> bool {
    match u16::from_le_bytes([a[0], a[1]]) {
        2 => a.get(4) == Some(&127),
        WIN_AF_INET6 if a.len() >= 24 => {
            let ip = &a[8..24];
            ip[..15].iter().all(|&b| b == 0) && ip[15] == 1
                || ip[..10].iter().all(|&b| b == 0) && ip[10..13] == [0xff, 0xff, 127]
        }
        _ => false,
    }
}

fn read_addr(p: &Process, a: u64, len: u64) -> R<Vec<u8>> {
    if len > 128 {
        return Err(EINVAL);
    }
    to_win(slice(&p.mem, a, len as usize)?.to_vec())
}

fn sock_of(f: &OpenFile) -> R<&Sock> {
    match &f.kind {
        FileKind::Socket(s) => Ok(s),
        FileKind::SockPair { .. } => Err(EOPNOTSUPP),
        _ => Err(ENOTSOCK),
    }
}

fn ok(v: impl TryInto<u64>) -> R<Flow> {
    Ok(Flow::Ret(v.try_into().unwrap_or(0)))
}

/// Gathers a msghdr's iovecs into one buffer (send side).
fn gather(p: &Process, iov: u64, cnt: u64) -> R<Vec<u8>> {
    if cnt > 1024 {
        return Err(EMSGSIZE);
    }
    let mut out = Vec::new();
    for i in 0..cnt {
        let (base, len): (u64, u64) = (
            read_val(&p.mem, iov + i * 16)?,
            read_val(&p.mem, iov + i * 16 + 8)?,
        );
        out.extend_from_slice(slice(&p.mem, base, len as usize)?);
    }
    Ok(out)
}

fn scatter(p: &Process, iov: u64, cnt: u64, mut data: &[u8]) -> R<()> {
    for i in 0..cnt.min(1024) {
        if data.is_empty() {
            break;
        }
        let (base, len): (u64, u64) = (
            read_val(&p.mem, iov + i * 16)?,
            read_val(&p.mem, iov + i * 16 + 8)?,
        );
        let n = (len as usize).min(data.len());
        write(&p.mem, base, &data[..n])?;
        data = &data[n..];
    }
    Ok(())
}

fn iov_total(p: &Process, iov: u64, cnt: u64) -> R<usize> {
    let mut t = 0u64;
    for i in 0..cnt.min(1024) {
        t += read_val::<u64>(&p.mem, iov + i * 16 + 8)?;
    }
    Ok(t.min(1 << 26) as usize)
}

/// sendmsg body: returns bytes sent.
fn sendmsg(p: &Process, f: &OpenFile, msg: u64, flags: u32) -> R<usize> {
    let m = &p.mem;
    let (name, namelen): (u64, u32) = (read_val(m, msg)?, read_val(m, msg + 8)?);
    let data = gather(p, read_val(m, msg + 16)?, read_val(m, msg + 24)?)?;
    match &f.kind {
        FileKind::Socket(s) => {
            let to = if name != 0 && namelen != 0 {
                Some(read_addr(p, name, namelen as u64)?)
            } else {
                None
            };
            s.send(&data, flags, f.nonblock(), to.as_deref())
        }
        FileKind::SockPair { .. } => f.write(&data, None),
        _ => Err(ENOTSOCK),
    }
}

fn recvmsg(p: &Process, f: &OpenFile, msg: u64, flags: u32) -> R<usize> {
    let m = &p.mem;
    let (name, iov, cnt): (u64, u64, u64) = (
        read_val(m, msg)?,
        read_val(m, msg + 16)?,
        read_val(m, msg + 24)?,
    );
    let mut buf = vec![0u8; iov_total(p, iov, cnt)?];
    let mut from = Vec::new();
    let n = match &f.kind {
        FileKind::Socket(s) => s.recv(&mut buf, flags, f.nonblock(), Some(&mut from))?,
        FileKind::SockPair { .. } => f.read(&mut buf, None)?,
        _ => return Err(ENOTSOCK),
    };
    scatter(p, iov, cnt, &buf[..n])?;
    if name != 0 && !from.is_empty() {
        put_addr(p, name, msg + 8, &from)?;
    } else {
        write_val(m, msg + 8, &0u32)?;
    }
    write_val(m, msg + 40, &0u64)?; // msg_controllen: no ancillary data (no SCM_RIGHTS)
    write_val(m, msg + 48, &0i32)?; // msg_flags
    Ok(n)
}

/// Socket syscalls: 41-55, accept4 288, recvmmsg 299, sendmmsg 307.
pub fn call(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match nr {
        41 => {
            let ty = a[1] as u32;
            if a[0] == AF_UNIX {
                // shortcut: AF_UNIX sockets other than socketpair are S3-03.
                return Err(EAFNOSUPPORT);
            }
            let s = Sock::new(a[0], ty, a[2] as i32)?;
            let f = OpenFile::new(FileKind::Socket(s), O_RDWR | (ty & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, ty & O_CLOEXEC != 0)?)
        }
        42 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let addr = read_addr(p, a[1], a[2])?;
            if s.ty == 1 && is_loopback(&addr) {
                // Linux fails a connect to a closed local port at once; Windows retries
                // the SYN for ~2 s. Loopback cannot lose packets, so skip the retries.
                let rto = ws::TCP_INITIAL_RTO_PARAMETERS {
                    Rtt: 0xffff,
                    MaxSynRetransmissions: 0xfe,
                };
                let mut n = 0u32;
                // SAFETY: valid socket; input buffer is the documented struct.
                unsafe {
                    ws::WSAIoctl(
                        s.s,
                        ws::SIO_TCP_INITIAL_RTO,
                        &rto as *const _ as _,
                        std::mem::size_of_val(&rto) as u32,
                        std::ptr::null_mut(),
                        0,
                        &mut n,
                        std::ptr::null_mut(),
                        None,
                    )
                };
            }
            // SAFETY: valid socket and sockaddr buffer.
            let r = unsafe { ws::connect(s.s, addr.as_ptr() as _, addr.len() as i32) };
            if r == 0 {
                return ok(0);
            }
            match last() {
                WSAEWOULDBLOCK if f.nonblock() => Err(EINPROGRESS),
                WSAEWOULDBLOCK => {
                    s.block(false, POLLWR, 0, || match s.poll_now(4 | 1) {
                        0 => Err(WSAEWOULDBLOCK),
                        _ => Ok(()),
                    })?;
                    match s.getopt(1, 4)?.as_slice() {
                        [0, 0, 0, 0] => ok(0),
                        e => Err(i32::from_le_bytes(e.try_into().unwrap())),
                    }
                }
                e => Err(map_err(e)),
            }
        }
        43 | 288 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let flags = if nr == 288 { a[3] as u32 } else { 0 };
            let mut addr = [0u8; 128];
            let mut alen = 128i32;
            let ns = s.block(f.nonblock(), POLLRD, 0, || {
                // SAFETY: valid socket and buffer.
                match unsafe { ws::accept(s.s, addr.as_mut_ptr() as _, &mut alen) } {
                    ws::INVALID_SOCKET => Err(last()),
                    n => Ok(n),
                }
            })?;
            let ns = Sock::wrap(ns, s.ty, s.family);
            put_addr(p, a[1], a[2], &from_win(addr[..alen as usize].to_vec()))?;
            let nf = OpenFile::new(FileKind::Socket(ns), O_RDWR | (flags & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(nf, flags & O_CLOEXEC != 0)?)
        }
        44 => {
            let f = p.fd(a[0])?;
            let buf = slice(m, a[1], a[2] as usize)?;
            match &f.kind {
                FileKind::Socket(s) => {
                    let to = if a[4] != 0 && a[5] != 0 {
                        Some(read_addr(p, a[4], a[5])?)
                    } else {
                        None
                    };
                    ok(s.send(buf, a[3] as u32, f.nonblock(), to.as_deref())?)
                }
                FileKind::SockPair { .. } => ok(f.write(buf, None)?),
                _ => Err(ENOTSOCK),
            }
        }
        45 => {
            let f = p.fd(a[0])?;
            let buf = slice_mut(m, a[1], a[2] as usize)?;
            match &f.kind {
                FileKind::Socket(s) => {
                    let mut from = Vec::new();
                    let n = s.recv(buf, a[3] as u32, f.nonblock(), Some(&mut from))?;
                    put_addr(p, a[4], a[5], &from)?;
                    ok(n)
                }
                FileKind::SockPair { .. } => {
                    let n = f.read(buf, None)?;
                    if a[5] != 0 {
                        write_val(m, a[5], &0u32)?; // no peer address
                    }
                    ok(n)
                }
                _ => Err(ENOTSOCK),
            }
        }
        46 => ok(sendmsg(p, &*p.fd(a[0])?, a[1], a[2] as u32)?),
        47 => ok(recvmsg(p, &*p.fd(a[0])?, a[1], a[2] as u32)?),
        307 | 299 => {
            // sendmmsg / recvmmsg: struct mmsghdr = msghdr (56) + msg_len (u32) + pad
            let f = p.fd(a[0])?;
            let mut done = 0u64;
            for i in 0..a[2].min(1024) {
                let h = a[1] + i * 64;
                let r = if nr == 307 {
                    sendmsg(p, &f, h, a[3] as u32)
                } else {
                    // after the first datagram, don't block for more (MSG_WAITFORONE-like)
                    let fl = a[3] as u32 | if done > 0 { MSG_DONTWAIT } else { 0 };
                    recvmsg(p, &f, h, fl)
                };
                match r {
                    Ok(n) => write_val(m, h + 56, &(n as u32))?,
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => break,
                }
                done += 1;
            }
            ok(done)
        }
        48 => {
            let f = p.fd(a[0])?;
            match &f.kind {
                FileKind::Socket(s) => {
                    // SAFETY: valid socket; SHUT_RD/WR/RDWR == SD_RECEIVE/SEND/BOTH.
                    if unsafe { ws::shutdown(s.s, a[1] as i32) } != 0 {
                        return Err(map_err(last()));
                    }
                    ok(0)
                }
                FileKind::SockPair { w, .. } => {
                    if a[1] != 0 {
                        w.lock().unwrap().take(); // SHUT_WR / SHUT_RDWR: peer sees EOF
                    }
                    ok(0)
                }
                _ => Err(ENOTSOCK),
            }
        }
        49 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let addr = read_addr(p, a[1], a[2])?;
            // SAFETY: valid socket and sockaddr buffer.
            if unsafe { ws::bind(s.s, addr.as_ptr() as _, addr.len() as i32) } != 0 {
                return Err(map_err(last()));
            }
            ok(0)
        }
        50 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            // SAFETY: valid socket.
            if unsafe { ws::listen(s.s, (a[1] as i32).clamp(1, 4096)) } != 0 {
                return Err(map_err(last()));
            }
            ok(0)
        }
        51 | 52 => {
            let f = p.fd(a[0])?;
            let name = match &f.kind {
                FileKind::Socket(s) => s.name(nr == 52)?,
                FileKind::SockPair { .. } => (AF_UNIX as u16).to_le_bytes().to_vec(),
                _ => return Err(ENOTSOCK),
            };
            put_addr(p, a[1], a[2], &name)?;
            ok(0)
        }
        53 => socketpair(p, a),
        54 => {
            let f = p.fd(a[0])?;
            match &f.kind {
                FileKind::Socket(s) => {
                    s.setopt(a[1], a[2], slice(m, a[3], (a[4] as usize).min(256))?)?;
                    ok(0)
                }
                FileKind::SockPair { .. } => ok(0),
                _ => Err(ENOTSOCK),
            }
        }
        55 => {
            let f = p.fd(a[0])?;
            let v = match &f.kind {
                FileKind::Socket(s) => s.getopt(a[1], a[2])?,
                // SOL_SOCKET SO_TYPE -> SOCK_STREAM, everything else 0
                FileKind::SockPair { .. } => (if (a[1], a[2]) == (1, 3) { 1i32 } else { 0 })
                    .to_le_bytes()
                    .to_vec(),
                _ => return Err(ENOTSOCK),
            };
            let cap: u32 = read_val(m, a[4])?;
            let n = (cap as usize).min(v.len());
            write(m, a[3], &v[..n])?;
            write_val(m, a[4], &(n as u32))?;
            ok(0)
        }
        _ => Err(ENOSYS),
    }
}

fn socketpair(p: &Process, a: [u64; 6]) -> R<Flow> {
    let ty = a[1] as u32;
    if a[0] != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    if !matches!(ty & 0xf, 1 | 2 | 5) {
        return Err(EINVAL);
    }
    let ((r1, w1), (r2, w2)) = (crate::pipe::pipe()?, crate::pipe::pipe()?);
    let fl = O_RDWR | (ty & O_NONBLOCK);
    let cloexec = ty & O_CLOEXEC != 0;
    let mk = |r, w| {
        OpenFile::new(
            FileKind::SockPair {
                r,
                w: std::sync::Mutex::new(Some(w)),
            },
            fl,
        )
    };
    let (fa, fb) = {
        let mut t = p.fds.lock().unwrap();
        (
            t.insert(mk(r2, w1), cloexec)?,
            t.insert(mk(r1, w2), cloexec)?,
        )
    };
    write_val(&p.mem, a[3], &[fa, fb])?;
    ok(0)
}

/// Host DNS servers (IPv4) for the container's /etc/resolv.conf.
pub fn host_dns() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FIXED_INFO_W2KSP1, GetNetworkParams, IP_ADDR_STRING,
    };
    let mut len = 0u32;
    // SAFETY: size query with a null buffer.
    unsafe { GetNetworkParams(std::ptr::null_mut(), &mut len) };
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let fi = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
    let mut out = Vec::new();
    // SAFETY: buffer of the size Windows asked for (8-byte aligned); the list it
    // returns points into that buffer.
    unsafe {
        if GetNetworkParams(fi, &mut len) != 0 {
            return out;
        }
        let mut cur: *const IP_ADDR_STRING = &(*fi).DnsServerList;
        while !cur.is_null() {
            let s = (*cur).IpAddress.String.map(|c| c as u8);
            let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            let ip = String::from_utf8_lossy(&s[..n]).into_owned();
            if !ip.is_empty() && ip != "0.0.0.0" {
                out.push(ip);
            }
            cur = (*cur).Next;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_family_translation() {
        let mut v6 = vec![10, 0, 0, 80];
        v6.resize(28, 0);
        let w = to_win(v6.clone()).unwrap();
        assert_eq!(u16::from_le_bytes([w[0], w[1]]), WIN_AF_INET6);
        assert_eq!(from_win(w), v6);
        let v4 = vec![2, 0, 0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(to_win(v4.clone()).unwrap(), v4);
        assert_eq!(to_win(vec![1, 0, b'/']), Err(EAFNOSUPPORT));
    }

    #[test]
    fn tcp_loopback_roundtrip() {
        let l = Sock::new(AF_INET, 1, 0).unwrap();
        let any = to_win(vec![2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        // SAFETY: valid socket + sockaddr.
        unsafe {
            assert_eq!(ws::bind(l.s, any.as_ptr() as _, 16), 0);
            assert_eq!(ws::listen(l.s, 4), 0);
        }
        let addr = to_win(l.name(false).unwrap()).unwrap();
        let c = Sock::new(AF_INET, 1, 0).unwrap();
        // SAFETY: valid socket + sockaddr; non-blocking connect.
        unsafe { ws::connect(c.s, addr.as_ptr() as _, 16) };
        let mut a = [0u8; 128];
        let mut al = 128;
        let srv = l
            .block(false, POLLRD, 2000, || {
                match unsafe { ws::accept(l.s, a.as_mut_ptr() as _, &mut al) } {
                    ws::INVALID_SOCKET => Err(last()),
                    n => Ok(n),
                }
            })
            .unwrap();
        let srv = Sock::wrap(srv, 1, 2);
        assert_eq!(c.send(b"ping", 0, false, None).unwrap(), 4);
        let mut b = [0u8; 8];
        assert_eq!(srv.recv(&mut b, 0, false, None).unwrap(), 4);
        assert_eq!(&b[..4], b"ping");
        assert_eq!(srv.recv(&mut b, 0, true, None), Err(EAGAIN));
    }
}
