//! Linux sockets on Winsock (S3-02). AF_INET/AF_INET6 sockets are real Winsock
//! sockets on the host network stack (like `docker run --network host`): a guest
//! listening on :80 listens on the host's :80, unless bridge.rs gives the container
//! an address of its own. The Windows socket is always
//! non-blocking; Linux blocking semantics (and SO_RCVTIMEO/SO_SNDTIMEO, EINTR) are
//! emulated (`block`, waiter.rs) so a blocked thread still notices signals.
//! AF_UNIX sockets are in unix.rs; `call` routes them to `unix_call`.
use crate::bridge::{ip_of, port_of, with_port};
use crate::dest::{self, For};
use crate::events::{EPOLLIN, EPOLLOUT};
use crate::guest::{copy, fill, read_val, slice, slice_mut, write, write_val};
use crate::ports::Side;
use crate::tcp::{LISTENING, WSAEWOULDBLOCK};
use crate::udp::{WSAECONNRESET, WSAENETRESET};
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::*;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_vfs::named::CreateMutexW;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock as ws;

const AF_UNIX: u64 = 1;
pub(crate) const AF_INET: u64 = 2;
pub(crate) const AF_INET6: u64 = 10;
const WIN_AF_INET6: u16 = 23;
const MSG_DONTWAIT: u32 = 0x40;
const MSG_TRUNC: u32 = 0x20;
const MSG_PEEK: u32 = 2;
const MSG_WAITALL: u32 = 0x100;
const MSG_OOB: u32 = 1;
const MSG_ERRQUEUE: u32 = 0x2000;
const MSG_MORE: u32 = 0x8000;
const WSAEACCES: i32 = 10013;
const WSAEADDRINUSE: i32 = 10048;

/// Readiness of `socks` in one call. HUP and ERR come unasked, as in Linux; a peer that only
/// closed its sending side is IN and RDHUP, and HUP once we have closed ours too.
pub fn poll_many(socks: &[(&Sock, u32)]) -> Vec<u32> {
    let known: Vec<_> = socks.iter().map(|(s, _)| s.known_bits()).collect();
    let mut fds: Vec<_> = socks
        .iter()
        .zip(&known)
        .map(|((s, _), known)| ws::WSAPOLLFD {
            // the call skips those that are not sockets
            fd: known.map_or(s.s(), |_| ws::INVALID_SOCKET),
            // both, always: a failed connect shows only under WRNORM
            events: ws::POLLRDNORM | ws::POLLWRNORM,
            revents: 0,
        })
        .collect();
    if known.iter().any(|k| k.is_none()) {
        // SAFETY: a valid array of WSAPOLLFD.
        unsafe { ws::WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 0) };
    }
    let bits = |((fd, (s, events)), known): ((&ws::WSAPOLLFD, &(&Sock, u32)), &Option<u32>)| {
        let (r, mut out) = (fd.revents, 0);
        let mut known = *known;
        if known.is_none() && s.ty == 1 && r & ws::POLLERR != 0 {
            known = s.state_bits(s.settle());
        }
        if let Some(b) = known {
            return b & (events | 8 | 0x10);
        }
        let (rd_shut, shut_wr) = (
            s.conn.rd_shut.load(Ordering::Relaxed),
            s.conn.shut_wr.load(Ordering::Relaxed),
        );
        if rd_shut {
            out |= 1 | 0x2000;
        }
        if shut_wr {
            out |= 4;
        }
        if rd_shut && shut_wr {
            out |= 0x10;
        }
        let error =
            || s.dgram.sent.load(Ordering::Relaxed) || s.dgram.recverr.load(Ordering::Relaxed);
        if r & ws::POLLRDNORM != 0 && (!error() || s.sift()) {
            out |= 1;
        }
        if s.ty == 2 && (s.conn.failed() || s.has_errors()) {
            out |= 8;
        }
        if r & ws::POLLWRNORM != 0 {
            out |= 4;
        }
        if r & ws::POLLHUP != 0 {
            out |= 1 | 0x2000;
            if r & ws::POLLERR != 0 || shut_wr {
                out |= 0x10;
            }
        }
        if r & ws::POLLERR != 0 {
            out |= 8;
        }
        out & (events | 8 | 0x10)
    };
    fds.iter().zip(socks).zip(&known).map(bits).collect()
}

pub struct Sock {
    pub(crate) h: crate::tcp::Handle,
    /// See `base()`; 0 = not asked yet.
    pub(crate) base: crate::tcp::Handle,
    pub(crate) conn: crate::tcp::Conn,
    /// Linux SOCK_STREAM(1) / SOCK_DGRAM(2) / SOCK_RAW(3)
    pub ty: u32,
    pub family: u16,
    pub(crate) rcvtimeo_ms: AtomicU64,
    pub(crate) sndtimeo_ms: AtomicU64,
    /// Options as set (sockopt.rs).
    pub(crate) opts: std::sync::Mutex<crate::sockopt::Opts>,
    pub(crate) corked: std::sync::atomic::AtomicBool,
    /// Data held back by MSG_MORE / TCP_CORK.
    pub(crate) cork: std::sync::Arc<crate::cork::Cork>,
    pub(crate) dgram: crate::udp::Dgram,
    /// See icmp.rs.
    pub(crate) is_echo: std::sync::atomic::AtomicBool,
    /// Keeps the port of this socket open to others that share it (SO_REUSEPORT).
    pub(crate) share: std::sync::Mutex<Option<crate::bridge::Claim>>,
    /// Named mutex serializing accept() on this listening address across the
    /// container's processes (created on first accept), see `accept_lock`.
    acc: std::sync::OnceLock<usize>,
    /// The address the guest passed to bind (bridge network: for getsockname).
    /// shortcut: not passed on to forked children, which see the container's address.
    pub(crate) bound: std::sync::Mutex<Option<Vec<u8>>>,
    /// Bridge network: the registration of the bound port (ports.rs).
    port: std::sync::Mutex<Option<crate::ports::Reg>>,
}

impl Drop for Sock {
    fn drop(&mut self) {
        self.uncork();
        if let Some(&m) = self.acc.get()
            && m != 0
        {
            // SAFETY: mutex handle owned by this socket.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(m as _) };
        }
        if !self.leave() {
            // SAFETY: we own the socket.
            unsafe { ws::closesocket(self.s()) };
        }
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

pub(crate) fn last() -> i32 {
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
pub(crate) fn to_win(mut a: Vec<u8>) -> R<Vec<u8>> {
    if a.len() < 2 {
        return Err(EINVAL);
    }
    match u16::from_le_bytes([a[0], a[1]]) as u64 {
        AF_INET if a.len() < 16 => return Err(EINVAL),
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

pub(crate) fn from_win(mut a: Vec<u8>) -> Vec<u8> {
    if a.len() >= 2 && u16::from_le_bytes([a[0], a[1]]) == WIN_AF_INET6 {
        a[..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
    }
    a
}

/// Linux takes a connect or send to 0.0.0.0 or `::` as one to this host; Winsock refuses it.
pub(crate) fn here(mut a: Vec<u8>) -> Vec<u8> {
    match u16::from_le_bytes([a[0], a[1]]) {
        2 if a[4..8] == [0; 4] => a[4..8].copy_from_slice(&[127, 0, 0, 1]),
        WIN_AF_INET6 if a[8..24] == [0; 16] => a[23] = 1,
        WIN_AF_INET6 if a[8..18] == [0; 10] && a[18..24] == [0xff, 0xff, 0, 0, 0, 0] => {
            a[20..24].copy_from_slice(&[127, 0, 0, 1])
        }
        _ => {}
    }
    a
}

/// Writes a sockaddr to the guest (truncated to *lenp like Linux) and stores the real length.
pub(crate) fn put_addr(p: &Process, addr: u64, lenp: u64, a: &[u8]) -> R<()> {
    if addr == 0 || lenp == 0 {
        return Ok(());
    }
    let cap: i32 = read_val(&p.mem, lenp)?;
    if cap < 0 {
        return Err(EINVAL);
    }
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
        if ty & !(0xf | O_CLOEXEC | O_NONBLOCK) != 0 {
            return Err(EINVAL);
        }
        match (base, proto) {
            (1, 0 | 6) | (2, 0 | 1 | 17 | 58) | (3, 1..) => {}
            (1..=3, _) => return Err(EPROTONOSUPPORT),
            _ => return Err(ESOCKTNOSUPPORT),
        }
        if (domain, proto) == (AF_INET, 1) {
            let s = Sock::echo(base)?;
            s.queue_errors();
            return Ok(s);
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
            // SOCK_RAW is for administrators, on Linux for those with CAP_NET_RAW
            return Err(if base == 3 { EPERM } else { map_err(last()) });
        }
        let sock = Sock::wrap(s, base, domain as u16, crate::tcp::NEW);
        if base == 2 {
            // Windows reports an ICMP port-unreachable as WSAECONNRESET on the
            // next recvfrom of an *unconnected* UDP socket; Linux never does (musl's
            // resolver then fails when one nameserver is down), but with IP_RECVERR.
            sock.hear_refusals(false);
        }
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

    pub fn s(&self) -> ws::SOCKET {
        self.h.load(Ordering::Relaxed)
    }

    /// `state`: see tcp.rs.
    pub(crate) fn wrap(s: ws::SOCKET, ty: u32, family: u16, state: u8) -> Sock {
        let conn = crate::tcp::Conn::default();
        conn.set(state);
        let mut on = 1u32;
        // SAFETY: valid socket.
        unsafe { ws::ioctlsocket(s, ws::FIONBIO, &mut on) };
        Sock {
            h: s.into(),
            base: Default::default(),
            conn,
            ty,
            family,
            rcvtimeo_ms: AtomicU64::new(0),
            opts: Default::default(),
            corked: Default::default(),
            cork: Default::default(),
            dgram: Default::default(),
            is_echo: Default::default(),
            share: Default::default(),
            acc: std::sync::OnceLock::new(),
            bound: Default::default(),
            port: Default::default(),
            sndtimeo_ms: AtomicU64::new(0),
        }
    }

    /// Current readiness as Linux poll bits (EPOLLIN 1, EPOLLOUT 4, EPOLLERR 8,
    /// EPOLLHUP 0x10, EPOLLRDHUP 0x2000).
    pub fn poll_now(&self, events: u32) -> u32 {
        poll_many(&[(self, events)])[0]
    }

    /// The driver's events that announce `want` (see `poll_many` for the bits).
    pub fn driver_events(&self, want: u32) -> u32 {
        let mut ev = 0;
        if want & (1 | 0x2000) != 0 {
            ev |= AFD_RECEIVE | AFD_ACCEPT | AFD_DISCONNECT;
        }
        if want & 4 != 0 {
            ev |= AFD_SEND;
        }
        if want & 0x10 != 0 && self.conn.shut_wr.load(Ordering::Relaxed) {
            ev |= AFD_DISCONNECT;
        }
        if want & (1 | 4 | 0x10) != 0 {
            ev |= AFD_ABORT | AFD_CONNECT_FAIL;
        }
        ev
    }

    pub(crate) fn is_v6(&self) -> bool {
        self.family == WIN_AF_INET6 || self.family as u64 == AF_INET6
    }

    /// Adds what announces `want` to `set`.
    pub fn arm(&self, mut want: u32, set: &mut WaitSet) {
        // whoever waits for an answer must have sent the question
        let _ = self.flush();
        // Windows tells of a datagram socket's error as of something to read
        if self.hears() && want & 1 == 0 && !self.sift() {
            if self.conn.failed() {
                return set.within(Duration::ZERO);
            }
            want |= 1;
        }
        if let Some(d) = self.redial() {
            return set.within(d);
        }
        let ev = self.driver_events(want);
        if ev != 0 {
            set.socket(self.base(), ev);
        }
    }

    /// The driver's own handle, below any layered provider.
    pub fn base(&self) -> usize {
        let known = self.base.load(Ordering::Relaxed);
        if known != 0 {
            return known;
        }
        let (mut b, mut n) = (self.s(), 0u32);
        // SAFETY: valid socket; the output is one SOCKET.
        unsafe {
            ws::WSAIoctl(
                self.s(),
                ws::SIO_BASE_HANDLE,
                std::ptr::null(),
                0,
                (&raw mut b).cast(),
                size_of_val(&b) as u32,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
        self.base.store(b, Ordering::Relaxed);
        b
    }

    /// Runs `op` until it stops returning WSAEWOULDBLOCK (unless non-blocking), waiting
    /// for `ev` (EPOLLIN or EPOLLOUT) and giving up with EINTR on a pending signal. A negative
    /// error is Linux's.
    pub(crate) fn block<T>(
        &self,
        nonblock: bool,
        ev: u32,
        timeout_ms: u64,
        mut op: impl FnMut() -> Result<T, i32>,
    ) -> R<T> {
        let nonblock = nonblock || timeout_ms == crate::sockopt::NOWAIT;
        let limit = (timeout_ms != 0).then(|| Duration::from_millis(timeout_ms));
        let deadline = crate::signal::socket_deadline(limit);
        let mut pace = crate::waiter::Pace::default();
        loop {
            let epoch = self.conn.epoch.load(Ordering::SeqCst);
            match op() {
                Ok(v) => return Ok(v),
                Err(WSAEWOULDBLOCK) if !nonblock => {}
                Err(e @ ..0) => return Err(-e),
                Err(e) => return Err(map_err(e)),
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(EAGAIN);
            }
            let mut set = WaitSet::default();
            set.on(&self.conn.wake);
            if self.conn.epoch.load(Ordering::SeqCst) != epoch {
                continue; // shut down meanwhile
            }
            self.arm(ev, &mut set);
            pace.wait(set, deadline);
        }
    }

    pub fn recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        from: Option<&mut Vec<u8>>,
    ) -> R<usize> {
        let n = self.recv_full(buf, flags, nonblock, from, None)?;
        Ok(if flags & MSG_TRUNC != 0 {
            n
        } else {
            n.min(buf.len())
        })
    }

    /// As `recv`, but a datagram that did not fit answers more than the buffer holds: its
    /// whole length with MSG_TRUNC, else just one more. `ctl`: gets Windows' control messages.
    fn recv_full(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        from: Option<&mut Vec<u8>>,
        mut ctl: Option<&mut Vec<u8>>,
    ) -> R<usize> {
        let oob = flags & MSG_OOB != 0 && self.ty == 1;
        if flags & MSG_ERRQUEUE != 0 {
            let f = self.take_failure().ok_or(EAGAIN)?;
            let n = f.data.len().min(buf.len());
            buf[..n].copy_from_slice(&f.data[..n]);
            if let Some(a) = from {
                *a = f.name;
            }
            return Ok(n);
        }
        self.flush()?;
        let nb = nonblock || flags & MSG_DONTWAIT != 0 || oob;
        if self.is_echo() {
            return self.echo_recv(buf, flags, nb, from, ctl);
        }
        if flags & MSG_WAITALL != 0 && !nb && self.ty == 1 && flags & 2 == 0 {
            // Winsock rejects MSG_WAITALL on our (host-nonblocking) sockets: loop
            // until the buffer is full, EOF, or an error/signal after partial data.
            let mut got = 0;
            while got < buf.len() {
                match self.recv(&mut buf[got..], flags & !MSG_WAITALL, false, None) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(_) if got > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            return Ok(got);
        }
        let wflags = (flags & 3) as i32; // MSG_OOB | MSG_PEEK
        // Winsock does not tell how long a datagram was: receive all of it
        let mut whole = (self.ty == 2 && flags & MSG_TRUNC != 0 && buf.len() < 1 << 16)
            .then(|| vec![0u8; 1 << 16]);
        let to = whole.as_deref_mut().unwrap_or(&mut *buf);
        let len = to.len().min(i32::MAX as usize) as i32;
        let mut addr = [0u8; 128];
        let mut alen = 128i32;
        let got = self.block(
            nb,
            EPOLLIN,
            self.rcvtimeo_ms.load(Ordering::Relaxed),
            || {
                if self.ty == 2
                    && self.conn.failed()
                    && let Some(e) = self.conn.pending()
                {
                    return Err(-e);
                }
                let n = match ctl.as_deref_mut() {
                    Some(c) => self.recv_with(to, wflags, &mut addr, &mut alen, c),
                    // SAFETY: buffers are valid for the given lengths.
                    None => unsafe {
                        ws::recvfrom(
                            self.s(),
                            to.as_mut_ptr(),
                            len,
                            wflags,
                            addr.as_mut_ptr() as _,
                            &mut alen,
                        )
                    },
                };
                match (n, if n == -1 { last() } else { 0 }) {
                    (-1, 10040) if self.ty == 2 => Ok(len as usize + 1), // WSAEMSGSIZE: truncated
                    (-1, 10022) if self.ty == 2 => Err(WSAEWOULDBLOCK),  // not bound yet
                    (-1, WSAEWOULDBLOCK)
                        if self.ty == 2 && !nb && self.conn.rd_shut.load(Ordering::SeqCst) =>
                    {
                        Ok(0)
                    }
                    (-1, e) if self.ty == 1 => self.tcp_error(e, true),
                    (-1, e @ (WSAECONNRESET | WSAENETRESET)) => {
                        if wflags & ws::MSG_PEEK != 0 {
                            self.drop_error();
                        } else if e == WSAECONNRESET {
                            self.refused(&addr);
                        }
                        Err(self.conn.pending().map_or(WSAEWOULDBLOCK, |e| -e))
                    }
                    (-1, e) => Err(e),
                    (n, _) => Ok(n as usize),
                }
            },
        );
        // Linux never waits for urgent data
        let n = match got {
            Err(EAGAIN) if oob => return Err(EINVAL),
            r => r?,
        };
        if self.ty == 2 {
            self.dgram.read();
            self.answered(&addr);
        }
        if let Some(w) = &whole {
            let k = n.min(buf.len());
            buf[..k].copy_from_slice(&w[..k]);
        }
        // a stream says who sent it only when asked (getpeername)
        if let Some(f) = from
            && self.ty != 1
        {
            *f = from_win(crate::bridge::peer(
                addr[..(alen.max(0) as usize).min(128)].to_vec(),
                self.ty == 2,
            ));
        }
        Ok(n)
    }

    pub fn send(&self, buf: &[u8], flags: u32, nonblock: bool, to: Option<&[u8]>) -> R<usize> {
        if flags & MSG_OOB != 0 && self.ty != 1 {
            return Err(EOPNOTSUPP);
        }
        let more = flags & MSG_MORE != 0 || self.corked.load(Ordering::Relaxed);
        match self.send_corked(buf, flags, more, to) {
            Some(r) => r,
            None => self.send_now(buf, flags, nonblock, to),
        }
    }

    /// shortcut: held data waits for room even on a non-blocking socket.
    pub(crate) fn send_all(&self, mut data: &[u8], flags: u32, to: Option<&[u8]>) -> R<()> {
        loop {
            let n = self.send_now(data, flags & !MSG_DONTWAIT, false, to)?;
            data = &data[n..];
            if data.is_empty() {
                return Ok(());
            }
        }
    }

    /// Winsock takes a buffer of any size at once; Linux what fits the send buffer.
    pub(crate) fn send_now(
        &self,
        buf: &[u8],
        flags: u32,
        nonblock: bool,
        to: Option<&[u8]>,
    ) -> R<usize> {
        let nb = nonblock || flags & MSG_DONTWAIT != 0;
        if self.ty != 1 || buf.len() <= 65536 {
            return self.send_part(buf, flags, nb, to, &[]);
        }
        let room = self.send_room();
        let mut done = 0;
        for part in buf.chunks(room) {
            match self.send_part(part, flags, nb, to, &[]) {
                Ok(n) => done += n,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
            if nb {
                break;
            }
        }
        Ok(done)
    }

    /// `ctl`: control messages in Windows' terms.
    pub(crate) fn send_part(
        &self,
        buf: &[u8],
        flags: u32,
        nb: bool,
        to: Option<&[u8]>,
        ctl: &[u8],
    ) -> R<usize> {
        if self.is_echo() {
            return self.echo_send(buf, to);
        }
        let wflags = (flags & MSG_OOB) as i32; // MSG_NOSIGNAL is implicit on Windows
        let len = buf.len().min(i32::MAX as usize) as i32;
        let mut noted = false;
        if let Some(to) = to {
            self.return_to_wildcard(to);
        }
        let sent = self.block(
            nb,
            EPOLLOUT,
            self.sndtimeo_ms.load(Ordering::Relaxed),
            || {
                if self.ty == 2 && self.conn.shut_wr.load(Ordering::Relaxed) {
                    let peer = to.is_some() || self.conn.get() == crate::tcp::UP;
                    return Err(-if peer { EPIPE } else { EDESTADDRREQ });
                }
                if self.ty == 2 {
                    if self.dgram.sent.load(Ordering::Relaxed) && self.hears() {
                        self.sift(); // is there an error of the last one?
                    }
                    if self.conn.failed()
                        && let Some(e) = self.conn.pending()
                    {
                        return Err(-e);
                    }
                    self.dgram.sending();
                    if !noted {
                        noted = true;
                        self.remember(to, buf);
                    }
                }
                let (tp, tl) = to.map_or((std::ptr::null(), 0), |t| (t.as_ptr(), t.len() as i32));
                let from = to.filter(|t| self.on_wildcard(t));
                let own = from.and_then(|_| crate::udp::from_own());
                if let Some(own) = own {
                    let refuses = crate::udp::refuses_own();
                    let n = match refuses {
                        false => self.send_with(buf, to, &[ctl, &own].concat()),
                        true => -1,
                    };
                    if n >= 0 {
                        return Ok(n as usize);
                    }
                    if refuses || matches!(last(), ws::WSAEINVAL | ws::WSAEADDRNOTAVAIL) {
                        self.leave_wildcard();
                    }
                }
                let n = if ctl.is_empty() {
                    // SAFETY: buffers are valid for the given lengths.
                    unsafe { ws::sendto(self.s(), buf.as_ptr(), len, wflags, tp as _, tl) }
                } else {
                    self.send_with(buf, to, ctl)
                };
                match n {
                    -1 if self.ty == 1 => self.tcp_error(last(), false),
                    -1 => Err(crate::udp::error(last())),
                    n => Ok(n as usize),
                }
            },
        );
        match sent {
            Ok(_) if self.ty == 2 => self.tell_raw(to, buf),
            Ok(n) if self.ty == 1 => {
                if let Some(t) = crate::tap::on() {
                    crate::tap::sent(t, self, buf.as_ptr(), n);
                }
            }
            Err(_) if noted => self.forget(),
            _ => {}
        }
        match sent {
            Err(ENOTCONN) => Err(EDESTADDRREQ), // no peer given
            r => r,
        }
    }

    /// Bytes ready to read (FIONREAD).
    pub fn available(&self) -> u64 {
        if self.ty == 2 {
            let head = if self.is_echo() { 20 } else { 0 };
            return self.next_size().saturating_sub(head);
        }
        let mut n = 0u32;
        // SAFETY: valid socket.
        unsafe { ws::ioctlsocket(self.s(), ws::FIONREAD, &mut n) };
        n as u64
    }

    /// getsockname / getpeername in guest terms.
    pub(crate) fn name(&self, peer: bool) -> R<Vec<u8>> {
        if self.is_echo() {
            let bound = || self.bound.lock().unwrap().clone();
            return match peer {
                true => self.echo_peer().ok_or(ENOTCONN),
                false => Ok(bound().unwrap_or_else(|| self.zero_name())),
            };
        }
        // a connection that is gone has no peer
        if peer && self.ty == 1 && !matches!(self.tcp_state(), 1 | 3..=5 | 8..=11) {
            return Err(ENOTCONN);
        }
        if !peer && self.dgram.unnamed.load(Ordering::Relaxed) {
            let bound = self.bound.lock().unwrap().clone();
            return Ok(bound.unwrap_or_else(|| self.zero_name()));
        }
        let raw = match self.raw_name(peer) {
            // no name yet
            Err(EINVAL) if !peer => return Ok(self.zero_name()),
            r => r?,
        };
        if peer && port_of(&raw) == 0 {
            return Err(ENOTCONN);
        }
        let Some(n) = crate::bridge::net() else {
            let group = self.bound.lock().unwrap().clone();
            return Ok(match group.filter(|b| !peer && crate::udp::groupish(b)) {
                Some(b) => with_port(b, port_of(&raw)),
                None => from_win(raw),
            });
        };
        if peer {
            return Ok(from_win(crate::bridge::called(raw, self.ty == 2)));
        }
        let to = self.raw_name(true).ok().and_then(|a| ip_of(&a));
        if let Some(b) = self.bound.lock().unwrap().clone()
            && (to.is_none() || ip_of(&b).is_some_and(|i| !i.is_unspecified()))
        {
            let p = port_of(&b);
            return Ok(with_port(b, if p == 0 { port_of(&raw) } else { p }));
        }
        let own = to == Some(n.host_ip());
        Ok(from_win(crate::bridge::local(raw, own, self.ty == 2)))
    }

    pub(crate) fn zero_name(&self) -> Vec<u8> {
        let mut a = vec![0u8; if self.is_v6() { 28 } else { 16 }];
        a[0] = if self.is_v6() { 10 } else { 2 };
        a
    }

    fn tell_moved(&self, f: &OpenFile) {
        if self.dgram.moved.swap(false, Ordering::SeqCst) {
            f.waiters.notify();
        }
    }

    /// What bind() asked for.
    pub(crate) fn side(&self) -> Side {
        let bound = self.bound.lock().unwrap();
        bound.as_ref().map_or(Side::Any, |a| Side::of(a))
    }

    /// Bridge network: binds to `a` on the container's own address and registers the
    /// port. A port Windows refuses (a host service has it) is served by a free one.
    pub(crate) fn bind_port(&self, a: Vec<u8>, side: Side) -> R<()> {
        let bind = |a: &[u8]| {
            // SAFETY: valid socket and sockaddr buffer.
            match unsafe { ws::bind(self.s(), a.as_ptr() as _, a.len() as i32) } {
                0 => Ok(()),
                _ => Err(last()),
            }
        };
        let own = crate::bridge::net().map(|n| n.host_ip());
        let Some(ip) = ip_of(&a).filter(|&ip| Some(ip) == own) else {
            return bind(&a).map_err(map_err);
        };
        let (udp, asked) = (self.ty == 2, port_of(&a));
        match crate::ports::in_the_way(udp, ip, asked, side) {
            // bound by another socket: Windows decides (EADDRINUSE)
            Some(real) if asked != 0 => bind(&with_port(a, real)).map_err(map_err)?,
            _ => match bind(&a) {
                Err(WSAEACCES | WSAEADDRINUSE) if asked != 0 => {
                    bind(&with_port(a, 0)).map_err(map_err)?
                }
                r => r.map_err(map_err)?,
            },
        }
        self.register_port(asked, side);
        Ok(())
    }

    /// Registers the bound port, known to the guest as `guest` (0 = the same).
    pub(crate) fn register_port(&self, guest: u16, side: Side) {
        if crate::bridge::net().is_none() {
            return;
        }
        let Ok(raw) = self.raw_name(false) else {
            return;
        };
        if let (Some(ip), real @ 1..) = (ip_of(&raw), port_of(&raw)) {
            let guest = if guest == 0 { real } else { guest };
            *self.port.lock().unwrap() =
                Some(crate::ports::register(self.ty == 2, ip, guest, real, side));
        }
    }

    /// The registered port for a fork snapshot (0 = none), and its other half.
    pub fn guest_port(&self) -> u16 {
        self.port.lock().unwrap().as_ref().map_or(0, |r| r.guest)
    }

    /// The address of bind for a fork snapshot; nothing = none.
    pub fn bound_to_bytes(&self) -> Vec<u8> {
        self.bound.lock().unwrap().clone().unwrap_or_default()
    }

    /// What says of this socket's port, to everybody, that it can be shared, that it is bound and
    /// where. By handle: the child would open a name only later, and the parent may have closed
    /// its socket by then (F188).
    pub fn claims_to_bytes(&self, put_h: &dyn Fn(u64) -> u64) -> Vec<u8> {
        let share = self.share.lock().unwrap().as_ref().map_or(0, |c| c.0);
        let port = self.port.lock().unwrap();
        let port = port.as_ref().map_or(&[][..], |r| &r.handles);
        let all = std::iter::once(&share).chain(port);
        all.map(|&h| if h != 0 { put_h(h as u64) } else { 0 })
            .flat_map(u64::to_le_bytes)
            .collect()
    }

    pub fn inherited(
        self,
        guest: u16,
        bound: Vec<u8>,
        claims: &[u8],
        get_h: &dyn Fn(u64) -> u64,
    ) -> Sock {
        *self.bound.lock().unwrap() = (!bound.is_empty()).then_some(bound);
        let all = claims.as_chunks().0.iter().map(|&h| u64::from_le_bytes(h));
        let mut all = all.map(|h| if h != 0 { get_h(h) as usize } else { 0 });
        let share = all.next().filter(|&h| h != 0);
        *self.share.lock().unwrap() = share.map(crate::bridge::Claim);
        let handles: Vec<_> = all.filter(|&h| h != 0).collect();
        if guest != 0 {
            *self.port.lock().unwrap() = Some(crate::ports::Reg { guest, handles });
        }
        self
    }

    /// Bridge network: an unnamed socket talking to another container, or
    /// listening, gets the container's own address first (fails harmlessly if bound).
    fn bind_own(&self, listen: bool) {
        let own = match crate::bridge::net() {
            Some(n) => n.host_ip(),
            None if listen => std::net::Ipv4Addr::UNSPECIFIED,
            None => return,
        };
        let any = if self.family as u64 == AF_INET {
            vec![0; 16]
        } else {
            vec![0; 28]
        };
        let fam = if any.len() == 16 { 2 } else { WIN_AF_INET6 };
        let mut a = any;
        a[..2].copy_from_slice(&fam.to_le_bytes());
        let a = crate::bridge::with_ip(a, own);
        // SAFETY: valid socket and sockaddr buffer.
        unsafe { ws::bind(self.s(), a.as_ptr() as _, a.len() as i32) };
    }

    pub(crate) fn raw_name(&self, peer: bool) -> R<Vec<u8>> {
        let mut a = [0u8; 128];
        let mut l = 128i32;
        // SAFETY: valid buffer.
        let r = unsafe {
            if peer {
                ws::getpeername(self.s(), a.as_mut_ptr() as _, &mut l)
            } else {
                ws::getsockname(self.s(), a.as_mut_ptr() as _, &mut l)
            }
        };
        if r != 0 {
            return Err(map_err(last()));
        }
        Ok(a[..l as usize].to_vec())
    }

    /// A listening socket shared by several processes (prefork servers: nginx,
    /// gunicorn) must not have two of them in Winsock's accept() for one pending
    /// connection: the loser can stay blocked inside a *non-blocking* accept
    /// (seen with nginx workers after a thundering-herd wakeup). Accepts on the
    /// same local address take this named mutex and only call accept() when a
    /// zero-timeout poll says a connection is pending. 0 = no lock (name failed).
    fn accept_lock(&self) -> usize {
        *self.acc.get_or_init(|| {
            let Ok(a) = self.raw_name(false) else {
                return 0;
            };
            let h = a.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
                (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
            });
            let name: Vec<u16> = format!(r"Local\winlinux-acc-{h:016x}")
                .encode_utf16()
                .chain([0])
                .collect();
            // SAFETY: NUL-terminated name, default security; kept for the socket's life.
            unsafe { CreateMutexW(engine_vfs::sandbox::shared(), 0, name.as_ptr()) as usize }
        })
    }

    /// Holds the lock of `accept_lock`.
    pub(crate) fn lock_accept(&self) -> impl Drop + use<> {
        use windows_sys::Win32::System::Threading::{ReleaseMutex, WaitForSingleObject};
        struct Held(usize);
        impl Drop for Held {
            fn drop(&mut self) {
                // SAFETY: taken by this thread; 0 = there is none.
                unsafe { ReleaseMutex(self.0 as _) };
            }
        }
        let lock = self.accept_lock();
        // SAFETY: a mutex handle that lives as long as the socket (0 fails); abandoned = its
        // holder died: fine.
        unsafe { WaitForSingleObject(lock as _, u32::MAX) };
        Held(lock)
    }

    /// Serialized WSAPROTOCOL_INFOW for `pid` (fork inheritance).
    pub fn duplicate_for(&self, pid: u32) -> Option<Vec<u8>> {
        // SAFETY: info is plain data filled by Winsock.
        unsafe {
            let mut info: ws::WSAPROTOCOL_INFOW = std::mem::zeroed();
            if ws::WSADuplicateSocketW(self.s(), pid, &mut info) != 0 {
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
        (s != ws::INVALID_SOCKET).then(|| Sock::wrap(s, ty, family, crate::tcp::NEW))
    }
}

/// Windows-format sockaddr is 127.0.0.0/8, ::1 or v4-mapped 127.x.
pub(crate) fn is_loopback(a: &[u8]) -> bool {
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

/// The address of a sendto or sendmsg; none for a TCP socket, which has its peer.
fn read_dest(p: &Process, s: &Sock, a: u64, len: u64) -> R<Option<Vec<u8>>> {
    if a == 0 || len == 0 || s.ty == 1 {
        return Ok(None);
    }
    let to = dest::dest(p, s, a, len, For::Send)?;
    Ok(Some(to).filter(|a| !a.is_empty()))
}

fn sock_of(f: &OpenFile) -> R<&Sock> {
    match &f.kind {
        FileKind::Socket(s) => Ok(s),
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
        out.extend_from_slice(&copy(&p.mem, base, len as usize)?);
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

/// TCP takes MSG_TRUNC as: drop what is read, the buffer is not even looked at.
fn discards(f: &OpenFile, flags: u32) -> bool {
    flags & MSG_TRUNC != 0 && matches!(&f.kind, FileKind::Socket(s) if s.ty == 1)
}

pub(crate) fn iov_total(p: &Process, iov: u64, cnt: u64) -> R<usize> {
    let mut t = 0u64;
    for i in 0..cnt.min(1024) {
        let len: u64 = read_val(&p.mem, iov.wrapping_add(i * 16 + 8))?;
        t = t.saturating_add(len);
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
            let to = read_dest(p, s, name, namelen as u64)?;
            let (ctl, len): (u64, u64) = (read_val(m, msg + 32)?, read_val(m, msg + 40)?);
            if s.ty == 2 && ctl != 0 && len != 0 {
                let ctl = s.control_in(&copy(m, ctl, len.min(1 << 16) as usize)?)?;
                if !ctl.is_empty() {
                    s.flush()?;
                    let nb = f.nonblock() || flags & MSG_DONTWAIT != 0;
                    let n = s.send_part(&data, flags, nb, to.as_deref(), &ctl);
                    s.tell_moved(f);
                    return n;
                }
            }
            let n = s.send(&data, flags, f.nonblock(), to.as_deref());
            s.tell_moved(f);
            n
        }
        FileKind::Unix(u) => {
            let to = if name != 0 && namelen != 0 {
                Some(crate::unix::parse_addr(&copy(m, name, namelen as usize)?)?)
            } else {
                None
            };
            let (ctl, ctllen): (u64, u64) = (read_val(m, msg + 32)?, read_val(m, msg + 40)?);
            let (files, creds) = if ctl != 0 && ctllen != 0 {
                crate::unix::cmsg_parse(p, &copy(m, ctl, ctllen.min(1 << 16) as usize)?)?
            } else {
                Default::default()
            };
            let blob = if files.is_empty() {
                Vec::new()
            } else {
                crate::unix::give_fds(&files)
            };
            let nb = f.nonblock() || flags & MSG_DONTWAIT != 0;
            u.send_as(Some(p), creds, &data, &blob, to.as_deref(), nb)
        }
        _ => Err(ENOTSOCK),
    }
}

/// recvmsg gives this one of its flags back in msg_flags, for every family.
fn cloexec_flag(flags: u32) -> u32 {
    flags & crate::unix::MSG_CMSG_CLOEXEC
}

fn recvmsg(p: &Process, f: &OpenFile, msg: u64, flags: u32) -> R<usize> {
    let m = &p.mem;
    let (name, iov, cnt): (u64, u64, u64) = (
        read_val(m, msg)?,
        read_val(m, msg + 16)?,
        read_val(m, msg + 24)?,
    );
    if name != 0 && read_val::<i32>(m, msg + 8)? < 0 {
        return Err(EINVAL);
    }
    if cnt > 1024 {
        return Err(EMSGSIZE);
    }
    let mut buf = vec![0u8; iov_total(p, iov, cnt)?];
    let mut from = Vec::new();
    let mut mflags = 0i32;
    let mut ctllen = 0u64;
    let control = || -> R<(u64, usize)> {
        let (ctl, cap): (u64, u64) = (read_val(m, msg + 32)?, read_val(m, msg + 40)?);
        let cap = if ctl == 0 { 0 } else { cap.min(1 << 16) };
        Ok((ctl, cap as usize))
    };
    let n = match &f.kind {
        FileKind::Socket(s) if flags & MSG_ERRQUEUE != 0 => {
            let e = s.take_failure().ok_or(EAGAIN)?;
            let n = e.data.len().min(buf.len());
            buf[..n].copy_from_slice(&e.data[..n]);
            let (ctl, cap) = control()?;
            let (c, fits) = s.failure_control(&e, cap);
            write(m, ctl, &c)?;
            ctllen = c.len() as u64;
            mflags = crate::errqueue::flags(e.data.len(), n, fits);
            from = e.name;
            n
        }
        FileKind::Socket(s) => {
            let asked = s.dgram.ctl.load(Ordering::Relaxed);
            let mut raw = Vec::new();
            let raw_to = (asked && s.ty != 1).then_some(&mut raw);
            let full = s.recv_full(&mut buf, flags, f.nonblock(), Some(&mut from), raw_to)?;
            if full > buf.len() {
                mflags = MSG_TRUNC as i32;
            }
            if asked {
                let (ctl, cap) = control()?;
                let (c, fits) = s.control(&raw, &from, cap);
                write(m, ctl, &c)?;
                ctllen = c.len() as u64;
                if !fits {
                    mflags |= crate::unix::MSG_CTRUNC as i32;
                }
            }
            if flags & MSG_TRUNC != 0 {
                full
            } else {
                full.min(buf.len())
            }
        }
        FileKind::Unix(u) => {
            let r = u.recv(Some(p), &mut buf, flags, f.nonblock())?;
            scatter(p, iov, cnt, &buf[..r.n])?;
            if name != 0 && !r.from.is_empty() {
                put_addr(p, name, msg + 8, &crate::unix::sockaddr(&r.from))?;
            } else {
                write_val(m, msg + 8, &0u32)?;
            }
            let (ctl, cap) = control()?;
            let (c, mflags) = crate::unix::cmsg_build(p, &r, u.passcred(), cap, flags)?;
            write(m, ctl, &c)?;
            write_val(m, msg + 40, &(c.len() as u64))?;
            write_val(m, msg + 48, &(mflags | cloexec_flag(flags)))?;
            return Ok(if flags & MSG_TRUNC != 0 { r.full } else { r.n });
        }
        _ => return Err(ENOTSOCK),
    };
    if !discards(f, flags) {
        scatter(p, iov, cnt, &buf[..n.min(buf.len())])?;
    }
    if name != 0 && !from.is_empty() {
        put_addr(p, name, msg + 8, &from)?;
    } else {
        write_val(m, msg + 8, &0u32)?;
    }
    write_val(m, msg + 40, &ctllen)?;
    write_val(m, msg + 48, &(mflags as u32 | cloexec_flag(flags)))?;
    Ok(n)
}

/// Socket syscalls: 41-55, accept4 288, recvmmsg 299, sendmmsg 307.
pub fn call(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    if matches!(nr, 42..=52 | 54 | 55 | 288) {
        let f = p.fd(a[0])?;
        if f.flags.load(Ordering::Relaxed) & O_PATH != 0 {
            return Err(EBADF);
        }
        if let FileKind::Unix(u) = &f.kind
            && !matches!(nr, 46 | 47)
        {
            return unix_call(p, nr, a, &f, u);
        }
        if let FileKind::Netlink(n) = &f.kind {
            return netlink_call(p, nr, a, &f, n);
        }
        if let FileKind::Packet(k) = &f.kind {
            return k.call(p, &f, nr, a);
        }
    }
    match nr {
        41 => {
            let ty = a[1] as u32;
            if a[0] == AF_UNIX {
                let f = crate::unix::socket(p, ty)?;
                return ok(p.fds.lock().unwrap().insert(f, ty & O_CLOEXEC != 0)?);
            }
            if a[0] == crate::netlink::AF_NETLINK {
                if !matches!(ty & 0xf, 2 | 3) {
                    return Err(ESOCKTNOSUPPORT);
                }
                // without the others ss reads /proc/net, and what else asks does without
                let proto = a[2] as u32;
                use crate::netlink::{GENERIC, ROUTE, UEVENT};
                if !matches!(proto, ROUTE | GENERIC | UEVENT) {
                    return Err(EPROTONOSUPPORT);
                }
                let n = crate::netlink::Netlink::new(p.pid, ty & 0xf, proto);
                let f = OpenFile::new(FileKind::Netlink(n), O_RDWR | (ty & O_NONBLOCK));
                return ok(p.fds.lock().unwrap().insert(f, ty & O_CLOEXEC != 0)?);
            }
            const CAP_NET_RAW: u32 = 13;
            let raw = ty & 0xf == 3 && a[2] as i32 > 0 && matches!(a[0], AF_INET | AF_INET6)
                || a[0] == crate::packet::AF_PACKET;
            if raw && !p.cred.lock().unwrap().cap(CAP_NET_RAW) {
                return Err(EPERM); // whatever Windows thinks of us
            }
            if a[0] == crate::packet::AF_PACKET {
                if ty & 0xf != 3 {
                    return Err(ESOCKTNOSUPPORT); // shortcut: no SOCK_DGRAM
                }
                if ty & !(0xf | O_CLOEXEC | O_NONBLOCK) != 0 {
                    return Err(EINVAL);
                }
                let k = crate::packet::Packet::new(p.mem.clone(), a[2] as u16)?;
                let f = OpenFile::new(FileKind::Packet(Box::new(k)), O_RDWR | (ty & O_NONBLOCK));
                return ok(p.fds.lock().unwrap().insert(f, ty & O_CLOEXEC != 0)?);
            }
            let s = Sock::new(a[0], ty, a[2] as i32)?;
            let f = OpenFile::new(FileKind::Socket(s), O_RDWR | (ty & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, ty & O_CLOEXEC != 0)?)
        }
        42 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let addr = dest::dest(p, s, a[1], a[2], For::Connect)?;
            if s.is_echo() {
                s.set_echo_peer(addr);
                return ok(0);
            }
            if addr.is_empty() && s.ty == 1 {
                s.hang_up(&f);
                return ok(0);
            }
            if !addr.is_empty() && is_loopback(&addr) {
                s.bind_own(false); // the peer sees which container calls
                if s.on_wildcard(&addr) {
                    s.leave_wildcard();
                    s.tell_moved(&f);
                }
            }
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
                        s.s(),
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
            if s.ty == 1 {
                // a capture sees the connection; without one this is one look
                let seen = crate::tap::on().and_then(|t| {
                    let guest = copy(m, a[1], (a[2] as usize).min(28)).ok()?;
                    crate::tap::connecting(t, s, &addr, &guest)
                });
                let r = s.dial(&f, addr);
                if let Some(c) = seen {
                    c.answered(s, &r);
                }
                r?;
                return ok(0);
            }
            s.associate(addr)?;
            ok(0)
        }
        43 | 288 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let flags = if nr == 288 { a[3] as u32 } else { 0 };
            if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            if s.ty != 1 {
                return Err(EOPNOTSUPP);
            }
            let mut addr = [0u8; 128];
            let mut alen = 128i32;
            let limit = s.rcvtimeo_ms.load(Ordering::Relaxed);
            let ns = s.block(f.nonblock(), EPOLLIN, limit, || {
                // a child that shares the socket may have called listen()
                if s.conn.get() != LISTENING && s.win_get(0xffff, 2).unwrap_or(0) == 0 {
                    return Err(-EINVAL);
                }
                let _lock = s.lock_accept();
                if s.poll_now(1) & 1 == 0 {
                    return Err(WSAEWOULDBLOCK);
                }
                // SAFETY: valid socket and buffer.
                match unsafe { ws::accept(s.s(), addr.as_mut_ptr() as _, &mut alen) } {
                    ws::INVALID_SOCKET => Err(last()),
                    n => Ok(n),
                }
            })?;
            let ns = Sock::wrap(ns, s.ty, s.family, crate::tcp::UP);
            ns.inherit(s);
            if let Some(t) = crate::tap::on() {
                crate::tap::accepted(t, &ns);
            }
            let from = crate::bridge::peer(addr[..alen as usize].to_vec(), false);
            put_addr(p, a[1], a[2], &from_win(from))?;
            let nf = OpenFile::new(FileKind::Socket(ns), O_RDWR | (flags & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(nf, flags & O_CLOEXEC != 0)?)
        }
        44 => {
            let f = p.fd(a[0])?;
            let buf = slice(m, a[1], a[2] as usize)?;
            match &f.kind {
                FileKind::Socket(s) => {
                    let to = read_dest(p, s, a[4], a[5] as u32 as u64)?;
                    let n = s.send(buf, a[3] as u32, f.nonblock(), to.as_deref());
                    s.tell_moved(&f);
                    ok(n?)
                }
                _ => Err(ENOTSOCK),
            }
        }
        45 => {
            let f = p.fd(a[0])?;
            if !matches!(f.kind, FileKind::Socket(_)) {
                return Err(ENOTSOCK); // before EFAULT
            }
            let mut scrap = Vec::new();
            let buf = if discards(&f, a[3] as u32) {
                scrap.resize((a[2] as usize).min(1 << 20), 0);
                &mut scrap[..]
            } else {
                slice_mut(m, a[1], a[2] as usize)?
            };
            match &f.kind {
                FileKind::Socket(s) => {
                    let mut from = Vec::new();
                    let n = s.recv(buf, a[3] as u32, f.nonblock(), Some(&mut from))?;
                    put_addr(p, a[4], a[5], &from)?;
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
            if nr == 299 && a[4] != 0 {
                let t: [i64; 2] = read_val(m, a[4])?;
                if t[0] < 0 || !(0..1_000_000_000).contains(&t[1]) {
                    return Err(EINVAL);
                }
            }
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
                    if a[1] as u32 > 2 {
                        return Err(EINVAL);
                    }
                    s.shut(&f, a[1])?;
                    ok(0)
                }
                _ => Err(ENOTSOCK),
            }
        }
        49 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let asked = dest::local(p, s, a[1], a[2])?;
            if s.is_echo() {
                *s.bound.lock().unwrap() = Some(asked);
                return ok(0);
            }
            if s.dgram.unnamed.swap(false, Ordering::SeqCst) {
                // Windows still has the name that Linux dropped with the peer
                *s.bound.lock().unwrap() = None;
                s.renew(0);
            }
            // shortcut: Winsock binds to no group's address; this socket also gets what is
            // sent to its port at the host's own addresses
            let to = match s.ty == 2 && crate::udp::groupish(&asked) {
                true => crate::bridge::with_ip(asked.clone(), std::net::Ipv4Addr::UNSPECIFIED),
                false => asked.clone(),
            };
            let mut addr = crate::bridge::bind(to, s.ty == 2)?;
            if crate::bridge::net().is_some()
                && s.family as u64 == AF_INET6
                && s.getopt(41, 26)? == [1, 0, 0, 0]
            {
                // `listen [::]:80 ipv6only=on` next to an IPv4 listener (nginx): the
                // bridge has no IPv6, so nobody connects; park it on a free ::1 port.
                addr = vec![0; 28];
                addr[..2].copy_from_slice(&WIN_AF_INET6.to_le_bytes());
                addr[23] = 1;
            }
            let alone = s.ty == 1
                && crate::bridge::net().is_none()
                && s.flag(crate::sockopt::SOL_SOCKET, 15) == 0;
            if s.left_behind(&addr) || alone && crate::procfs::clashes(&addr) {
                return Err(EADDRINUSE);
            }
            let side = Side::of(&asked);
            s.bind_shared(addr, side)?;
            s.sends_groups_by(&asked);
            *s.bound.lock().unwrap() = Some(from_win(asked));
            ok(0)
        }
        50 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            if s.ty != 1 {
                return Err(EOPNOTSUPP);
            }
            if !matches!(s.settle(), crate::tcp::NEW | LISTENING) {
                return Err(EINVAL);
            }
            if s.bound.lock().unwrap().is_none() {
                s.bind_own(true);
            }
            // Linux queues one more than it was told, Windows exactly that many; more than 200
            // only as a "hint", a negative number
            let queue = (a[1] as u32).min(4096) as i32 + 1;
            let queue = if queue > 200 { -queue } else { queue };
            // SAFETY: valid socket.
            if unsafe { ws::listen(s.s(), queue) } != 0 {
                return Err(map_err(last()));
            }
            s.conn.set(LISTENING);
            f.waiters.notify();
            if s.guest_port() == 0 {
                s.register_port(0, Side::Any);
            }
            ok(0)
        }
        51 | 52 => {
            let f = p.fd(a[0])?;
            let name = match &f.kind {
                FileKind::Socket(s) => s.name(nr == 52)?,
                _ => return Err(ENOTSOCK),
            };
            if a[1] == 0 || a[2] == 0 {
                return Err(EFAULT);
            }
            put_addr(p, a[1], a[2], &name)?;
            ok(0)
        }
        53 => socketpair(p, a),
        54 => {
            let f = p.fd(a[0])?;
            match &f.kind {
                FileKind::Socket(s) => {
                    if (a[4] as i32) < 0 {
                        return Err(EINVAL);
                    }
                    s.setopt(a[1], a[2], &copy(m, a[3], (a[4] as usize).min(256))?)?;
                    ok(0)
                }
                _ => Err(ENOTSOCK),
            }
        }
        55 => {
            let f = p.fd(a[0])?;
            let s = sock_of(&f)?;
            let cap: i32 = read_val(m, a[4])?;
            if cap < 0 {
                return Err(EINVAL);
            }
            let v = s.getopt(a[1], a[2])?;
            let mut n = (cap as usize).min(v.len());
            // IP options give one byte if there is no room for an int and the value fits
            if a[1] == 0 && v.len() == 4 && (1..4).contains(&n) && v[1..] == [0; 3] {
                n = 1;
            }
            write(m, a[3], &v[..n])?;
            write_val(m, a[4], &(n as u32))?;
            ok(0)
        }
        _ => Err(ENOSYS),
    }
}

/// Socket calls on an AF_NETLINK socket (netlink.rs).
fn netlink_call(
    p: &Process,
    nr: u64,
    a: [u64; 6],
    f: &OpenFile,
    n: &crate::netlink::Netlink,
) -> R<Flow> {
    let m = &p.mem;
    // recvfrom and recvmsg wait for a datagram unless told not to
    const MSG_DONTWAIT: u64 = 0x40;
    let flags = if nr == 45 { a[3] } else { a[2] };
    if matches!(nr, 45 | 47) && flags & MSG_DONTWAIT == 0 && !f.nonblock() {
        n.wait(&f.waiters)?;
    }
    use crate::netlink::Netlink;
    let kernel = Netlink::sockaddr(0);
    let admin = || p.cred.lock().unwrap().cap(crate::netlink::CAP_NET_ADMIN);
    let address = |at: u64, len: u64| Netlink::address(&copy(m, at, len.min(12) as usize)?);
    let dest = |at: u64, len: u64| (at != 0 && len != 0).then(|| address(at, len)).transpose();
    match nr {
        44 => {
            let data = copy(m, a[1], (a[2] as usize).min(1 << 20))?;
            ok(n.send_to(&data, dest(a[4], a[5] as u32 as u64)?, admin())?)
        }
        46 => {
            let to = dest(read_val(m, a[1])?, read_val::<u32>(m, a[1] + 8)? as u64)?;
            let data = gather(p, read_val(m, a[1] + 16)?, read_val(m, a[1] + 24)?)?;
            ok(n.send_to(&data, to, admin())?)
        }
        45 => {
            // recvfrom(fd, buf, len, flags, addr, alen)
            let mut full = 0;
            let k = fill(m, a[1], a[2] as usize, false, |b| {
                let (k, f) = n.recv(b, a[3] as u32 & MSG_PEEK != 0)?;
                full = f;
                Ok(k)
            })?;
            put_addr(p, a[4], a[5], &kernel)?;
            ok(if a[3] as u32 & MSG_TRUNC != 0 {
                full
            } else {
                k
            })
        }
        47 => {
            let msg = a[1];
            let flags = a[2] as u32;
            let (name, iov, cnt): (u64, u64, u64) = (
                read_val(m, msg)?,
                read_val(m, msg + 16)?,
                read_val(m, msg + 24)?,
            );
            let mut buf = vec![0u8; iov_total(p, iov, cnt)?];
            let (k, full) = n.recv(&mut buf, flags & MSG_PEEK != 0)?;
            scatter(p, iov, cnt, &buf[..k])?;
            if name != 0 {
                put_addr(p, name, msg + 8, &kernel)?;
            }
            let (ctl, cap): (u64, u64) = (read_val(m, msg + 32)?, read_val(m, msg + 40)?);
            let (c, fits) = n.control(if ctl == 0 {
                0
            } else {
                cap.min(1 << 16) as usize
            });
            write(m, ctl, &c)?;
            write_val(m, msg + 40, &(c.len() as u64))?;
            let mut out = if full > k { MSG_TRUNC } else { 0 };
            if !fits {
                out |= crate::unix::MSG_CTRUNC;
            }
            write_val(m, msg + 48, &(out | cloexec_flag(flags)))?;
            ok(if flags & MSG_TRUNC != 0 { full } else { k })
        }
        42 => {
            // AF_UNSPEC: back to the kernel
            if (a[2] as i32) < 2 {
                return Err(EINVAL);
            }
            let to = match read_val::<u16>(m, a[1])? {
                0 => None,
                _ => Some(address(a[1], a[2])?),
            };
            n.connect(to, admin())?;
            ok(0)
        }
        49 => {
            n.bind(address(a[1], a[2])?)?;
            ok(0)
        }
        54 => {
            if (a[4] as i32) < 0 {
                return Err(EINVAL);
            }
            let val = copy(m, a[3], (a[4] as usize).min(256))?;
            n.setopt(a[1], a[2], &val, admin())?;
            ok(0)
        }
        51 | 52 => {
            put_addr(p, a[1], a[2], &n.name(nr == 52))?;
            ok(0)
        }
        55 => {
            let cap: i32 = read_val(m, a[4])?;
            if cap < 0 {
                return Err(EINVAL);
            }
            let v = n.getopt(a[1], a[2])?;
            let k = (cap as usize).min(v.len());
            // NETLINK_LIST_MEMBERSHIPS: whole words, and how long it would be
            let list = (a[1], a[2]) == (270, 9);
            let k = if list { k & !3 } else { k };
            write(m, a[3], &v[..k])?;
            write_val(m, a[4], &(if list { v.len() } else { k } as u32))?;
            ok(0)
        }
        _ => Err(EOPNOTSUPP),
    }
}

fn socketpair(p: &Process, a: [u64; 6]) -> R<Flow> {
    let ty = a[1] as u32;
    if a[0] != AF_UNIX {
        Sock::new(a[0], ty, a[2] as i32)?;
        return Err(EOPNOTSUPP); // only AF_UNIX has pairs
    }
    if !matches!(ty & 0xf, 1 | 2 | 3 | 5) || ty & !(0xf | O_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    write_val(&p.mem, a[3], &[0i32; 2])?; // EFAULT before there is anything to leak
    let base = if ty & 0xf == 3 { 2 } else { ty & 0xf }; // SOCK_RAW is a datagram socket
    let (ua, ub) = crate::unix::Unix::pair(base, crate::unix::cred_of(p))?;
    let fl = O_RDWR | (ty & O_NONBLOCK);
    let cloexec = ty & O_CLOEXEC != 0;
    let (fa, fb) = {
        let mut t = p.fds.lock().unwrap();
        (
            t.insert(OpenFile::new(FileKind::Unix(ua), fl), cloexec)?,
            t.insert(OpenFile::new(FileKind::Unix(ub), fl), cloexec)?,
        )
    };
    write_val(&p.mem, a[3], &[fa, fb])?;
    ok(0)
}

/// AF_UNIX socket syscalls (sendmsg/recvmsg go through `sendmsg`/`recvmsg`).
fn unix_call(p: &Process, nr: u64, a: [u64; 6], f: &OpenFile, u: &crate::unix::Unix) -> R<Flow> {
    let m = &p.mem;
    let addr = |ptr: u64, len: u64| -> R<Vec<u8>> {
        if len > 110 {
            return Err(EINVAL);
        }
        crate::unix::parse_addr(&copy(m, ptr, len as usize)?)
    };
    match nr {
        // AF_UNSPEC: no peer any more
        42 if (2..=110).contains(&a[2])
            && u.ty == crate::unix::DGRAM
            && read_val::<u16>(m, a[1])? == 0 =>
        {
            u.disconnect();
            ok(0)
        }
        42 => {
            u.connect(p, &addr(a[1], a[2])?, f.nonblock())?;
            ok(0)
        }
        43 | 288 => {
            let flags = if nr == 288 { a[3] as u32 } else { 0 };
            let nu = u.accept(p, f.nonblock())?;
            put_addr(p, a[1], a[2], &nu.name(true))?;
            let nf = OpenFile::new(FileKind::Unix(nu), O_RDWR | (flags & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(nf, flags & O_CLOEXEC != 0)?)
        }
        44 => {
            let buf = &copy(m, a[1], (a[2] as usize).min(16 << 20))?;
            let to = if a[4] != 0 && a[5] != 0 {
                Some(addr(a[4], a[5])?)
            } else {
                None
            };
            let nb = f.nonblock() || a[3] as u32 & MSG_DONTWAIT != 0;
            ok(u.send(Some(p), buf, &[], to.as_deref(), nb)?)
        }
        45 => {
            let mut r = None;
            fill(m, a[1], a[2] as usize, false, |b| {
                let x = u.recv(Some(p), b, a[3] as u32, f.nonblock())?;
                let n = x.n;
                r = Some(x);
                Ok(n)
            })?;
            let r = r.unwrap();
            if a[4] != 0 {
                // an unnamed sender has no address at all: length 0
                let from = match r.from.is_empty() {
                    true => Vec::new(),
                    false => crate::unix::sockaddr(&r.from),
                };
                put_addr(p, a[4], a[5], &from)?;
            }
            ok(if a[3] as u32 & MSG_TRUNC != 0 {
                r.full
            } else {
                r.n
            })
        }
        48 => {
            u.shutdown(a[1])?;
            f.waiters.notify(); // it may be HUP now
            ok(0)
        }
        49 => {
            u.bind(p, &addr(a[1], a[2])?)?;
            ok(0)
        }
        50 => {
            u.listen(p, a[1] as usize)?;
            ok(0)
        }
        51 | 52 => {
            if nr == 52 && !u.is_connected() {
                return Err(ENOTCONN);
            }
            if a[1] == 0 || a[2] == 0 {
                return Err(EFAULT);
            }
            put_addr(p, a[1], a[2], &u.name(nr == 52))?;
            ok(0)
        }
        54 => {
            u.setopt(a[1], a[2], &copy(m, a[3], (a[4] as usize).min(256))?)?;
            ok(0)
        }
        55 => {
            let v = u.getopt(a[1], a[2])?;
            let cap: u32 = read_val(m, a[4])?;
            if (cap as i32) < 0 {
                return Err(EINVAL);
            }
            let n = (cap as usize).min(v.len());
            write(m, a[3], &v[..n])?;
            write_val(m, a[4], &(n as u32))?;
            ok(0)
        }
        _ => Err(ENOSYS),
    }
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

    /// As fork does it: what keeps the port is there before the child has read anything.
    #[test]
    fn a_child_has_the_claims_on_the_port() {
        use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let copy = |h: u64| {
            let mut out = std::ptr::null_mut();
            // SAFETY: duplicates a handle of ours for ourselves.
            unsafe {
                let me = GetCurrentProcess();
                DuplicateHandle(me, h as _, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS);
            }
            out as u64
        };
        let ip = std::net::Ipv4Addr::new(127, 31, 255, 248);
        let on = |side| crate::ports::real(false, ip, 80, side);
        let first = Sock::new(2, 1, 0).unwrap();
        *first.share.lock().unwrap() = crate::bridge::hold("Local\\winlinux-test-share");
        let reg = crate::ports::register(false, ip, 80, 5003, Side::Loopback4);
        *first.port.lock().unwrap() = Some(reg);
        let claims = first.claims_to_bytes(&copy);
        let port = first.guest_port();
        drop(first);
        assert_eq!(on(Side::Loopback4), Some(5003), "nobody has read them yet");
        let second = Sock::new(2, 1, 0).unwrap();
        let second = second.inherited(port, Vec::new(), &claims, &|h| h);
        assert!(second.share.lock().unwrap().is_some());
        assert_eq!((second.guest_port(), on(Side::Loopback4)), (80, Some(5003)));
        assert_eq!(
            on(Side::Own),
            None,
            "bound to 127.0.0.1 it is not for others"
        );
        drop(second);
        assert_eq!(on(Side::Loopback4), None);
        // a socket without a port has none
        let none = Sock::new(2, 1, 0).unwrap();
        let claims = none.claims_to_bytes(&copy);
        let none = none.inherited(0, Vec::new(), &claims, &|h| h);
        assert!(none.share.lock().unwrap().is_none() && none.guest_port() == 0);
    }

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
            assert_eq!(ws::bind(l.s(), any.as_ptr() as _, 16), 0);
            assert_eq!(ws::listen(l.s(), 4), 0);
        }
        let addr = to_win(l.name(false).unwrap()).unwrap();
        let c = Sock::new(AF_INET, 1, 0).unwrap();
        // SAFETY: valid socket + sockaddr; non-blocking connect.
        unsafe { ws::connect(c.s(), addr.as_ptr() as _, 16) };
        let mut a = [0u8; 128];
        let mut al = 128;
        let srv = l
            .block(false, EPOLLIN, 2000, || {
                match unsafe { ws::accept(l.s(), a.as_mut_ptr() as _, &mut al) } {
                    ws::INVALID_SOCKET => Err(last()),
                    n => Ok(n),
                }
            })
            .unwrap();
        let srv = Sock::wrap(srv, 1, 2, crate::tcp::UP);
        assert_eq!(c.send(b"ping", 0, false, None).unwrap(), 4);
        let mut b = [0u8; 8];
        assert_eq!(srv.recv(&mut b, 0, false, None).unwrap(), 4);
        assert_eq!(&b[..4], b"ping");
        assert_eq!(srv.recv(&mut b, 0, true, None), Err(EAGAIN));
    }
}
