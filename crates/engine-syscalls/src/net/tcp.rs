//! What Linux tells about the state of a socket and Winsock does not: a connect() under way or
//! refused, a listener or connection that was shut down, a reset and whether it was reported.
//! Winsock has no way back from "listening" or "connected": where Linux has one, the socket
//! gets a new handle on the same name (`renew`).
//! shortcut: a forked child gets a copy of the state; what one process does then (shutdown of a
//! shared listener) the other sees only as far as Winsock tells it.
use crate::R;
use crate::bridge::{port_of, with_port};
use crate::net::{Sock, last, map_err};
use crate::vfs::OpenFile;
use crate::waiter::Waiters;
use engine_abi::errno::*;
use std::collections::HashMap;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock as ws;

/// Not connected (Linux's TCP_CLOSE). For UDP: no peer.
pub(crate) const NEW: u8 = 0;
pub(crate) const LISTENING: u8 = 1;
/// connect() is under way.
const DIALING: u8 = 2;
/// Connected meanwhile, or failed: the next connect() says so.
const ANSWERED: u8 = 3;
const REFUSED: u8 = 4;
pub(crate) const UP: u8 = 5;
/// Was connected, until a reset or timeout.
const DEAD: u8 = 6;

pub(crate) const WSAEWOULDBLOCK: i32 = 10035;
const WSAENOTCONN: i32 = 10057;
const WSAECONNREFUSED: i32 = 10061;

/// Linux gives up a connect() after 6 retransmissions of the SYN.
const DIAL_LIMIT: Duration = Duration::from_secs(127);

#[derive(Default)]
pub struct Conn {
    st: AtomicU8,
    /// The error that SO_ERROR or the next call reports (Linux's sk_err).
    err: AtomicI32,
    pub(crate) rd_shut: AtomicBool,
    pub(crate) shut_wr: AtomicBool,
    /// We closed before the peer did: ends in TIME_WAIT.
    first: AtomicBool,
    /// Changes with each shutdown; those that are blocked in a call wait on `wake`.
    pub(crate) epoch: AtomicU32,
    pub(crate) wake: Arc<Waiters>,
    dial: Mutex<Option<Dial>>,
}

struct Dial {
    to: Vec<u8>,
    since: Instant,
    /// The listener's queue was full: when to try again.
    again: Option<Instant>,
    /// Doubles, as Linux's wait before the next SYN does (that starts at 1 s).
    pause: Duration,
}

/// WSAPoll of one socket.
fn look(s: ws::SOCKET) -> i16 {
    let mut p = ws::WSAPOLLFD {
        fd: s,
        events: ws::POLLRDNORM | ws::POLLWRNORM,
        revents: 0,
    };
    // SAFETY: one valid WSAPOLLFD.
    unsafe { ws::WSAPoll(&mut p, 1, 0) };
    p.revents
}

fn dial_error(e: i32) -> i32 {
    match map_err(e) {
        EADDRINUSE => EADDRNOTAVAIL, // this very connection exists
        e => e,
    }
}

impl Conn {
    pub(crate) fn set(&self, st: u8) {
        self.st.store(st, SeqCst);
    }

    pub(crate) fn get(&self) -> u8 {
        self.st.load(SeqCst)
    }

    /// An error that the next call reports.
    pub(crate) fn fail(&self, e: i32) {
        self.err.store(e, SeqCst);
        self.changed();
    }

    pub(crate) fn failed(&self) -> bool {
        self.err.load(SeqCst) != 0
    }

    /// The error to report, once.
    pub(crate) fn pending(&self) -> Option<i32> {
        Some(self.err.swap(0, SeqCst)).filter(|&e| e != 0)
    }

    fn changed(&self) {
        self.epoch.fetch_add(1, SeqCst);
        self.wake.notify();
    }

    /// Not connected; the next call reports `err`.
    fn clear(&self, err: i32) {
        self.err.store(err, SeqCst);
        self.set(NEW);
        self.rd_shut.store(false, SeqCst);
        self.shut_wr.store(false, SeqCst);
        self.first.store(false, SeqCst);
    }

    /// For a fork snapshot.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![
            self.get(),
            self.rd_shut.load(SeqCst) as u8,
            self.shut_wr.load(SeqCst) as u8,
        ];
        b.extend(self.err.load(SeqCst).to_le_bytes());
        b
    }

    pub(crate) fn restore(&self, b: &[u8]) {
        if let [st, rd, wr, err @ ..] = b {
            self.set(*st);
            self.rd_shut.store(*rd != 0, SeqCst);
            self.shut_wr.store(*wr != 0, SeqCst);
            self.err.store(
                i32::from_le_bytes(err.try_into().unwrap_or_default()),
                SeqCst,
            );
        }
    }
}

impl Sock {
    /// The state now: looks how a connect() is doing and whether the connection still is.
    pub(crate) fn settle(&self) -> u8 {
        match self.conn.get() {
            DIALING => self.dialed(),
            UP | ANSWERED if self.ty == 1 && look(self.s()) & ws::POLLERR != 0 => {
                // SAFETY: valid socket; one byte is looked at, the error tells which reset.
                let e = unsafe {
                    let n = ws::recv(self.s(), &mut 0u8, 1, ws::MSG_PEEK);
                    if n < 0 { last() } else { 10054 }
                };
                self.broken(e)
            }
            st => st,
        }
    }

    fn dialed(&self) -> u8 {
        let mut dial = self.conn.dial.lock().unwrap();
        if self.conn.get() != DIALING {
            return self.conn.get();
        }
        if let Some(d) = dial.as_mut()
            && let Some(t) = d.again
        {
            if Instant::now() < t {
                return DIALING;
            }
            d.again = None;
            // SAFETY: valid socket and sockaddr buffer.
            unsafe { ws::connect(self.s(), d.to.as_ptr() as _, d.to.len() as i32) };
        }
        let r = look(self.s());
        let e = match r & (ws::POLLERR | ws::POLLHUP) {
            0 => 0,
            _ => self.win_get(0xffff, 0x1007).unwrap_or(WSAECONNREFUSED),
        };
        // HUP without an error: connected, and the peer has closed already
        let st = if e != 0 {
            // Windows refuses when the listener's queue is full, Linux leaves the SYN
            // unanswered and the client sends it again
            if e == WSAECONNREFUSED
                && let Some(d) = dial.as_mut()
                && d.since.elapsed() < DIAL_LIMIT
                && crate::net::is_loopback(&d.to)
                && crate::procfs::listens(&d.to)
            {
                d.again = Some(Instant::now() + d.pause);
                d.pause = (d.pause * 2).min(Duration::from_secs(1));
                return DIALING;
            }
            self.conn.err.store(dial_error(e), SeqCst);
            REFUSED
        } else if r & (ws::POLLWRNORM | ws::POLLHUP) != 0 {
            ANSWERED
        } else {
            return DIALING;
        };
        self.conn.set(st);
        st
    }

    /// How long until a refused connect() is tried again.
    pub(crate) fn redial(&self) -> Option<Duration> {
        if self.conn.get() != DIALING {
            return None;
        }
        let t = self.conn.dial.lock().unwrap().as_ref()?.again?;
        Some(t.saturating_duration_since(Instant::now()))
    }

    /// Winsock says with `e` that the connection is gone.
    fn broken(&self, e: i32) -> u8 {
        let st = self.conn.get();
        if matches!(st, DEAD | REFUSED) {
            return st;
        }
        // WSAECONNABORTED is a reset after the peer's FIN (or a timeout, not on loopback)
        let e = match map_err(e) {
            ECONNABORTED
                if self
                    .raw_name(true)
                    .is_ok_and(|a| crate::net::is_loopback(&a)) =>
            {
                EPIPE
            }
            e => e,
        };
        self.conn.err.store(e, SeqCst);
        let st = if st == ANSWERED { REFUSED } else { DEAD };
        self.conn.set(st);
        st
    }

    /// What a recv or send on a TCP socket makes of Winsock's error: Err as for `block`
    /// (negative = Linux's errno), Ok = that many bytes.
    #[cold]
    pub(crate) fn tcp_error(&self, e: i32, read: bool) -> Result<usize, i32> {
        let st = match e {
            WSAEWOULDBLOCK => {
                let end = read && self.conn.rd_shut.load(SeqCst);
                return if end { Ok(0) } else { Err(e) };
            }
            10040 | 10014 | 10055 | 10004 => return Err(e), // not about the connection
            10058 if read => return Ok(0),
            10058 => return Err(-EPIPE),
            // WSAEINVAL: not even bound
            WSAENOTCONN | 10022 => self.settle(),
            _ => self.broken(e),
        };
        match st {
            DIALING | ANSWERED | UP => Err(WSAEWOULDBLOCK),
            NEW if self.conn.failed() => Err(-self.conn.pending().unwrap_or(ECONNRESET)),
            NEW | LISTENING if !read => Err(-EPIPE),
            NEW if self.conn.rd_shut.load(SeqCst) => Ok(0),
            NEW | LISTENING => Err(-ENOTCONN),
            // the peer had closed: end of file, whatever came after
            _ if read && self.conn.err.load(SeqCst) == EPIPE => Ok(0),
            _ => match self.conn.err.swap(0, SeqCst) {
                0 if read => Ok(0),
                0 => Err(-EPIPE),
                e => Err(-e),
            },
        }
    }

    /// SO_ERROR
    pub(crate) fn take_error(&self) -> i32 {
        self.settle();
        if self.hears() {
            self.sift();
        }
        self.conn.err.swap(0, SeqCst)
    }

    /// Poll bits that need no look at the Windows socket.
    pub(crate) fn known_bits(&self) -> Option<u32> {
        let st = self.conn.get();
        if self.ty != 1 || matches!(st, LISTENING | UP | ANSWERED) {
            return None;
        }
        self.state_bits(self.settle())
    }

    pub(crate) fn state_bits(&self, st: u8) -> Option<u32> {
        let err = self.conn.failed() as u32 * 8;
        match st {
            NEW => Some(4 | 0x10 | err),
            DIALING => Some(0),
            DEAD | REFUSED => Some(1 | 4 | 0x10 | 0x2000 | err),
            _ => None,
        }
    }

    /// Does a pending request at the driver say all about the readiness?
    pub(crate) fn quiet(&self) -> bool {
        !self.conn.rd_shut.load(SeqCst)
            && (self.ty != 1 || !matches!(self.conn.get(), NEW | DEAD | REFUSED))
            && (self.ty == 1 || !self.conn.failed() && !self.has_errors())
            && self.redial().is_none()
    }

    /// struct tcp_info of Winsock; None if there is no connection.
    pub(crate) fn info(&self) -> Option<ws::TCP_INFO_v0> {
        let (v, mut n) = (0u32, 0u32);
        let mut i = ws::TCP_INFO_v0::default();
        // SAFETY: valid socket; the input is the version, the output the struct of version 0.
        let r = unsafe {
            ws::WSAIoctl(
                self.s(),
                ws::SIO_TCP_INFO,
                (&raw const v).cast(),
                4,
                (&raw mut i).cast(),
                size_of_val(&i) as u32,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
        (r == 0).then_some(i)
    }

    /// Linux's TCP_* state.
    pub(crate) fn tcp_state(&self) -> u8 {
        const CLOSE: u8 = 7;
        match self.settle() {
            LISTENING => 10,
            DIALING => 2,
            UP | ANSWERED => match self.info() {
                // TIME_WAIT is not the socket's any more
                Some(i) => *[CLOSE, 10, 2, 3, 1, 4, 5, 8, 11, 9, CLOSE]
                    .get(i.State as usize)
                    .unwrap_or(&1),
                None => 1,
            },
            _ => CLOSE,
        }
    }

    /// TCP_INFO
    pub(crate) fn tcp_info(&self) -> Vec<u8> {
        let mut o = vec![0u8; 104];
        o[0] = self.tcp_state();
        let mut put = |at: usize, v: u32| o[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(8, 1_000_000); // rto before there is a measurement
        put(76, 0x7fff_ffff); // snd_ssthresh: none
        put(80, 10); // snd_cwnd
        put(16, 536);
        if let Some(i) = self.info().filter(|_| self.conn.get() != LISTENING) {
            let mss = i.Mss.max(1);
            put(8, (i.RttUs.saturating_mul(3)).max(200_000)); // rto
            put(12, 40_000); // ato
            put(16, mss);
            put(20, mss);
            put(24, i.BytesInFlight.div_ceil(mss));
            put(60, mss + 40); // pmtu
            put(64, i.RcvWnd);
            put(68, i.RttUs);
            put(72, i.RttUs / 2);
            put(80, (i.Cwnd / mss).max(1));
            put(84, mss); // advmss
            put(88, 3); // reordering
            put(96, i.RcvWnd);
            put(100, i.BytesRetrans.div_ceil(mss));
        }
        o
    }

    /// connect() of a TCP socket to `addr` (Windows side).
    pub(crate) fn dial(&self, f: &OpenFile, addr: Vec<u8>) -> R<()> {
        match self.settle() {
            NEW => {}
            DIALING if f.nonblock() => return Err(EALREADY),
            DIALING => return self.await_answer(EALREADY),
            ANSWERED => {
                self.conn.set(UP);
                return Ok(());
            }
            REFUSED => {
                let e = self.conn.err.load(SeqCst);
                self.renew(0);
                return Err(if e == 0 { ECONNABORTED } else { e });
            }
            _ => return Err(EISCONN),
        }
        self.conn.err.store(0, SeqCst); // of the attempt before
        // SAFETY: valid socket and sockaddr buffer.
        let r = unsafe { ws::connect(self.s(), addr.as_ptr() as _, addr.len() as i32) };
        if r != 0 && last() != WSAEWOULDBLOCK {
            return Err(dial_error(last()));
        }
        *self.conn.dial.lock().unwrap() = Some(Dial {
            pause: Duration::from_millis(50),
            to: addr,
            since: Instant::now(),
            again: None,
        });
        self.conn.set(DIALING);
        self.conn.changed();
        f.waiters.notify();
        if f.nonblock() {
            return Err(EINPROGRESS);
        }
        self.await_answer(EINPROGRESS)
    }

    /// Waits for the end of a connect(); `late` if SO_SNDTIMEO passes before.
    fn await_answer(&self, late: i32) -> R<()> {
        let limit = self.sndtimeo_ms.load(Relaxed);
        let r = self.block(false, crate::events::EPOLLOUT, limit, || {
            match self.settle() {
                DIALING => Err(WSAEWOULDBLOCK),
                REFUSED => {
                    let e = self.conn.err.load(SeqCst);
                    self.renew(0);
                    Err(-if e == 0 { ECONNABORTED } else { e })
                }
                // shutdown() by another thread
                NEW => Err(-self.conn.pending().unwrap_or(ECONNABORTED)),
                ANSWERED => {
                    self.conn.set(UP);
                    Ok(())
                }
                _ => Ok(()),
            }
        });
        match r {
            Err(EAGAIN) => Err(late),
            r => r,
        }
    }

    /// connect() to AF_UNSPEC: back to a socket without a peer.
    pub(crate) fn hang_up(&self, f: &OpenFile) {
        let reset = match self.settle() {
            DIALING => true,
            // not after both sides have closed
            UP | ANSWERED => matches!(self.tcp_state(), 1 | 4 | 5 | 8),
            _ => false,
        };
        self.renew(if reset {
            ECONNRESET
        } else {
            self.conn.err.load(SeqCst)
        });
        self.conn.changed();
        f.waiters.notify();
    }

    /// Back to an unconnected socket with the same options, and the same name if the guest
    /// chose its port (a listener keeps any port, its connections hold it on Linux). The next
    /// call reports `err`.
    pub(crate) fn renew(&self, err: i32) {
        self.renew_at(err, None);
    }

    /// `at`: the address to have instead (another port if that one is taken).
    pub(crate) fn renew_at(&self, err: i32, at: Option<Vec<u8>>) {
        let listener = self.conn.get() == LISTENING;
        let domain = if self.is_v6() { 10 } else { 2 };
        let Ok(new) = Sock::new(domain, self.ty, 0) else {
            return;
        };
        let asked = self.asked_port();
        let named = listener || asked.is_some();
        let name = named.then(|| self.raw_name(false).ok()).flatten();
        let lock = listener.then(|| self.lock_accept());
        // whoever waits in connect() must not take the new handle for an answer
        let dial = self.conn.dial.lock().unwrap();
        if self.ty == 1 {
            self.cork.clear(); // Linux drops what was not sent
        }
        let old = self.h.swap(new.h.swap(ws::INVALID_SOCKET, SeqCst), SeqCst);
        self.base.store(0, SeqCst);
        if crate::unix::last_handle(old as _) {
            abort(old);
        } else {
            // others go on with it: lingering for 0 s would be set on their socket too
            // SAFETY: our handle of it.
            unsafe { ws::closesocket(old) };
        }
        self.replay();
        let side = self.side();
        if let Some(at) = at {
            if self.bind_port(at.clone(), side).is_err() {
                let _ = self.bind_port(with_port(at, 0), side);
            }
        } else if let Some(name) = name {
            if listener || asked != Some(0) {
                // SAFETY: valid socket and sockaddr buffer.
                unsafe { ws::bind(self.s(), name.as_ptr() as _, name.len() as i32) };
            } else {
                let _ = self.bind_port(with_port(name, 0), side);
            }
        }
        drop(lock);
        self.conn.clear(err);
        drop(dial);
    }

    pub(crate) fn shut(&self, f: &OpenFile, how: u64) -> R<()> {
        let c = &self.conn;
        let st = self.settle();
        let r = match st {
            LISTENING if how == 1 => return Ok(()),
            LISTENING => {
                self.renew(0);
                Ok(())
            }
            DIALING => {
                self.renew(ECONNRESET);
                Ok(())
            }
            NEW | DEAD | REFUSED => Err(ENOTCONN),
            _ if self.ty == 1 => match self.tcp_state() {
                7 => Err(ENOTCONN),
                state => {
                    if how != 0 && state == 1 {
                        c.first.store(true, SeqCst);
                    }
                    Ok(())
                }
            },
            _ => Ok(()),
        };
        if how != 0 {
            self.flush()?;
        }
        if !matches!(st, LISTENING | DIALING) {
            if how != 1 {
                // not passed on: Windows would reset the connection when data arrives
                c.rd_shut.store(true, SeqCst);
            }
            if how != 0 && !c.shut_wr.swap(true, SeqCst) && self.ty == 1 && r.is_ok() {
                // SAFETY: valid socket.
                unsafe { ws::shutdown(self.s(), ws::SD_SEND) };
            }
            if st == ANSWERED {
                c.set(UP);
            }
        }
        c.changed();
        f.waiters.notify();
        if how != 1 {
            f.edge(0);
        }
        r
    }

    /// The port that the guest gave to bind().
    fn asked_port(&self) -> Option<u16> {
        self.bound.lock().unwrap().as_ref().map(|a| port_of(a))
    }
}

/// A local name that a closed connection still holds (FIN_WAIT2, TIME_WAIT), or did hold and
/// `old` with it.
struct Left {
    until: Instant,
    reuse: bool,
    /// The connection itself: Windows would keep it longer than TCP_LINGER2 says.
    old: Option<ws::SOCKET>,
}

type Place = ([u8; 16], u16);

/// By address (IPv4 as v4-mapped) and port. Linux refuses bind() to them without SO_REUSEADDR.
/// shortcut: only the connections that this process closed.
static LEFT: Mutex<Option<HashMap<Place, Left>>> = Mutex::new(None);

/// Linux's TCP_TIMEWAIT_LEN and tcp_fin_timeout.
const LEAVE: Duration = Duration::from_secs(60);
/// Connections kept for the sake of TCP_LINGER2.
const MAX_OLD: usize = 64;

fn place(a: &[u8]) -> Option<Place> {
    let mut ip = [0u8; 16];
    if a.len() >= 24 {
        ip.copy_from_slice(&a[8..24]);
    } else if a[4..8] != [0; 4] {
        ip[10..12].fill(0xff);
        ip[12..].copy_from_slice(a.get(4..8)?);
    }
    Some((ip, port_of(a)))
}

fn abort(s: ws::SOCKET) {
    // SAFETY: a socket that only the caller owns; lingering for 0 s resets its peer.
    unsafe {
        ws::setsockopt(s, 0xffff, 0x80, [1u8, 0, 0, 0].as_ptr(), 4);
        ws::closesocket(s);
    }
}

impl Sock {
    /// The last close: resets if SO_LINGER says so, or notes the name of a connection that we close
    /// before the peer does. True: the handle is not to be closed any more.
    pub(crate) fn leave(&self) -> bool {
        // Linux does nothing before the last close: a fork child or the receiver of SCM_RIGHTS
        // may go on with the connection
        if self.ty != 1 || !crate::unix::last_handle(self.s() as _) {
            return false;
        }
        if self.lingers() == Some(0) {
            abort(self.s());
            return true;
        }
        if !matches!(self.conn.get(), UP | ANSWERED) {
            return false;
        }
        let first = match self.conn.shut_wr.load(SeqCst) {
            true => self.conn.first.load(SeqCst),
            false => self.tcp_state() == 1,
        };
        // with unread data the close is a reset
        if !first || self.available() > 0 {
            return false;
        }
        let Some(name) = self.raw_name(false).ok().and_then(|a| place(&a)) else {
            return false;
        };
        let mut left = LEFT.lock().unwrap();
        let left = left.get_or_insert_default();
        if left.len() > 1000 {
            let now = Instant::now();
            left.retain(|_, l| l.old.is_some() || l.until > now);
        }
        // TCP_LINGER2 as set by the guest
        let limit = match self.flag(6, 8) {
            s @ 1.. => Duration::from_secs(s as u64).min(LEAVE),
            _ => LEAVE,
        };
        let keep = limit < LEAVE && left.values().filter(|l| l.old.is_some()).count() < MAX_OLD;
        if keep {
            // SAFETY: valid socket.
            unsafe { ws::shutdown(self.s(), ws::SD_SEND) };
        }
        let before = left.insert(
            name,
            Left {
                until: Instant::now() + limit,
                reuse: self.flag(1, 2) != 0,
                old: keep.then(|| self.s()),
            },
        );
        if let Some(s) = before.and_then(|l| l.old) {
            abort(s);
        }
        keep
    }

    /// Is the name `a` (Windows side) still held by a closed connection?
    pub(crate) fn left_behind(&self, a: &[u8]) -> bool {
        let Some((ip, port)) = place(a).filter(|p| self.ty == 1 && p.1 != 0) else {
            return false;
        };
        let reuse = self.flag(1, 2) != 0;
        let v4 = |ip: &[u8; 16]| ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        let only_v6 = self.is_v6() && self.flag(41, 26) != 0;
        let now = Instant::now();
        let mut held = false;
        if let Some(left) = LEFT.lock().unwrap().as_mut() {
            left.retain(|(lip, lport), l| {
                if l.until <= now {
                    if let Some(s) = l.old.take() {
                        abort(s);
                    }
                    return false;
                }
                let any = |ip: &[u8; 16]| *ip == [0; 16];
                held |= *lport == port
                    && (*lip == ip || any(lip) || any(&ip) && !(only_v6 && v4(lip)))
                    && !(reuse && l.reuse);
                true
            });
        }
        held
    }
}

/// A socket handle that `renew` can replace.
pub(crate) type Handle = AtomicUsize;
