//! IP_RECVERR: the error queue of a datagram socket, which recvmsg(MSG_ERRQUEUE) reads. Winsock
//! says WSAECONNRESET when a port was closed, at most for which address, so what was sent there
//! is remembered here. And the same news for raw ICMP sockets (icmp.rs), as traceroute reads it.
//! shortcut: only "port unreachable", not what a router says (hops ran out, no way), as Winsock
//! does not tell which one it was. A forked child begins with an empty queue. If one of several
//! datagrams to an address is refused, it counts as the oldest that nobody has answered.
use crate::bridge::{ip_of, port_of};
use crate::net::{Sock, from_win, is_loopback, last};
use crate::unix::put_cmsg;
use engine_abi::errno::*;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use windows_sys::Win32::Networking::WinSock as ws;

const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
const MSG_ERRQUEUE: i32 = 0x2000;
/// What an ICMP message of 576 bytes holds of the datagram.
const QUOTE: usize = 520;
/// Unanswered datagrams, addresses and errors that are remembered.
const MOST: usize = 64;

/// This process has had a raw ICMP socket.
static RAW: AtomicBool = AtomicBool::new(false);

/// Address and port of a Windows sockaddr.
type Key = (Vec<u8>, [u8; 2]);

fn key(a: &[u8]) -> Option<Key> {
    let port = [*a.get(2)?, *a.get(3)?];
    let ip = match ip_of(a) {
        // ::1 is not 127.0.0.1
        Some(ip) if a[0] == 2 || a[18] == 0xff => ip.octets().to_vec(),
        _ => a.get(8..24)?.to_vec(),
    };
    (port != [0; 2]).then_some((ip, port))
}

#[derive(Default)]
struct Inner {
    /// The guest's names of the addresses that it sent to last, and of its peer.
    names: VecDeque<(Key, Vec<u8>)>,
    peer: Option<(Key, Vec<u8>)>,
    sent: VecDeque<(Key, Failure)>,
    errors: VecDeque<Failure>,
}

#[derive(Default)]
pub struct Queue(Mutex<Inner>);

/// A datagram that nobody took: the guest's name of where it went, and its first bytes.
pub(crate) struct Failure {
    pub(crate) name: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

fn push<T>(q: &mut VecDeque<T>, v: T) {
    if q.len() >= MOST {
        q.pop_front();
    }
    q.push_back(v);
}

impl Sock {
    /// SIO_UDP_CONNRESET: do we want to hear that a port was closed? Windows says it by default.
    pub(crate) fn hear_refusals(&self, on: bool) {
        let (on, mut n) = (on as u32, 0);
        // SAFETY: valid socket; 4-byte input buffer, no output.
        unsafe {
            ws::WSAIoctl(
                self.s(),
                SIO_UDP_CONNRESET,
                (&raw const on).cast(),
                4,
                std::ptr::null_mut(),
                0,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
    }

    /// Has the guest asked for the errors of IPv4, or of IPv6?
    fn asks_errors(&self, v6: bool) -> bool {
        self.flag(if v6 { 41 } else { 0 }, if v6 { 25 } else { 11 }) != 0
    }

    /// After a change of IP_RECVERR or IPV6_RECVERR, and for a new Windows socket or process.
    pub(crate) fn queue_errors(&self) {
        if self.ty == 3 && self.is_echo() {
            RAW.store(true, Relaxed);
        }
        if self.ty != 2 || self.is_echo() {
            return;
        }
        let on = self.asks_errors(false) || self.is_v6() && self.asks_errors(true);
        if self.dgram.recverr.swap(on, Relaxed) || on {
            self.hear_refusals(on || self.conn.get() == crate::tcp::UP);
        }
        if !on {
            let mut q = self.dgram.errors.0.lock().unwrap();
            q.sent.clear();
            q.errors.clear();
        }
    }

    /// What the guest calls the address `win`, which it connects or sends to.
    pub(crate) fn note_name(&self, win: &[u8], guest: Vec<u8>, connect: bool) {
        let Some(k) = key(win).filter(|_| self.ty == 2) else {
            return;
        };
        let mut q = self.dgram.errors.0.lock().unwrap();
        if connect {
            q.peer = Some((k, guest));
        } else if self.dgram.recverr.load(Relaxed) || RAW.load(Relaxed) {
            q.names.retain(|n| n.0 != k);
            push(&mut q.names, (k, guest));
        }
    }

    /// Before `data` is sent to `to` (Windows side; None = the peer).
    pub(crate) fn remember(&self, to: Option<&[u8]>, data: &[u8]) {
        if !self.dgram.recverr.load(Relaxed) {
            return;
        }
        let mut q = self.dgram.errors.0.lock().unwrap();
        let known = match to.map(key) {
            None => q.peer.clone(),
            Some(k) => q.names.iter().find(|n| Some(&n.0) == k.as_ref()).cloned(),
        };
        if let Some((k, name)) = known {
            let data = data[..data.len().min(QUOTE)].to_vec();
            push(&mut q.sent, (k, Failure { name, data }));
        }
    }

    /// The last one was not sent.
    pub(crate) fn forget(&self) {
        self.dgram.errors.0.lock().unwrap().sent.pop_back();
    }

    /// Whoever sent us a datagram has a socket.
    pub(crate) fn answered(&self, from: &[u8]) {
        if self.dgram.recverr.load(Relaxed)
            && let Some(k) = key(from)
        {
            let mut q = self.dgram.errors.0.lock().unwrap();
            q.sent.retain(|s| s.0 != k);
        }
    }

    /// Winsock said WSAECONNRESET, and named `from` (may be nothing): the next call reports it.
    pub(crate) fn refused(&self, from: &[u8]) {
        let connected = self.conn.get() == crate::tcp::UP;
        if self.dgram.recverr.load(Relaxed) {
            let mut q = self.dgram.errors.0.lock().unwrap();
            let k = key(from);
            let at = q.sent.iter().position(|s| Some(&s.0) == k.as_ref());
            let f = q.sent.remove(at.unwrap_or(0)).map(|s| s.1);
            // an IPv4 address in an IPv6 socket is a matter of IP_RECVERR
            let v6 = |f: &Failure| f.name[0] != 2 && f.name[18..20] != [0xff, 0xff];
            match f.filter(|f| self.asks_errors(v6(f))) {
                Some(f) => push(&mut q.errors, f),
                None if !connected => return,
                None => {}
            }
        } else if !connected {
            return;
        }
        self.conn.fail(ECONNREFUSED);
    }

    /// Takes an error that a look (MSG_PEEK) found, which leaves it there. If another thread was
    /// faster, this may drop a datagram, as any network may.
    pub(crate) fn drop_error(&self) {
        let (mut a, mut n) = ([0u8; 128], 128);
        // SAFETY: valid socket, one byte of buffer and a sockaddr of 128.
        let r = unsafe { ws::recvfrom(self.s(), &mut 0u8, 1, 0, a.as_mut_ptr().cast(), &mut n) };
        if r < 0 && last() == crate::udp::WSAECONNRESET {
            self.refused(&a);
        }
    }

    /// Poll says ERR as long as the queue has something.
    pub(crate) fn has_errors(&self) -> bool {
        let q = &self.dgram.errors.0;
        self.dgram.recverr.load(Relaxed) && !q.lock().unwrap().errors.is_empty()
    }

    /// recvmsg(MSG_ERRQUEUE)
    pub(crate) fn take_failure(&self) -> Option<Failure> {
        if !self.dgram.recverr.load(Relaxed) {
            return None;
        }
        self.sift();
        let mut q = self.dgram.errors.0.lock().unwrap();
        let f = q.errors.pop_front()?;
        // the next call reports the error that is the first now, or none
        match q.errors.is_empty() {
            true => _ = self.conn.pending(),
            false => self.conn.fail(ECONNREFUSED),
        }
        Some(f)
    }

    /// The control messages for `f` in `cap` bytes: those of the ICMP message, and a
    /// sock_extended_err with the address of who sent it. False if some did not fit.
    pub(crate) fn failure_control(&self, f: &Failure, cap: usize) -> (Vec<u8>, bool) {
        let v6 = f.name[0] != 2;
        let mapped = v6 && f.name[18..20] == [0xff, 0xff];
        // its TTL and TOS as Windows would name them
        let mut raw = Vec::new();
        let names = if v6 && !mapped {
            [(41, 21, 64), (41, 39, 0)]
        } else {
            [(0, 4, 64), (0, 3, 0xc0)]
        };
        for (level, ty, v) in names {
            put_cmsg(usize::MAX, level, ty, &i32::to_le_bytes(v), &mut raw);
        }
        let (mut out, fits) = self.control(&raw, &f.name, cap);
        // origin, type and code: ICMP 3/3 or ICMPv6 1/4
        let what = if v6 && !mapped {
            [3, 1, 4, 0]
        } else {
            [2, 3, 3, 0]
        };
        let mut e = [&(ECONNREFUSED as u32).to_le_bytes()[..], &what, &[0; 8]].concat();
        let at = e.len();
        e.extend_from_slice(&f.name);
        e[at + 2..at + 4].fill(0); // no port
        let (level, ty) = if v6 { (41, 25) } else { (0, 11) };
        let fits = put_cmsg(cap, level, ty, &e, &mut out) && fits;
        (out, fits)
    }

    /// After a datagram to `to` (Windows side; None = the peer): if nobody has that port on this
    /// machine, the raw ICMP sockets of this process hear of it.
    pub(crate) fn tell_raw(&self, to: Option<&[u8]>, data: &[u8]) {
        if !RAW.load(Relaxed) {
            return;
        }
        let peer = || self.raw_name(true).ok();
        let Some(to) = to.map(<[u8]>::to_vec).or_else(peer) else {
            return;
        };
        if !is_loopback(&to) || crate::procfs::has_datagrams(&to) {
            return;
        }
        let guest = {
            let q = self.dgram.errors.0.lock().unwrap();
            let k = key(&to);
            let n = q.names.iter().chain(&q.peer);
            let n = n.rev().find(|n| Some(&n.0) == k.as_ref());
            n.map_or_else(|| from_win(to), |n| n.1.clone())
        };
        let (Some(ip), Ok(me)) = (ip_of(&guest), self.name(false)) else {
            return;
        };
        let own = ip_of(&me).filter(|i| !i.is_unspecified()).unwrap_or(ip);
        let packet = unreachable((own, port_of(&me)), (ip, port_of(&guest)), data);
        let Some(p) = crate::inotify::process() else {
            return;
        };
        let files: Vec<_> = {
            let t = p.fds.lock().unwrap();
            t.fds.iter().flatten().map(|e| e.file.clone()).collect()
        };
        for f in files {
            if let crate::vfs::FileKind::Socket(s) = &f.kind
                && s.ty == 3
                && s.is_echo()
            {
                s.deliver(&packet);
            }
        }
    }
}

/// The IPv4 packet in which `to` says that nobody has that UDP port; `data` came from `from`.
fn unreachable(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    use crate::icmp::sum;
    let head = |tos: u8, proto: u8, len: usize, a: Ipv4Addr, b: Ipv4Addr| {
        let mut h = vec![0x45, tos, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h[2..4].copy_from_slice(&(20 + len as u16).to_be_bytes());
        h.extend(a.octets());
        h.extend(b.octets());
        let s = sum(&h);
        h[10..12].copy_from_slice(&s);
        h
    };
    let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend(head(0, 17, 8 + data.len(), from.0, to.0));
    for v in [from.1, to.1, 8 + data.len() as u16, 0] {
        icmp.extend(v.to_be_bytes());
    }
    icmp.extend(&data[..data.len().min(QUOTE)]);
    let s = sum(&icmp);
    icmp[2..4].copy_from_slice(&s);
    [head(0xc0, 1, icmp.len(), to.0, from.0), icmp].concat()
}

/// msg_flags of a message from the error queue.
pub(crate) fn flags(full: usize, room: usize, fits: bool) -> i32 {
    let cut = if full > room { 0x20 } else { 0 };
    let ctrunc = if fits {
        0
    } else {
        crate::unix::MSG_CTRUNC as i32
    };
    MSG_ERRQUEUE | cut | ctrunc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::to_win;

    fn at(port: u16) -> Vec<u8> {
        let mut a = vec![2, 0, 0, 0, 127, 0, 0, 1];
        a[2..4].copy_from_slice(&port.to_be_bytes());
        a.resize(16, 0);
        a
    }

    #[test]
    fn a_refused_datagram_is_queued() {
        let s = Sock::new(2, 2, 0).unwrap();
        let send = |port, data: &[u8]| {
            s.note_name(&at(port), at(port), false);
            s.remember(Some(&to_win(at(port)).unwrap()), data);
        };
        // nobody asked
        send(7, b"no");
        s.refused(&at(7));
        assert!(s.take_failure().is_none() && s.conn.pending().is_none());

        s.setopt(0, 11, &1i32.to_le_bytes()).unwrap();
        for (port, data) in [(7, b"a"), (8, b"b"), (7, b"c"), (9, b"d")] {
            send(port, data);
        }
        s.answered(&at(9));
        s.refused(&at(8));
        s.refused(&[0; 16]); // no address: the oldest
        s.refused(&at(7));
        assert_eq!(s.poll_now(1), 8);
        assert_eq!(s.recv(&mut [0; 9], 0, true, None), Err(ECONNREFUSED));
        assert_eq!(s.recv(&mut [0; 9], 0, true, None), Err(EAGAIN));
        let mut got = Vec::new();
        while let Some(f) = s.take_failure() {
            got.push((port_of(&f.name), f.data.clone()));
            // the next one is reported again
            assert_eq!(s.conn.pending().is_some(), got.len() < 3);
        }
        let want = [(8, b"b"), (7, b"a"), (7, b"c")].map(|(p, d)| (p, d.to_vec()));
        assert_eq!((got, s.poll_now(1)), (want.to_vec(), 0));

        let f = Failure {
            name: at(8),
            data: vec![0; 9],
        };
        let (c, fits) = s.failure_control(&f, 100);
        let mut e = vec![48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0];
        e.extend([111, 0, 0, 0, 2, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        e.extend([2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!((c, fits), (e, true));
        assert_eq!((flags(9, 9, true), flags(9, 8, false)), (0x2000, 0x2028));
    }

    #[test]
    fn a_connected_socket_hears_too() {
        let (s, dead) = (Sock::new(2, 2, 0).unwrap(), Sock::new(2, 2, 0).unwrap());
        // SAFETY: valid socket and sockaddr.
        unsafe { ws::bind(dead.s(), at(0).as_ptr().cast(), 16) };
        let to = dead.name(false).unwrap();
        drop(dead);
        s.setopt(0, 11, &1i32.to_le_bytes()).unwrap();
        s.note_name(&to, to.clone(), true);
        s.associate(to.clone()).unwrap();
        s.send(b"hello", 0, false, None).unwrap();
        let heard = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            s.recv(&mut [0; 9], 0, true, None) == Err(ECONNREFUSED)
        });
        assert!(heard);
        let f = s.take_failure().unwrap();
        assert_eq!((f.name, &f.data[..]), (to, &b"hello"[..]));
    }

    #[test]
    fn the_news_for_traceroute() {
        let ip = Ipv4Addr::new(172, 17, 0, 2);
        let p = unreachable((ip, 1000), (ip, 33435), b"xy");
        let sum = crate::icmp::sum;
        assert_eq!(
            (sum(&p[..20]), sum(&p[20..]), sum(&p[28..48])),
            ([0; 2], [0; 2], [0; 2])
        );
        assert_eq!((p.len(), p[3], p[20], p[21], p[37]), (58, 58, 3, 3, 17));
        assert_eq!(p[48..54], [3, 232, 130, 155, 0, 10]);
    }
}
