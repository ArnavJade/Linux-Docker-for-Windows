//! Datagram sockets: associations (connect), errors that a peer reported, control messages,
//! multicast interfaces.
use crate::R;
use crate::bridge::{ip_of, port_of, with_ip};
use crate::net::{Sock, last, map_err};
use crate::netlink::Iface;
use crate::tcp::{NEW, UP, WSAEWOULDBLOCK};
use crate::unix::put_cmsg;
use engine_abi::errno::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock as ws;

pub(crate) const WSAECONNRESET: i32 = 10054;
/// A packet's hops ran out on the way: Linux says nothing about it.
pub(crate) const WSAENETRESET: i32 = 10052;
/// Windows' names of the control messages.
const PKTINFO: i32 = 19;
const TTL: i32 = 21;
const RECVTOS: i32 = 40;

#[derive(Default)]
pub struct Dgram {
    /// recvmsg has control messages to give.
    pub(crate) ctl: AtomicBool,
    /// Something was sent that may come back as an error.
    pub(crate) sent: AtomicBool,
    /// SIOCGSTAMP: 0 = nothing was read yet, 1 = something was, else when (ns since 1970).
    stamp: AtomicU64,
    /// The association is gone, and with it the port that nobody had asked for.
    pub(crate) unnamed: AtomicBool,
    /// There is a new Windows socket: whoever waits with poll or epoll has to look again.
    pub(crate) moved: AtomicBool,
    /// IP_RECVERR or IPV6_RECVERR is on, and what it queued (errqueue.rs).
    pub(crate) recverr: AtomicBool,
    pub(crate) errors: crate::errqueue::Queue,
}

impl Dgram {
    pub(crate) fn sending(&self) {
        self.sent.store(true, Relaxed);
        self.unnamed.store(false, Relaxed);
    }

    pub(crate) fn read(&self) {
        // as Linux: the time is kept from the first question on
        let t = if self.stamp.load(Relaxed) > 1 {
            now().as_nanos() as u64
        } else {
            1
        };
        self.stamp.store(t, Relaxed);
    }

    /// When the last datagram was read.
    pub(crate) fn stamp(&self) -> R<u64> {
        match self.stamp.load(Relaxed) {
            0 => return Err(ENOENT),
            1 => self.stamp.store(now().as_nanos() as u64, Relaxed),
            _ => {}
        }
        Ok(self.stamp.load(Relaxed))
    }
}

fn now() -> Duration {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.unwrap_or_default()
}

/// Winsock's error of a datagram socket for `Sock::block`.
pub(crate) fn error(e: i32) -> i32 {
    match e {
        WSAECONNRESET => -ECONNREFUSED,
        WSAENETRESET => WSAEWOULDBLOCK,
        e => e,
    }
}

/// An IPv4 address (Windows or guest sockaddr) that many hosts have.
pub(crate) fn groupish(a: &[u8]) -> bool {
    ip_of(a).is_some_and(|i| i.is_multicast() || i.is_broadcast())
}

impl Sock {
    /// connect() of a datagram socket; `addr` empty = dissolve.
    pub(crate) fn associate(&self, addr: Vec<u8>) -> R<()> {
        let peer = !addr.is_empty();
        let addr = if peer {
            addr
        } else {
            vec![0; if self.is_v6() { 28 } else { 16 }]
        };
        // SAFETY: valid socket and sockaddr buffer.
        if unsafe { ws::connect(self.s(), addr.as_ptr() as _, addr.len() as i32) } != 0 {
            return Err(map_err(last()));
        }
        self.conn.set(if peer { UP } else { NEW });
        // Linux tells of an unreachable port only where there is one peer, or IP_RECVERR
        self.hear_refusals(self.hears());
        let asked = self.bound.lock().unwrap().as_ref().map(|b| port_of(b));
        let gone = !peer && asked.unwrap_or(0) == 0;
        self.dgram.unnamed.store(gone, SeqCst);
        Ok(())
    }

    /// Bridge network: is this socket on Windows' 0.0.0.0, and `to` a container? What it sends
    /// there comes from 127.0.0.1 then, which stands for the host.
    pub(crate) fn on_wildcard(&self, to: &[u8]) -> bool {
        if self.ty != 2
            || crate::bridge::net().is_none()
            || !ip_of(to).is_some_and(crate::bridge::is_container)
        {
            return false;
        }
        let named = || self.raw_name(false).ok().filter(|a| port_of(a) != 0);
        let name = named().or_else(|| {
            // the first datagram would do the same
            let mut any = vec![0; if self.is_v6() { 28 } else { 16 }];
            any[0] = if self.is_v6() { 23 } else { 2 };
            // SAFETY: valid socket and sockaddr buffer.
            unsafe { ws::bind(self.s(), any.as_ptr() as _, any.len() as i32) };
            named()
        });
        let ip = name.as_deref().and_then(ip_of);
        ip.is_some_and(|i| i.is_unspecified())
    }

    /// Takes a new Windows socket with the same port on the container's own address.
    /// shortcut: datagrams that nobody has read yet are lost, as they may be in any network.
    pub(crate) fn leave_wildcard(&self) {
        if let Some(n) = crate::bridge::net() {
            self.move_to(n.host_ip());
            // for getsockname it is still where it was
            let zero = self.zero_name();
            self.bound.lock().unwrap().get_or_insert(zero);
        }
    }

    /// The way back, before a datagram to `to` outside: nothing goes there from our address.
    /// shortcut: a socket that talks to both sides by turns loses the answers that are under way,
    /// where Windows does not take the sender's address with each datagram (`from_own`).
    pub(crate) fn return_to_wildcard(&self, to: &[u8]) {
        let Some(n) = crate::bridge::net().filter(|_| self.ty == 2) else {
            return;
        };
        let any = |a: &[u8]| port_of(a) == 0 && ip_of(a).is_some_and(|i| i.is_unspecified());
        if ip_of(to).is_some_and(|i| !i.is_loopback())
            && self.conn.get() == NEW
            && self.bound.lock().unwrap().as_deref().is_some_and(any)
            && self.raw_name(false).ok().and_then(|a| ip_of(&a)) == Some(n.host_ip())
        {
            self.move_to(Ipv4Addr::UNSPECIFIED);
        }
    }

    fn move_to(&self, ip: Ipv4Addr) {
        if let Ok(name) = self.raw_name(false) {
            self.renew_at(0, Some(crate::bridge::with_ip(name, ip)));
            self.dgram.moved.store(true, SeqCst);
        }
    }

    /// Does this socket get to know that a port was closed?
    pub(crate) fn hears(&self) -> bool {
        self.ty == 2 && (self.conn.get() == UP || self.dgram.recverr.load(Relaxed))
    }

    /// Looks for an error among what there is to read, and keeps it for the next call.
    /// Is there a datagram?
    pub(crate) fn sift(&self) -> bool {
        loop {
            // SAFETY: valid socket, one byte of buffer.
            let n = unsafe { ws::recv(self.s(), &mut 0u8, 1, ws::MSG_PEEK) };
            match if n < 0 { last() } else { 0 } {
                WSAECONNRESET | WSAENETRESET => self.drop_error(),
                WSAEWOULDBLOCK | 10022 => return false,
                _ => {
                    // whoever answers is there
                    self.dgram.sent.store(false, Relaxed);
                    return true;
                }
            }
        }
    }

    /// FIONREAD: the size of the next datagram.
    pub(crate) fn next_size(&self) -> u64 {
        if !self.sift() {
            return 0;
        }
        let mut b = vec![0u8; 1 << 16];
        // SAFETY: valid socket and buffer.
        let n = unsafe { ws::recv(self.s(), b.as_mut_ptr(), b.len() as i32, ws::MSG_PEEK) };
        n.max(0) as u64
    }

    /// After bind() to `a`: groups are sent to by that address's interface, as on Linux.
    pub(crate) fn sends_groups_by(&self, a: &[u8]) {
        let ip = ip_of(a).filter(|i| !i.is_unspecified() && !groupish(a));
        if let (2, false, Some(ip), None) = (self.ty, self.is_v6(), ip, crate::bridge::net())
            && !self.opts.lock().unwrap().contains_key(&(0, 32))
        {
            let _ = self.win_set(0, 9, &ip.octets());
        }
    }

    /// Tells Windows which control messages the guest asked for.
    pub(crate) fn ask_control(&self) {
        let on = |level, name| self.flag(level, name) != 0;
        let info = on(0, 8) || on(0, 20) || on(41, 49) || on(41, 74);
        let (ttl, tos) = (on(0, 12) || on(41, 51), on(0, 13) || on(41, 66));
        let any = on(1, 29) || on(1, 35) || on(6, 36);
        if self.ty != 1 && (info || ttl || tos || self.dgram.ctl.load(Relaxed)) {
            let levels: &[i32] = if self.is_v6() { &[0, 41] } else { &[0] };
            for &level in levels {
                for (name, v) in [(PKTINFO, info), (TTL, ttl), (RECVTOS, tos)] {
                    let _ = self.win_set(level, name, &(v as i32).to_le_bytes());
                }
            }
        }
        let any = any || self.ty != 1 && (info || ttl || tos);
        self.dgram.ctl.store(any, Relaxed);
    }

    /// recvfrom that also gives Windows' control messages; -1 = `last()`.
    pub(crate) fn recv_with(
        &self,
        buf: &mut [u8],
        flags: i32,
        addr: &mut [u8; 128],
        alen: &mut i32,
        ctl: &mut Vec<u8>,
    ) -> i32 {
        let Some(f) = self.recvmsg_fn() else {
            return -1;
        };
        ctl.clear();
        ctl.resize(256, 0);
        let mut b = ws::WSABUF {
            len: buf.len().min(i32::MAX as usize) as u32,
            buf: buf.as_mut_ptr(),
        };
        let mut m = ws::WSAMSG {
            name: addr.as_mut_ptr() as _,
            namelen: 128,
            lpBuffers: &mut b,
            dwBufferCount: 1,
            Control: ws::WSABUF {
                len: ctl.len() as u32,
                buf: ctl.as_mut_ptr(),
            },
            dwFlags: flags as u32,
        };
        let mut n = 0;
        // SAFETY: Winsock's own function; all buffers live through the call.
        let r = unsafe { f(self.s(), &mut m, &mut n, std::ptr::null_mut(), None) };
        *alen = m.namelen;
        ctl.truncate(m.Control.len as usize);
        if r == 0 { n as i32 } else { -1 }
    }

    fn recvmsg_fn(&self) -> ws::LPFN_WSARECVMSG {
        static F: OnceLock<usize> = OnceLock::new();
        let f = *F.get_or_init(|| {
            let id = ws::WSAID_WSARECVMSG;
            let (mut f, mut n) = (0usize, 0);
            // SAFETY: valid socket; the input is a GUID, the output one pointer.
            unsafe {
                ws::WSAIoctl(
                    self.s(),
                    ws::SIO_GET_EXTENSION_FUNCTION_POINTER,
                    (&raw const id).cast(),
                    size_of_val(&id) as u32,
                    (&raw mut f).cast(),
                    size_of_val(&f) as u32,
                    &mut n,
                    std::ptr::null_mut(),
                    None,
                )
            };
            f
        });
        // SAFETY: the pointer to WSARecvMsg that Winsock gave, or 0 = None.
        unsafe { std::mem::transmute::<usize, ws::LPFN_WSARECVMSG>(f) }
    }

    /// The guest's control messages for what recvmsg read: `raw` from Windows, `from` = the
    /// sender as the guest sees it. In `cap` bytes; false if some did not fit.
    pub(crate) fn control(&self, raw: &[u8], from: &[u8], cap: usize) -> (Vec<u8>, bool) {
        let on = |level, name| self.flag(level, name) != 0;
        let (mut out, mut fits) = (Vec::new(), true);
        let mut put = |level: i32, ty: i32, data: &[u8]| {
            fits &= put_cmsg(cap, level, ty, data, &mut out);
        };
        // shortcut: the time it is read at; Winsock does not say when it came
        let now = now();
        for (name, frac) in [(29, now.subsec_micros()), (35, now.subsec_nanos())] {
            if on(1, name) {
                let t = [now.as_secs(), frac as u64].map(u64::to_le_bytes);
                put(1, name as i32, &t.concat());
            }
        }
        if self.ty == 1 {
            if on(6, 36) {
                let n = match self.available() as i32 {
                    0 => (self.tcp_state() == 8) as i32, // the peer's end counts as one
                    n => n,
                };
                put(6, 36, &n.to_le_bytes());
            }
            return (out, fits);
        }
        let got = |level, ty| {
            messages(raw)
                .find(|m| (m.0, m.1) == (level, ty))
                .map(|m| m.2)
        };
        let port = || self.name(false).map_or([0; 2], |n| [n[2], n[3]]);
        // IN_PKTINFO {address, interface}, IN6_PKTINFO likewise
        let to4 = got(0, PKTINFO).filter(|i| i.len() >= 8).map(|i| {
            let mut a = vec![0u8; 16];
            a[0] = 2;
            a[4..8].copy_from_slice(&i[..4]);
            let own = ip_of(from) == Some(Ipv4Addr::LOCALHOST);
            crate::bridge::local(a, own, true)
        });
        let to6 = got(41, PKTINFO).filter(|i| i.len() >= 20);
        if let Some(to) = to4.as_deref().and_then(ip_of) {
            let (index, addr) = reached(to, ip_of(from));
            if on(41, 49) {
                let mut six = vec![0u8; 28];
                six[0] = 10;
                let six = with_ip(six, to);
                put(41, 50, &[&six[8..24], &index.to_le_bytes()].concat());
            }
            if on(0, 8) {
                let info = [index.to_le_bytes(), addr.octets(), to.octets()].concat();
                put(0, 8, &info);
            }
        } else if let Some(i) = to6.filter(|_| on(41, 49)) {
            let ip = <[u8; 16]>::try_from(&i[..16]).unwrap();
            // shortcut: a group's datagram counts as from the first network interface
            let first = || interfaces().get(1).map_or(1, |i| i.index as i32);
            let index = index_of(IpAddr::V6(ip.into())).unwrap_or_else(first);
            put(41, 50, &[&ip[..], &index.to_le_bytes()].concat());
        }
        for (level, name, win, ty) in [
            (0, 12, 4, 2),
            (0, 13, 3, 1),
            (41, 51, TTL, 52),
            (41, 66, 39, 67),
        ] {
            if let Some(v) = got(level as i32, win).filter(|_| on(level, name)) {
                // IP_TOS is a single byte
                let n = if ty == 1 { 1 } else { v.len().min(4) };
                put(level as i32, ty, &v[..n]);
            }
        }
        if let Some(mut a) = to4.filter(|_| on(0, 20)) {
            a[2..4].copy_from_slice(&port());
            put(0, 20, &a);
        }
        if let Some(i) = to6.filter(|_| on(41, 74)) {
            let mut a = vec![0u8; 28];
            a[0] = 10;
            a[2..4].copy_from_slice(&port());
            a[8..24].copy_from_slice(&i[..16]);
            put(41, 74, &a);
        }
        (out, fits)
    }

    /// Control messages of a sendmsg, for Windows.
    pub(crate) fn control_in(&self, ctl: &[u8]) -> R<Vec<u8>> {
        let mut out = Vec::new();
        if self.ty != 2 {
            return Ok(out);
        }
        let mut at = 0;
        while ctl.len() >= at + 16 {
            let word = |i: usize| i32::from_le_bytes(ctl[at + i..at + i + 4].try_into().unwrap());
            let len = u64::from_le_bytes(ctl[at..at + 8].try_into().unwrap()) as usize;
            if len < 16 || len > ctl.len() - at {
                return Err(EINVAL);
            }
            let (level, ty, d) = (word(8), word(12), &ctl[at + 16..at + len]);
            let int = || R::Ok(i32::from_le_bytes(d.try_into().map_err(|_| EINVAL)?));
            let mut put = |level, ty, d: &[u8]| {
                put_cmsg(usize::MAX, level, ty, d, &mut out);
            };
            match (level, ty) {
                // shortcut: IPv4 messages do nothing on an IPv6 socket (also to mapped addresses)
                (0, _) if self.is_v6() => {}
                (0, 2) => match int()? {
                    v @ 1..=255 => put(0, TTL, &v.to_le_bytes()),
                    _ => return Err(EINVAL),
                },
                (0, 1) => match if d.len() == 1 { d[0] as i32 } else { int()? } {
                    v @ 0..=255 => put(0, 3, &v.to_le_bytes()),
                    _ => return Err(EINVAL),
                },
                (41, 52 | 67) if self.is_v6() => match int()? {
                    -1 => {}
                    v @ 0..=255 => put(41, if ty == 52 { TTL } else { 39 }, &v.to_le_bytes()),
                    _ => return Err(EINVAL),
                },
                (0, 8) if d.len() != 12 => return Err(EINVAL),
                (41, 50) if self.is_v6() && d.len() < 20 => return Err(EINVAL),
                // the container has one address, which the socket is bound to
                (0, 8) | (41, 50) if crate::bridge::net().is_some() => {}
                (41, _) if !self.is_v6() => {}
                (0, 8) => {
                    let ip = <[u8; 4]>::try_from(&d[4..8]).unwrap().into();
                    let index = i32::from_le_bytes(d[..4].try_into().unwrap());
                    let ip = by_index(index, ip).ok_or(ENODEV)?;
                    // loopback has the same number on both sides; the others go by address
                    let index = ip.is_loopback() as u32;
                    put(0, PKTINFO, &[ip.octets(), index.to_le_bytes()].concat());
                }
                (41, 50) => {
                    let lo = u128::from_be_bytes(d[..16].try_into().unwrap()) == 1;
                    let mut d = d[..20].to_vec();
                    d[16..].copy_from_slice(&(lo as u32).to_le_bytes());
                    put(41, PKTINFO, &d);
                }
                (1, _) => {} // marks, credentials
                (0, _) => return Err(EINVAL),
                (41, _) => return Err(EINVAL),
                _ => {}
            }
            at += (len + 7) & !7;
        }
        Ok(out)
    }

    /// sendto with control messages; -1 = `last()`.
    pub(crate) fn send_with(&self, buf: &[u8], to: Option<&[u8]>, ctl: &[u8]) -> i32 {
        let mut b = ws::WSABUF {
            len: buf.len().min(i32::MAX as usize) as u32,
            buf: buf.as_ptr() as *mut u8,
        };
        let m = ws::WSAMSG {
            name: to.map_or(std::ptr::null_mut(), |t| t.as_ptr() as _),
            namelen: to.map_or(0, |t| t.len() as i32),
            lpBuffers: &mut b,
            dwBufferCount: 1,
            Control: ws::WSABUF {
                len: ctl.len() as u32,
                buf: ctl.as_ptr() as *mut u8,
            },
            dwFlags: 0,
        };
        let mut n = 0;
        // SAFETY: valid socket; all buffers live through the call, which only reads them.
        match unsafe { ws::WSASendMsg(self.s(), &m, 0, &mut n, std::ptr::null_mut(), None) } {
            0 => n as i32,
            _ => -1,
        }
    }
}

/// WINLINUX_NO_PKTINFO, for the tests: as if Windows refused.
pub(crate) fn refuses_own() -> bool {
    static REFUSES: OnceLock<bool> = OnceLock::new();
    *REFUSES.get_or_init(|| std::env::var_os("WINLINUX_NO_PKTINFO").is_some())
}

/// The control message (IN_PKTINFO) that sends a datagram from the container's own address.
/// Windows may refuse every 127.x but 127.0.0.1 here (WSAEINVAL, or WSAEADDRNOTAVAIL with an
/// interface): a fresh machine did, and took them all 90 s later. Why is not known. A socket
/// bound to the address could send all the time (F185).
pub(crate) fn from_own() -> Option<Vec<u8>> {
    let ip = crate::bridge::net()?.host_ip();
    let mut out = Vec::new();
    let info = [ip.octets(), [0; 4]].concat();
    put_cmsg(usize::MAX, 0, PKTINFO, &info, &mut out);
    Some(out)
}

/// (level, type, data) of each control message; Windows lays them out as Linux does.
fn messages(b: &[u8]) -> impl Iterator<Item = (i32, i32, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let h = b.get(at..at + 16)?;
        let len = u64::from_le_bytes(h[..8].try_into().unwrap()) as usize;
        let int = |i: usize| i32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        let data = b.get(at + 16..at.checked_add(len)?)?;
        at += (len + 7) & !7;
        Some((int(8), int(12), data))
    })
}

/// The interfaces, at most 2 s old: datagrams ask each time.
fn interfaces() -> Arc<Vec<Iface>> {
    type Seen = Option<(Instant, Arc<Vec<Iface>>)>;
    static SEEN: Mutex<Seen> = Mutex::new(None);
    let mut seen = SEEN.lock().unwrap();
    match &*seen {
        Some((at, l)) if at.elapsed() < Duration::from_secs(2) => l.clone(),
        _ => {
            let l = Arc::new(crate::netlink::ifaces());
            *seen = Some((Instant::now(), l.clone()));
            l
        }
    }
}

fn index_of(ip: IpAddr) -> Option<i32> {
    if ip.is_loopback() {
        return Some(1);
    }
    let l = interfaces();
    let i = l.iter().find(|i| i.addrs.iter().any(|a| a.0 == ip))?;
    Some(i.index as i32)
}

/// Its first IPv4 address.
fn address(i: &Iface) -> Option<Ipv4Addr> {
    i.addrs.iter().find_map(|a| match a.0 {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    })
}

/// Interface and local address by which a datagram to `to` came. A group's comes by the one
/// that shares a network with the sender.
fn reached(to: Ipv4Addr, from: Option<Ipv4Addr>) -> (i32, Ipv4Addr) {
    if let Some(i) = index_of(IpAddr::V4(to)) {
        return (i, to);
    }
    let from = from.unwrap_or(Ipv4Addr::LOCALHOST);
    let near = |a: &(IpAddr, u8)| match a.0 {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - a.1.min(32) as u32).unwrap_or(0);
            (u32::from(ip) ^ u32::from(from)) & mask == 0
        }
        _ => false,
    };
    let l = interfaces();
    let i = l.iter().find(|i| i.addrs.iter().any(near)).or(l.get(1));
    i.and_then(|i| Some((i.index as i32, address(i)?)))
        .unwrap_or((1, Ipv4Addr::LOCALHOST))
}

/// The address of interface `index`; `ip` if that is 0.
fn by_index(index: i32, ip: Ipv4Addr) -> Option<Ipv4Addr> {
    match index {
        0 => Some(ip),
        1 => Some(if ip.is_unspecified() {
            Ipv4Addr::LOCALHOST
        } else {
            ip
        }),
        n => {
            let l = interfaces();
            let i = l.iter().find(|i| i.index as i32 == n)?;
            if ip.is_unspecified() {
                address(i)
            } else {
                Some(ip)
            }
        }
    }
}

/// The interface that an ip_mreqn's address and index name, by its address and index: 0.0.0.0
/// and 0 if they leave it open, None if there is none.
pub(crate) fn interface(ip: Ipv4Addr, index: i32) -> Option<(Ipv4Addr, i32)> {
    if index != 0 {
        return Some((by_index(index, Ipv4Addr::UNSPECIFIED)?, index));
    }
    if ip.is_unspecified() {
        return Some((ip, 0));
    }
    Some((ip, index_of(IpAddr::V4(ip))?))
}
