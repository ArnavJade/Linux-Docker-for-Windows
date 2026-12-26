//! getsockopt / setsockopt of AF_INET(6) sockets with Linux's defaults and errors. What Winsock
//! also has is passed on to it, the rest is remembered and read back.
//! shortcut: an option is only remembered where Winsock has no equal (SO_REUSEADDR alone,
//! SO_BINDTODEVICE, ...); add behaviour when a program needs it.
//! A forked child gets a copy, later changes are not shared.
use crate::R;
use crate::net::Sock;
use engine_abi::errno::*;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::Relaxed;
use windows_sys::Win32::Networking::WinSock as ws;

pub(crate) const SOL_SOCKET: u32 = 1;
const IP: u32 = 0;
const TCP: u32 = 6;
const UDP: u32 = 17;
const IPV6: u32 = 41;
/// Pseudo levels of the map: joined multicast groups, and the two timeouts of a fork copy.
const GROUP: u32 = u32::MAX;
const TIMES: u32 = u32::MAX - 1;
/// The connection's state (tcp.rs) in a fork copy.
const STATE: u32 = u32::MAX - 2;
/// The inode number, which stays with the socket in fork and SCM_RIGHTS (Dovecot compares it).
const INO: u32 = u32::MAX - 3;
/// An ICMP socket (icmp.rs), and the address that it is connected to.
pub(crate) const ECHO: u32 = u32::MAX - 4;
/// The name that keeps the port open to others (`Sock::share`): whoever holds the socket holds it.
const SHARE: u32 = u32::MAX - 5;
const ANY: (Ipv4Addr, i32) = (Ipv4Addr::UNSPECIFIED, 0);
const WMEM_MAX: u32 = 212_992;

/// A timeout of a negative tv_sec: do not block.
pub(crate) const NOWAIT: u64 = u64::MAX;

/// The timeval of SO_RCVTIMEO / SO_SNDTIMEO as Linux's sock_set_timeout reads it:
/// microseconds, 0 = wait for ever, or NOWAIT.
pub(crate) fn timeout(val: &[u8]) -> R<u64> {
    let t: &[u8; 16] = val.get(..16).ok_or(EINVAL)?.try_into().unwrap();
    let sec = i64::from_le_bytes(t[..8].try_into().unwrap());
    let usec = i64::from_le_bytes(t[8..].try_into().unwrap());
    if !(0..1_000_000).contains(&usec) {
        return Err(EDOM);
    }
    Ok(match u64::try_from(sec) {
        Ok(s) => s
            .saturating_mul(1_000_000)
            .saturating_add(usec as u64)
            .min(NOWAIT - 1),
        Err(_) => NOWAIT,
    })
}

pub(crate) fn new_ino() -> u64 {
    engine_cpu::section::new_id() >> 24 | 1
}

pub type Opts = BTreeMap<(u32, u32), Vec<u8>>;

/// Options that read back as 0 or 1.
fn boolean(level: u32, name: u32) -> bool {
    match level {
        SOL_SOCKET => matches!(name, 2 | 5 | 6 | 9 | 10 | 11 | 15 | 16 | 29 | 34 | 35),
        TCP => matches!(name, 1 | 3),
        IP => matches!(name, 3 | 6 | 8 | 11 | 12 | 13 | 20),
        IPV6 => matches!(name, 25 | 26 | 49 | 51 | 66 | 74),
        _ => false,
    }
}

impl Sock {
    /// Does this socket have `level` at all, and `name` in it?
    fn knows(&self, level: u32, name: u32) -> bool {
        match level {
            SOL_SOCKET => (1..80).contains(&name),
            IP => (1..53).contains(&name),
            TCP => self.ty == 1 && (1..44).contains(&name),
            UDP => self.ty == 2 && name == 1,
            // IPV6_ADDRFORM (1) is not to be had: Winsock cannot turn a socket into IPv4
            IPV6 => self.is_v6() && (2..81).contains(&name),
            58 | 255 => self.ty == 3, // ICMPV6_FILTER and friends
            _ => false,
        }
    }

    /// The Winsock (level, name) that does the same.
    fn winsock(level: u32, name: u32) -> Option<(i32, i32)> {
        Some(match (level, name) {
            (SOL_SOCKET, 5) => (0xffff, 0x10),   // SO_DONTROUTE
            (SOL_SOCKET, 6) => (0xffff, 0x20),   // SO_BROADCAST
            (SOL_SOCKET, 7) => (0xffff, 0x1001), // SO_SNDBUF
            (SOL_SOCKET, 8) => (0xffff, 0x1002), // SO_RCVBUF
            (SOL_SOCKET, 9) => (0xffff, 8),      // SO_KEEPALIVE
            (SOL_SOCKET, 10) => (0xffff, 0x100), // SO_OOBINLINE
            (IP, 1) => (0, 3),                   // IP_TOS
            (IP, 2) => (0, 4),                   // IP_TTL
            (IP, 33) => (0, 10),                 // IP_MULTICAST_TTL
            (IP, 34) => (0, 11),                 // IP_MULTICAST_LOOP
            (TCP, 1) => (6, 1),                  // TCP_NODELAY
            (TCP, 4) => (6, 3),                  // TCP_KEEPIDLE -> TCP_KEEPALIVE
            (TCP, 5) => (6, 17),                 // TCP_KEEPINTVL
            (TCP, 6) => (6, 16),                 // TCP_KEEPCNT
            (IPV6, 18) => (41, 10),              // IPV6_MULTICAST_HOPS
            (IPV6, 19) => (41, 11),              // IPV6_MULTICAST_LOOP
            (IPV6, 26) => (41, 27),              // IPV6_V6ONLY
            (IPV6, 67) => (41, 39),              // IPV6_TCLASS
            _ => return None,
        })
    }

    pub(crate) fn win_set(&self, level: i32, name: i32, val: &[u8]) -> R<()> {
        // SAFETY: valid socket; `val` is that long.
        let r = unsafe { ws::setsockopt(self.s(), level, name, val.as_ptr(), val.len() as i32) };
        if r != 0 {
            return Err(crate::net::map_err(crate::net::last()));
        }
        Ok(())
    }

    pub(crate) fn win_get(&self, level: i32, name: i32) -> R<i32> {
        let mut v = 0i32;
        let mut len = 4i32;
        // SAFETY: valid socket, 4-byte buffer.
        if unsafe { ws::getsockopt(self.s(), level, name, &mut v as *mut i32 as _, &mut len) } != 0
        {
            return Err(crate::net::map_err(crate::net::last()));
        }
        Ok(v)
    }

    /// A stored int option; 0 if never set.
    pub(crate) fn flag(&self, level: u32, name: u32) -> i32 {
        self.opts
            .lock()
            .unwrap()
            .get(&(level, name))
            .map_or(0, |v| i32::from_le_bytes(v[..4].try_into().unwrap()))
    }

    /// SO_SNDBUF
    pub(crate) fn send_room(&self) -> usize {
        match self.flag(SOL_SOCKET, 7) {
            0 => self.unset(SOL_SOCKET, 7) as usize,
            n => n as usize,
        }
    }

    /// SO_LINGER in seconds, if it is on.
    pub(crate) fn lingers(&self) -> Option<i32> {
        let o = self.opts.lock().unwrap();
        let v = o.get(&(SOL_SOCKET, 13))?;
        (v[..4] != [0; 4]).then(|| i32::from_le_bytes(v[4..8].try_into().unwrap()))
    }

    fn keep(&self, level: u32, name: u32, v: &[u8]) {
        self.opts.lock().unwrap().insert((level, name), v.to_vec());
    }

    /// Join or leave the group `addr` on the interface with that address and index (IPv4;
    /// 0 = any); EADDRINUSE and EADDRNOTAVAIL as Linux.
    fn membership(&self, join: bool, addr: &[u8], by: (Ipv4Addr, i32)) -> R<()> {
        let multicast = match addr.len() {
            4 => addr[0] & 0xf0 == 0xe0,
            _ => addr[0] == 0xff,
        };
        if !multicast {
            return Err(EINVAL);
        }
        let index = by.1.to_le_bytes();
        let all = addr.iter().chain(&index);
        let h = all.fold(0u32, |h, &b| h.rotate_left(5) ^ b as u32);
        let mut o = self.opts.lock().unwrap();
        if join == o.contains_key(&(GROUP, h)) {
            return Err(if join { EADDRINUSE } else { EADDRNOTAVAIL });
        }
        // shortcut: in a bridge network nothing is joined (the host's interfaces are not the
        // container's), so no multicast arrives; TCP sockets only remember, as on Linux.
        if self.ty == 2 && crate::bridge::net().is_none() {
            let mut req = addr.to_vec();
            req.extend_from_slice(&by.0.octets());
            let (level, name) = match addr.len() {
                4 => (0, if join { 12 } else { 13 }),
                _ => (41, if join { 12 } else { 13 }),
            };
            self.win_set(level, name, &req)?;
        }
        if join {
            o.insert((GROUP, h), addr.to_vec());
        } else {
            o.remove(&(GROUP, h));
        }
        Ok(())
    }

    /// The multicast groups joined: 4 bytes of address, or 16.
    pub(crate) fn groups(&self) -> Vec<Vec<u8>> {
        let o = self.opts.lock().unwrap();
        o.iter()
            .filter(|(k, _)| k.0 == GROUP)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub(crate) fn setopt(&self, level: u64, name: u64, val: &[u8]) -> R<()> {
        let (level, name) = (level as u32, name as u32);
        if !self.knows(level, name) {
            return Err(ENOPROTOOPT);
        }
        let part = |from: usize, n: usize| val.get(from..from + n).ok_or(EINVAL);
        // an address, and an interface's number (0 if there is no room for one)
        let ip = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        let index = |at| part(at, 4).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
        match (level, name) {
            (SOL_SOCKET, 20 | 21) => {
                let ms = match timeout(val)? {
                    NOWAIT => NOWAIT,
                    us => us.div_ceil(1000),
                };
                let t = if name == 20 {
                    &self.rcvtimeo_ms
                } else {
                    &self.sndtimeo_ms
                };
                t.store(ms, Relaxed);
                return Ok(());
            }
            (SOL_SOCKET, 13) => {
                // Windows hears of it at the last close (tcp.rs, `leave`): it would reset the
                // connection as soon as one of its holders closes.
                // shortcut: close() does not wait for the peer's acknowledgement (closesocket of a
                // non-blocking socket fails if it should); only 0 seconds, a reset, does anything
                // shortcut: a process does not learn what another holder sets after the fork
                self.keep(level, name, part(0, 8)?);
                return Ok(());
            }
            (TCP, 13) if !matches!(val.split(|&b| b == 0).next(), Some(b"cubic" | b"reno")) => {
                return Err(ENOENT);
            }
            (SOL_SOCKET, 25) | (TCP, 13) => {
                // SO_BINDTODEVICE, TCP_CONGESTION: a name
                self.keep(level, name, &val[..val.len().min(16)]);
                return Ok(());
            }
            // SO_DETACH_FILTER
            (SOL_SOCKET, 27) => {
                let there = self.opts.lock().unwrap().remove(&(level, 26));
                return there.map(|_| ()).ok_or(ENOENT);
            }
            (SOL_SOCKET, 26 | 50..=52) => {
                self.keep(level, 26, &[0; 4]);
                return Ok(());
            }
            (IP, 41 | 43 | 44 | 48) => return Ok(()), // filters
            (IP, 4) if val.len() > 40 => return Err(EINVAL),
            (IP, 4) => {
                self.keep(level, name, val);
                return Ok(());
            }
            // Linux joins no group with TCP
            (IP, 35 | 36) if self.ty == 1 => return Err(EPROTO),
            (IPV6, 20 | 21) if self.ty == 1 => {
                part(0, 20)?;
                return Err(EPROTO);
            }
            (IP, 35 | 36) => {
                let (group, by) = (part(0, 4)?, ip(part(4, 4)?));
                let by = crate::udp::interface(by, index(8));
                return self.membership(name == 35, group, by.ok_or(ENODEV)?);
            }
            (IPV6, 20 | 21) => return self.membership(name == 20, part(0, 16)?, ANY),
            // MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP: {u32 interface; pad; sockaddr_storage}
            (IP, 42 | 45) => {
                let by = crate::udp::interface(ANY.0, index(0)).ok_or(ENODEV)?;
                return self.membership(name == 42, part(12, 4)?, by);
            }
            (IPV6, 42 | 45) => return self.membership(name == 42, part(16, 16)?, ANY),
            (IP, 32) => {
                // IP_MULTICAST_IF: in_addr, or ip_mreq(n) with the address second
                let at = if val.len() >= 8 { 4 } else { 0 };
                let addr = part(at, 4)?;
                let by = crate::udp::interface(ip(addr), index(8)).ok_or(EADDRNOTAVAIL)?;
                if crate::bridge::net().is_none() {
                    self.win_set(0, 9, &by.0.octets())?;
                }
                self.keep(level, name, addr);
                return Ok(());
            }
            _ => {}
        }
        // IP takes a single byte too
        let v = match val.len() {
            4.. => i32::from_le_bytes(val[..4].try_into().unwrap()),
            1.. if level == IP => val[0] as i32,
            0 if level == IP && !matches!(name, 2 | 33 | 34) => 0,
            _ => return Err(EINVAL),
        };
        let v = match (level, name) {
            _ if boolean(level, name) => (v != 0) as i32,
            (IP, 33) | (IPV6, 18) if v == -1 => 1, // the default
            // IP_TOS is a byte; TCP keeps the ECN bits to itself
            (IP, 1) => v & if self.ty == 1 { 0xfc } else { 0xff },
            (IPV6, 67) if v == -1 => 0,
            (TCP, 8) => match v {
                ..0 => -1, // no FIN_WAIT2 at all
                0 => 60,
                _ => v.min(120),
            },
            (TCP, 9) => {
                // the time the SYN's timer needs to get there: 1, 1 + 2, 1 + 2 + 4...
                let (mut sum, mut step) = (v.clamp(0, 1), 1);
                while sum < v && sum < 20_000 {
                    step = (step * 2).min(120);
                    sum += step;
                }
                sum
            }
            (TCP, 10) if v != 0 => v.max(1152),
            _ => v,
        };
        match (level, name) {
            // options that need CAP_NET_ADMIN, which a container does not have
            (SOL_SOCKET, 1) if v != 0 => return Err(EACCES),
            (SOL_SOCKET, 32 | 33 | 36) => return Err(EPERM),
            (IP, 19) if v != 0 => return Err(EPERM),
            (SOL_SOCKET, 12) if !(0..=6).contains(&v) => return Err(EPERM),
            // read-only
            (SOL_SOCKET, 3 | 4 | 19 | 28 | 30 | 38 | 39) => return Err(ENOPROTOOPT),
            (IP, 2) | (IPV6, 16) if v == -1 => {
                self.opts.lock().unwrap().remove(&(level, name));
                return match level {
                    IP => self.win_set(0, 4, &64i32.to_le_bytes()),
                    _ => Ok(()),
                };
            }
            (IPV6, 16) if !(0..=255).contains(&v) => return Err(EINVAL),
            (IPV6, 67) if !(-1..=255).contains(&v) => return Err(EINVAL),
            (IP, 10) | (IPV6, 23) if !(0..=5).contains(&v) => return Err(EINVAL),
            (TCP, 2) if v != 0 && !(88..=32767).contains(&v) => return Err(EINVAL),
            (TCP, 7) if !(1..=127).contains(&v) => return Err(EINVAL),
            (TCP, 10) if v == 0 && self.conn.get() != crate::tcp::NEW => return Err(EINVAL),
            (TCP, 18) if v < 0 => return Err(EINVAL),
            (IP, 2) if !(1..=255).contains(&v) => return Err(EINVAL),
            (TCP, 4 | 5) if !(1..=32767).contains(&v) => return Err(EINVAL),
            (TCP, 6) if !(1..=127).contains(&v) => return Err(EINVAL),
            (SOL_SOCKET, 7 | 8) => {
                // Linux doubles what is asked for, within its limits
                let asked = (v as u32).min(WMEM_MAX);
                let (w, n) = Sock::winsock(level, name).unwrap();
                self.win_set(w, n, &(asked as i32).to_le_bytes())?;
                let least = if name == 7 { 4608 } else { 2304 };
                let got = (asked * 2).max(least) as i32;
                self.keep(level, name, &got.to_le_bytes());
                return Ok(());
            }
            _ => {}
        }
        if let Some((w, n)) = Sock::winsock(level, name) {
            let r = self.win_set(w, n, &v.to_le_bytes());
            // hints: Windows takes fewer values, and on an IPv6 socket nothing for IPv4
            if !matches!((level, name), (IP, 1) | (IPV6, 67)) && (level != IP || !self.is_v6()) {
                r?;
            }
        }
        if (level, name) == (TCP, 2) && v != 0 && self.conn.get() != crate::tcp::UP {
            // TCP_MAXSEG as IP(V6)_USER_MTU, with room for the headers; settled once connected
            let (w, head) = if self.is_v6() { (41, 60) } else { (0, 40) };
            let _ = self.win_set(w, 76, &(v + head).to_le_bytes());
        }
        self.keep(level, name, &v.to_le_bytes());
        match (level, name) {
            (TCP, 3) | (UDP, 1) => {
                self.corked.store(v != 0, Relaxed);
                if v == 0 {
                    self.flush()?;
                }
            }
            (TCP, 1) if v != 0 => self.flush()?,
            (SOL_SOCKET, 29 | 35)
            | (IP, 8 | 12 | 13 | 20)
            | (IPV6, 49 | 51 | 66 | 74)
            | (TCP, 36) => self.ask_control(),
            (IP, 11) | (IPV6, 25) => self.queue_errors(),
            _ => {}
        }
        Ok(())
    }

    /// Linux's value of an option that was never set.
    fn unset(&self, level: u32, name: u32) -> i32 {
        let stream = self.ty == 1;
        match (level, name) {
            (SOL_SOCKET, 7) => {
                if stream && self.conn.get() == crate::tcp::UP {
                    2_626_560 // Linux lets it grow
                } else if stream {
                    16384
                } else {
                    WMEM_MAX as i32
                }
            }
            (SOL_SOCKET, 8) => {
                if stream {
                    131_072
                } else {
                    WMEM_MAX as i32
                }
            }
            (SOL_SOCKET, 18 | 19) => 1, // SO_RCVLOWAT, SO_SNDLOWAT
            (IP, 2) => 64,              // IP_TTL
            (IP, 10) => 1,              // IP_MTU_DISCOVER: want
            (IP, 33 | 34 | 49) => 1,    // multicast TTL, loop, all
            (IPV6, 16) => 64,           // unicast hops
            (IPV6, 18 | 19) => 1,       // multicast hops, loop
            (TCP, 4) => 7200,           // keep idle
            (TCP, 5) => 75,             // keep interval
            (TCP, 6) => 9,              // keep count
            (TCP, 7) => 6,              // SYN count
            (TCP, 8) => 60,             // linger2
            (TCP, 12) => 1,             // quick ack
            _ => 0,
        }
    }

    pub(crate) fn getopt(&self, level: u64, name: u64) -> R<Vec<u8>> {
        let (level, name) = (level as u32, name as u32);
        if !self.knows(level, name) {
            let level_there = self.knows(level, 1) || self.knows(level, 2);
            return Err(if level_there { ENOPROTOOPT } else { EOPNOTSUPP });
        }
        let stored = self.opts.lock().unwrap().get(&(level, name)).cloned();
        if (level, name) == (SOL_SOCKET, 27) {
            return Err(ENOPROTOOPT);
        }
        let connected = || self.name(true).is_ok();
        let v = match (level, name) {
            (SOL_SOCKET, 3) => self.ty as i32, // SO_TYPE
            (SOL_SOCKET, 4) => self.take_error(),
            // no options are "none", not four zeros: sshd refuses who has some
            (IP, 4) => return Ok(stored.unwrap_or_default()),
            (SOL_SOCKET, 38) if self.is_echo() => 1,
            (SOL_SOCKET, 38) => match self.ty {
                1 => 6,
                2 => 17,
                _ => 1,
            },
            (SOL_SOCKET, 39) => {
                if self.is_v6() {
                    10
                } else {
                    2
                }
            }
            (SOL_SOCKET, 30) => (self.conn.get() == crate::tcp::LISTENING) as i32, // SO_ACCEPTCONN
            (SOL_SOCKET, 17) => {
                // SO_PEERCRED says nothing on an internet socket
                return Ok([0u32, u32::MAX, u32::MAX]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect());
            }
            (SOL_SOCKET, 13) => return Ok(stored.unwrap_or_else(|| vec![0; 8])),
            (SOL_SOCKET, 25) => return Ok(stored.unwrap_or_default()),
            (SOL_SOCKET, 20 | 21) => {
                let ms = if name == 20 {
                    &self.rcvtimeo_ms
                } else {
                    &self.sndtimeo_ms
                }
                .load(Relaxed);
                let ms = if ms == NOWAIT { 0 } else { ms };
                return Ok([
                    ((ms / 1000) as i64).to_le_bytes(),
                    (((ms % 1000) * 1000) as i64).to_le_bytes(),
                ]
                .concat());
            }
            (IP, 14) if !connected() => return Err(ENOTCONN), // IP_MTU
            (IP, 14) => 65535,
            (TCP, 2) => match (self.info(), stored) {
                (Some(i), _) => i.Mss as i32,
                (None, Some(v)) => return Ok(v),
                (None, None) => 536,
            },
            (TCP, 11) => return Ok(self.tcp_info()),
            (TCP, 13) => {
                let mut n = stored.unwrap_or_else(|| b"cubic".to_vec());
                n.resize(16, 0);
                return Ok(n);
            }
            (IPV6, 26) => self.win_get(41, 27)?,
            _ => match stored {
                Some(v) => return Ok(v),
                None => self.unset(level, name),
            },
        };
        Ok(v.to_le_bytes().to_vec())
    }

    /// Gives a new Windows socket the options that were set on the one before.
    pub(crate) fn replay(&self) {
        for (&(level, name), v) in self.opts.lock().unwrap().iter() {
            if let (Some((w, n)), 4) = (Sock::winsock(level, name), v.len()) {
                // Linux's buffer sizes read back doubled
                let v = i32::from_le_bytes(v[..].try_into().unwrap());
                let v = if matches!(name, 7 | 8) && level == SOL_SOCKET {
                    v / 2
                } else {
                    v
                };
                let _ = self.win_set(w, n, &v.to_le_bytes());
            }
        }
        self.ask_control();
        self.queue_errors();
        if self.share.lock().unwrap().is_some() {
            let _ = self.win_set(0xffff, 4, &1i32.to_le_bytes());
        }
    }

    /// The options for a fork snapshot.
    pub(crate) fn ino(&self) -> u64 {
        let mut o = self.opts.lock().unwrap();
        let v = o.entry((INO, 0));
        let v = v.or_insert_with(|| new_ino().to_le_bytes().to_vec());
        u64::from_le_bytes(v[..].try_into().unwrap())
    }

    pub(crate) fn options_to_bytes(&self) -> Vec<u8> {
        self.ino(); // the copy must have the same
        let mut o = self.opts.lock().unwrap().clone();
        for (i, t) in [&self.rcvtimeo_ms, &self.sndtimeo_ms].iter().enumerate() {
            o.insert((TIMES, i as u32), t.load(Relaxed).to_le_bytes().to_vec());
        }
        o.insert((STATE, 0), self.conn.to_bytes());
        let mut out = Vec::new();
        for ((level, name), v) in o {
            for n in [level, name, v.len() as u32] {
                out.extend_from_slice(&n.to_le_bytes());
            }
            out.extend_from_slice(&v);
        }
        out
    }

    pub(crate) fn set_options(&self, mut b: &[u8]) {
        let mut opts = self.opts.lock().unwrap();
        while b.len() >= 12 {
            let n = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
            let (level, name, len) = (n(0), n(4), n(8) as usize);
            let Some(v) = b.get(12..12 + len) else { break };
            if level == TIMES {
                let t = u64::from_le_bytes(v.try_into().unwrap_or_default());
                [&self.rcvtimeo_ms, &self.sndtimeo_ms][name as usize & 1].store(t, Relaxed);
            } else if level == STATE {
                self.conn.restore(v);
            } else {
                opts.insert((level, name), v.to_vec());
            }
            b = &b[12 + len..];
        }
        let cork = [(TCP, 3), (UDP, 1)].iter().any(|k| {
            opts.get(k)
                .is_some_and(|v| v.first().is_some_and(|&b| b != 0))
        });
        self.corked.store(cork, Relaxed);
        self.is_echo.store(opts.contains_key(&(ECHO, 0)), Relaxed);
        if let Some(name) = opts.get(&(SHARE, 0)) {
            *self.share.lock().unwrap() = crate::bridge::hold(&String::from_utf8_lossy(name));
        }
        drop(opts);
        self.ask_control();
        self.queue_errors();
    }

    /// accept(): Linux gives the new socket its listener's options, not its groups. The port is
    /// the listener's to share.
    pub(crate) fn inherit(&self, from: &Sock) {
        self.set_options(&from.options_to_bytes());
        self.conn.restore(&[crate::tcp::UP, 0, 0]);
        self.opts
            .lock()
            .unwrap()
            .retain(|k, _| !matches!(k.0, GROUP | INO | SHARE));
        *self.share.lock().unwrap() = None;
    }

    /// bind() to `addr` (Windows side): two sockets of this machine's containers may share a
    /// port if both asked to (SO_REUSEPORT, for UDP also SO_REUSEADDR). Windows allows it only
    /// if both carry SO_REUSEADDR, which on its own would let a container take a port from any
    /// host service: only a port that is free, or held by such a socket of ours, gets it.
    /// Two UDP sockets must have one of the two options in common.
    /// shortcut: Winsock does not balance the load between the sharing sockets.
    pub(crate) fn bind_shared(&self, addr: Vec<u8>, side: crate::ports::Side) -> R<()> {
        let (port, addr_too) = (
            self.flag(SOL_SOCKET, 15) != 0,
            self.ty == 2 && self.flag(SOL_SOCKET, 2) != 0,
        );
        let how = match (port, addr_too) {
            _ if addr.len() < 8 => return self.bind_port(addr, side),
            (false, false) => return self.bind_port(addr, side),
            (true, false) => "p",
            (false, true) => "a",
            (true, true) => "ap",
        };
        let name = |port: u16, how: &str| {
            // on a bridge `::` is an IPv4 address too, which a socket of either kind can share
            let own = crate::bridge::net().and_then(|_| crate::bridge::ip_of(&addr));
            let own = own.map(|ip| ip.octets().to_vec());
            let ip = own.unwrap_or_else(|| addr[4..].to_vec());
            let ip: String = ip.iter().map(|b| format!("{b:02x}")).collect();
            format!("Local\\winlinux-share-{}-{port}-{ip}-{how}", self.ty)
        };
        let asked = u16::from_be_bytes([addr[2], addr[3]]);
        let held = |how| asked != 0 && crate::bridge::held(&name(asked, how));
        if how == "p" && held("a") || how == "a" && held("p") {
            return Err(EADDRINUSE);
        }
        let mut elsewhere = false;
        if asked != 0 && !["p", "a", "ap"].into_iter().any(held) {
            let probe = Sock::new(if self.is_v6() { 10 } else { 2 }, self.ty, 0)?;
            // SAFETY: valid socket and sockaddr buffer.
            if unsafe { ws::bind(probe.s(), addr.as_ptr() as _, addr.len() as i32) } != 0 {
                let own = crate::bridge::net().map(|n| n.host_ip());
                let own = own.filter(|&ip| crate::bridge::ip_of(&addr) == Some(ip));
                let free = |ip| crate::ports::in_the_way(self.ty == 2, ip, asked, side).is_none();
                if !own.is_some_and(free) {
                    return self.bind_port(addr, side); // somebody else's: fails as usual
                }
                // the host's (135 is always taken there): any port will do, for all that share
                elsewhere = true;
            }
        }
        self.win_set(0xffff, 4, &1i32.to_le_bytes())?;
        if elsewhere {
            self.bind_port(crate::bridge::with_port(addr.clone(), 0), side)?;
            self.register_port(asked, side);
        } else {
            self.bind_port(addr.clone(), side)?;
        }
        let real = if asked != 0 {
            asked
        } else {
            let a = self.name(false)?;
            u16::from_be_bytes([a[2], a[3]])
        };
        let name = name(real, how);
        *self.share.lock().unwrap() = crate::bridge::hold(&name);
        self.keep(SHARE, 0, name.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// That a second bind() then works shows only on Windows (fixture `net`): under Wine
    /// `bridge::held` finds nothing.
    #[test]
    fn a_copy_keeps_the_port_shared() {
        let first = Sock::new(2, 1, 0).unwrap();
        first.setopt(1, 15, &1i32.to_le_bytes()).unwrap();
        let mut at = vec![2, 0, 0, 0, 127, 0, 0, 1];
        at.resize(16, 0);
        first.bind_shared(at, crate::ports::Side::Any).unwrap();
        let shares = |s: &Sock| {
            let name = s.opts.lock().unwrap().get(&(SHARE, 0)).cloned();
            (name, s.share.lock().unwrap().is_some())
        };
        assert!(shares(&first).0.is_some());
        // as fork does it
        let info = first.duplicate_for(std::process::id()).unwrap();
        let copy = Sock::from_duplicate(&info, 1, 2).unwrap();
        copy.set_options(&first.options_to_bytes());
        assert_eq!(shares(&copy), shares(&first));
        // what a listener accepts has the option, not the port
        let accepted = Sock::new(2, 1, 0).unwrap();
        accepted.inherit(&copy);
        assert_eq!(accepted.flag(SOL_SOCKET, 15), 1);
        assert_eq!(shares(&accepted), (None, false));
    }
}
