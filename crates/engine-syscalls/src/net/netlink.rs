//! Synthesized NETLINK_ROUTE (S3-02): AF_NETLINK sockets answer RTM_GETLINK,
//! RTM_GETADDR and RTM_GETROUTE from the host's adapters (host networking,
//! D21), so getifaddrs (node `os.networkInterfaces()`, python, `ip addr`,
//! `ip route`) works. Replies are queued at send time and read back as
//! datagrams of at most ~4 KiB of whole messages, like the kernel's dump skbs.
//! The same interface list feeds /proc/net/{dev,route,if_inet6}.
//! shortcut: groups can be joined but no change is ever told, no RTM_NEW*/DEL*
//! (they get EPERM like an unprivileged container), IPv4 routes only. There are no neighbours,
//! filters and such to list, as in a container that has not talked to anybody yet.
//! NETLINK_GENERIC has the controller, and it knows no family but itself. NETLINK_KOBJECT_UEVENT
//! tells of devices that come and go, which a container never hears of on Linux either.
use crate::R;
use crate::unix::put_cmsg;
use crate::waiter::Waiters;
use engine_abi::errno::*;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

pub const AF_NETLINK: u64 = 16;
pub const ROUTE: u32 = 0;
pub const UEVENT: u32 = 15;
pub const GENERIC: u32 = 16;
const SOL_SOCKET: u32 = 1;
const SOL_NETLINK: u32 = 270;
const PASSCRED: (u32, u32) = (SOL_SOCKET, 16);
const PKTINFO: (u32, u32) = (SOL_NETLINK, 3);
/// Multicast groups of a protocol, as many as its list of memberships has bits (RTNLGRP_MAX).
const GROUPS: u32 = 64;
pub const CAP_NET_ADMIN: u32 = 12;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
/// An answer that repeats only the header of the request.
const NLM_F_CAPPED: u16 = 0x100;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const RTM_NEWQDISC: u16 = 36;
const RTM_GETQDISC: u16 = 38;
const RTM_GETTCLASS: u16 = 42;
const RTM_GETTFILTER: u16 = 46;
const RTM_GETACTION: u16 = 50;
const RTM_GETNSID: u16 = 90;
const RTM_GETSTATS: u16 = 94;
const RTM_GETCHAIN: u16 = 102;
const RTM_GETNEXTHOP: u16 = 106;
/// The controller of generic netlink, and its commands.
const GENL_ID_CTRL: u16 = 16;
const CTRL_NEWFAMILY: u8 = 1;
const CTRL_GETFAMILY: u8 = 3;
const IFF_UP: u32 = 1;
const IFF_BROADCAST: u32 = 2;
const IFF_LOOPBACK: u32 = 8;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;
const IFF_LOWER_UP: u32 = 0x10000;
/// Bytes of whole messages per reply datagram (glibc/musl read 4-8 KiB).
const DGRAM_MAX: usize = 3800;

/// One host adapter as the container sees it.
#[derive(Clone, Debug)]
pub struct Iface {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub mtu: u32,
    pub mac: Vec<u8>,
    pub loopback: bool,
    pub addrs: Vec<(IpAddr, u8)>,
    pub gw4: Option<Ipv4Addr>,
}

/// Host adapters that are up: loopback as `lo` (index 1), others `eth0`, `eth1`...
pub fn ifaces() -> Vec<Iface> {
    let mut out = vec![Iface {
        index: 1,
        name: "lo".into(),
        flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP,
        mtu: 65536,
        mac: vec![0; 6],
        loopback: true,
        addrs: vec![
            (IpAddr::V4(Ipv4Addr::LOCALHOST), 8),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
        ],
        gw4: None,
    }];
    if let Some(n) = crate::bridge::net() {
        if !n.none {
            let [a, b, c, d] = n.ip.octets();
            out.push(Iface {
                index: 2,
                name: "eth0".into(),
                flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
                mtu: 1500,
                mac: vec![2, 0x42, a, b, c, d], // Docker's scheme
                loopback: false,
                addrs: vec![(IpAddr::V4(n.ip), 16)],
                gw4: Some(n.gateway()),
            });
        }
        return out;
    }
    out.extend(adapters());
    out
}

/// The host's adapters that are up, whatever network this container is on.
pub fn adapters() -> Vec<Iface> {
    if !engine_vfs::sandbox::active() {
        return host_ifaces();
    }
    let r = engine_vfs::broker::call(&[b"net".to_vec()]).unwrap_or_default();
    r.iter()
        .enumerate()
        .filter_map(|(n, b)| from_wire(n, std::str::from_utf8(b).ok()?))
        .collect()
}

/// `host_ifaces` for sandboxed processes (the broker's `net` request).
pub fn wire_ifaces() -> Vec<Vec<u8>> {
    host_ifaces().iter().map(to_wire).collect()
}

/// `MTU MAC GATEWAY [ADDRESS/PREFIX]...`; `-` for none.
fn to_wire(i: &Iface) -> Vec<u8> {
    let mac: String = i.mac.iter().map(|b| format!("{b:02x}")).collect();
    let gw = i.gw4.map_or("-".into(), |g| g.to_string());
    let mut s = format!("{} -{mac} {gw}", i.mtu);
    for (a, n) in &i.addrs {
        s += &format!(" {a}/{n}");
    }
    s.into_bytes()
}

fn from_wire(n: usize, s: &str) -> Option<Iface> {
    let mut w = s.split(' ');
    let mtu = w.next()?.parse().ok()?;
    let mac = w.next()?.strip_prefix('-')?;
    let mac = (0..mac.len() / 2).map(|i| u8::from_str_radix(mac.get(2 * i..2 * i + 2)?, 16).ok());
    let mac = mac.collect::<Option<_>>()?;
    let gw4 = w.next()?.parse().ok();
    let addr = |a: &str| {
        let (a, n) = a.split_once('/')?;
        Some((a.parse().ok()?, n.parse().ok()?))
    };
    Some(adapter(n, mtu, mac, w.filter_map(addr).collect(), gw4))
}

/// The `n`th adapter.
fn adapter(
    n: usize,
    mtu: u32,
    mac: Vec<u8>,
    addrs: Vec<(IpAddr, u8)>,
    gw4: Option<Ipv4Addr>,
) -> Iface {
    Iface {
        index: n as u32 + 2,
        name: format!("eth{n}"),
        flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
        mtu,
        mac,
        loopback: false,
        addrs,
        gw4,
    }
}

fn host_ifaces() -> Vec<Iface> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut len = 16 * 1024u32;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: buffer of `len` bytes, 8-byte aligned; Windows writes the list into it.
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut len,
            )
        };
        if r == 111 {
            continue; // ERROR_BUFFER_OVERFLOW: len now holds the size needed
        }
        if r != 0 {
            buf.clear();
        }
        break;
    }
    // SAFETY: a SOCKADDR from the adapter list, of the family it says.
    let ip = |sa: *const SOCKADDR| -> Option<IpAddr> {
        unsafe {
            match (*sa).sa_family {
                AF_INET => {
                    let a = &*(sa as *const SOCKADDR_IN);
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        a.sin_addr.S_un.S_addr,
                    ))))
                }
                AF_INET6 => {
                    let a = &*(sa as *const SOCKADDR_IN6);
                    Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    };
    let mut out = Vec::new();
    let mut cur = if buf.is_empty() {
        std::ptr::null()
    } else {
        buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH
    };
    // SAFETY: walking the linked list Windows built inside `buf`.
    unsafe {
        while !cur.is_null() {
            let a = &*cur;
            cur = a.Next;
            if a.OperStatus != 1 || a.IfType == 24 {
                continue; // not up, or the Windows loopback (shown as `lo` above)
            }
            let mut addrs = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                if let Some(x) = ip((*u).Address.lpSockaddr) {
                    addrs.push((x, (*u).OnLinkPrefixLength));
                }
                u = (*u).Next;
            }
            let mut gw4 = None;
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                if let Some(IpAddr::V4(v)) = ip((*g).Address.lpSockaddr) {
                    gw4.get_or_insert(v);
                }
                g = (*g).Next;
            }
            let mac = &a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)];
            out.push(adapter(out.len(), a.Mtu, mac.to_vec(), addrs, gw4));
        }
    }
    out
}

/// One AF_NETLINK socket: replies waiting to be read.
pub struct Netlink {
    q: Mutex<VecDeque<Vec<u8>>>,
    /// getpid(), the port that a socket gets if it asks for none.
    /// shortcut: a second one gets the same, Linux gives it a number of its own.
    pid: u32,
    /// `ROUTE`, `GENERIC` or `UEVENT`.
    pub proto: u32,
    /// SOCK_DGRAM or SOCK_RAW, for SO_TYPE alone.
    ty: u32,
    /// For /proc/self/fd.
    pub ino: u64,
    st: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// 0 = not bound yet.
    port: u32,
    /// What was joined, one bit for each group. Nothing is ever told to them.
    groups: u64,
    /// Port and groups of connect().
    peer: (u32, u32),
    /// SO_RCVTIMEO and SO_SNDTIMEO in microseconds, as `sockopt::timeout` gives them.
    timeouts: [u64; 2],
    opts: BTreeMap<(u32, u32), u32>,
}

/// Type and body of a message.
type Body = (u16, Vec<u8>);

/// The data of attribute `ty` among `b`.
fn find(mut b: &[u8], ty: u16) -> Option<&[u8]> {
    while let Some(h) = b.first_chunk::<4>() {
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        let data = b.get(4..len)?;
        // the two highest bits are flags
        if u16::from_le_bytes([h[2], h[3]]) & 0x3fff == ty {
            return Some(data);
        }
        b = b.get(len.next_multiple_of(4)..)?;
    }
    None
}

fn int(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().unwrap()))
}

fn attr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn msg(ty: u16, flags: u16, seq: u32, port: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    m.extend_from_slice(&ty.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&seq.to_le_bytes());
    m.extend_from_slice(&port.to_le_bytes());
    m.extend_from_slice(body);
    m.resize(m.len().next_multiple_of(4), 0);
    m
}

fn bcast(a: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    };
    Ipv4Addr::from(u32::from(a) | !mask)
}

fn link(i: &Iface) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&[0, 0]); // family, pad
    b.extend_from_slice(&(if i.loopback { 772u16 } else { 1 }).to_le_bytes()); // ARPHRD
    b.extend_from_slice(&i.index.to_le_bytes());
    b.extend_from_slice(&i.flags.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // change
    attr(&mut b, 3, &[i.name.as_bytes(), &[0]].concat()); // IFLA_IFNAME
    attr(&mut b, 1, &i.mac); // IFLA_ADDRESS
    attr(
        &mut b,
        2,
        &if i.loopback {
            vec![0; 6]
        } else {
            vec![0xff; i.mac.len()]
        },
    ); // IFLA_BROADCAST
    attr(&mut b, 4, &i.mtu.to_le_bytes()); // IFLA_MTU
    attr(&mut b, 13, &1000u32.to_le_bytes()); // IFLA_TXQLEN
    attr(&mut b, 16, &[if i.loopback { 0 } else { 6 }]); // IFLA_OPERSTATE: unknown, up
    attr(&mut b, 17, &[0]); // IFLA_LINKMODE
    attr(&mut b, 27, &0u32.to_le_bytes()); // IFLA_GROUP
    attr(&mut b, 33, &[1]); // IFLA_CARRIER
    attr(&mut b, 6, b"noqueue\0"); // IFLA_QDISC
    attr(&mut b, 7, &[0; 96]); // IFLA_STATS: struct rtnl_link_stats, zeroed
    b
}

fn addr(i: &Iface, a: IpAddr, prefix: u8) -> Vec<u8> {
    let (fam, scope) = match a {
        IpAddr::V4(v) if v.is_loopback() => (2u8, 254u8),
        IpAddr::V4(_) => (2, 0),
        IpAddr::V6(v) if v.is_loopback() => (10, 254),
        IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80 => (10, 253),
        IpAddr::V6(_) => (10, 0),
    };
    let mut b = vec![fam, prefix, 0x80 /* IFA_F_PERMANENT */, scope];
    b.extend_from_slice(&i.index.to_le_bytes());
    let bytes = match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    };
    attr(&mut b, 1, &bytes); // IFA_ADDRESS
    if let IpAddr::V4(v) = a {
        attr(&mut b, 2, &bytes); // IFA_LOCAL
        if !i.loopback {
            attr(&mut b, 4, &bcast(v, prefix).octets()); // IFA_BROADCAST
        }
        attr(&mut b, 3, &[i.name.as_bytes(), &[0]].concat()); // IFA_LABEL
    }
    b
}

/// IPv4 routes: `default via gw` and the on-link subnet of each address.
fn routes(ifs: &[Iface]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let rt =
        |dst: Option<(Ipv4Addr, u8)>, gw: Option<Ipv4Addr>, src: Option<Ipv4Addr>, i: &Iface| {
            let link_scope = gw.is_none();
            let mut b = vec![
                2,
                dst.map_or(0, |d| d.1),
                0,
                0,
                254,                              // RT_TABLE_MAIN
                if link_scope { 2 } else { 3 },   // RTPROT_KERNEL / BOOT
                if link_scope { 253 } else { 0 }, // RT_SCOPE_LINK / UNIVERSE
                1,                                // RTN_UNICAST
            ];
            b.extend_from_slice(&0u32.to_le_bytes());
            attr(&mut b, 15, &254u32.to_le_bytes()); // RTA_TABLE
            if let Some((d, _)) = dst {
                attr(&mut b, 1, &d.octets()); // RTA_DST
            }
            if let Some(g) = gw {
                attr(&mut b, 5, &g.octets()); // RTA_GATEWAY
            }
            if let Some(s) = src {
                attr(&mut b, 7, &s.octets()); // RTA_PREFSRC
            }
            attr(&mut b, 4, &i.index.to_le_bytes()); // RTA_OIF
            b
        };
    for i in ifs.iter().filter(|i| !i.loopback) {
        if let Some(g) = i.gw4 {
            out.push(rt(None, Some(g), None, i));
        }
        for (a, p) in &i.addrs {
            if let IpAddr::V4(v) = a {
                let net =
                    Ipv4Addr::from(u32::from(*v) & !(u32::from(bcast(Ipv4Addr::UNSPECIFIED, *p))));
                out.push(rt(Some((net, *p)), None, Some(*v), i));
            }
        }
    }
    out
}

/// The one interface that a RTM_GETLINK without NLM_F_DUMP names, by index or name.
fn one_link(body: &[u8]) -> R<Vec<Body>> {
    let index = int(body, 4).ok_or(EINVAL)?;
    let attrs = body.get(16..).unwrap_or_default();
    // IFLA_IFNAME, IFLA_ALT_IFNAME
    let name = find(attrs, 3).or_else(|| find(attrs, 53));
    let name = name.map(|n| n.split(|&c| c == 0).next().unwrap_or_default());
    let all = ifaces();
    let i = match (index, name) {
        (0, None) => return Err(EINVAL),
        (0, Some(n)) => all.iter().find(|i| i.name.as_bytes() == n),
        (n, _) => all.iter().find(|i| i.index == n),
    };
    Ok(vec![(RTM_NEWLINK, link(i.ok_or(ENODEV)?))])
}

/// The first interface with a network that `to` is in, and the address there.
fn near(ifs: &[Iface], to: Ipv4Addr) -> Option<(&Iface, Ipv4Addr)> {
    ifs.iter().find_map(|i| {
        let of = |&(a, p): &(IpAddr, u8)| match a {
            IpAddr::V4(a) if bcast(a, p) == bcast(to, p) => Some((i, a)),
            _ => None,
        };
        i.addrs.iter().find_map(of)
    })
}

/// `ip route get`: how a datagram to the address in `body` leaves.
fn one_route(body: &[u8], ifs: &[Iface]) -> R<Vec<Body>> {
    const CLONED: u32 = 0x200;
    match body.first().ok_or(EINVAL)? {
        2 if body.len() >= 12 => {}
        2 => return Err(EINVAL),
        10 => return Err(ENETUNREACH),
        _ => return Err(EOPNOTSUPP),
    }
    let to = match find(&body[12..], 1) {
        Some(b) => Ipv4Addr::from(<[u8; 4]>::try_from(b).map_err(|_| EINVAL)?),
        None => Ipv4Addr::UNSPECIFIED,
    };
    let lo = ifs.iter().find(|i| i.loopback);
    let gate = || ifs.iter().find(|i| i.gw4.is_some());
    let own = |i: &Iface| near(std::slice::from_ref(i), i.gw4?).map(|n| n.1);
    let mine = |i: &Iface| i.addrs.iter().any(|a| a.0 == to);
    // RTN_LOCAL, _BROADCAST, _MULTICAST or _UNICAST, the interface, our address, a gateway
    let (kind, flags, i, src, gw) = if to.is_loopback() || to.is_unspecified() {
        (2, 1 << 31, lo, Some(Ipv4Addr::LOCALHOST), None)
    } else if ifs.iter().any(mine) {
        (2, 1 << 31, lo, Some(to), None)
    } else if to.is_broadcast() || to.is_multicast() {
        let i = gate().or(ifs.iter().find(|i| !i.loopback));
        let (kind, flag) = if to.is_multicast() {
            (5, 0x2000_0000)
        } else {
            (3, 0x9000_0000)
        };
        (kind, flag, i, i.and_then(own), None)
    } else if let Some((i, a)) = near(ifs, to) {
        (1, 0, Some(i), Some(a), None)
    } else {
        let i = gate();
        (1, 0, i, i.and_then(own), i.and_then(|i| i.gw4))
    };
    let i = i.ok_or(ENETUNREACH)?;
    let mut b = vec![2, 32, 0, 0, 254, 0, 0, kind];
    b.extend_from_slice(&(flags | CLONED).to_le_bytes());
    attr(&mut b, 15, &254u32.to_le_bytes()); // RTA_TABLE
    attr(&mut b, 1, &to.octets()); // RTA_DST
    attr(&mut b, 4, &i.index.to_le_bytes()); // RTA_OIF
    if let Some(s) = src {
        attr(&mut b, 7, &s.octets()); // RTA_PREFSRC
    }
    if let Some(g) = gw {
        attr(&mut b, 5, &g.octets()); // RTA_GATEWAY
    }
    attr(&mut b, 25, &0u32.to_le_bytes()); // RTA_UID
    attr(&mut b, 12, &[0; 32]); // RTA_CACHEINFO
    Ok(vec![(RTM_NEWROUTE, b)])
}

/// The three rules that every network namespace begins with.
fn rules() -> Vec<Body> {
    [(0u32, 255u32), (32766, 254), (32767, 253)]
        .map(|(priority, table)| {
            // FR_ACT_TO_TBL
            let mut b = vec![2, 0, 0, 0, table as u8, 0, 0, 1, 0, 0, 0, 0];
            attr(&mut b, 15, &table.to_le_bytes()); // FRA_TABLE
            attr(&mut b, 14, &u32::MAX.to_le_bytes()); // FRA_SUPPRESS_PREFIXLEN
            if priority != 0 {
                attr(&mut b, 6, &priority.to_le_bytes()); // FRA_PRIORITY
            }
            (RTM_NEWRULE, b)
        })
        .to_vec()
}

fn qdisc(i: &Iface) -> Body {
    // struct tcmsg: family, interface, handle, parent = TC_H_ROOT, users
    let mut b = [0, i.index, 0, u32::MAX, 2]
        .map(u32::to_le_bytes)
        .as_flattened()
        .to_vec();
    attr(&mut b, 1, b"noqueue\0"); // TCA_KIND
    (RTM_NEWQDISC, b)
}

/// Every IPv4 address, then every IPv6 one, as the kernel dumps them.
fn addresses(fam: u8) -> Vec<Body> {
    let ifs = ifaces();
    let mut v = Vec::new();
    for want_v4 in [true, false] {
        if (fam == 2 && !want_v4) || (fam == 10 && want_v4) {
            continue;
        }
        for i in &ifs {
            for (a, p) in i.addrs.iter().filter(|(a, _)| a.is_ipv4() == want_v4) {
                v.push((RTM_NEWADDR, addr(i, *a, *p)));
            }
        }
    }
    v
}

/// What rtnetlink answers to a message of type `ty`.
fn route_answer(ty: u16, dump: bool, body: &[u8]) -> R<Vec<Body>> {
    let fam = *body.first().ok_or(EINVAL)?;
    Ok(match (ty, dump) {
        // RTM_NEW*, DEL* and SET*: EPERM, like an unprivileged container
        _ if ty % 4 != 2 => return Err(EPERM),
        (RTM_GETLINK, true) => ifaces().iter().map(|i| (RTM_NEWLINK, link(i))).collect(),
        (RTM_GETLINK, false) => one_link(body)?,
        (RTM_GETADDR, true) => addresses(fam),
        (RTM_GETROUTE, true) if fam == 10 => Vec::new(),
        (RTM_GETROUTE, true) => {
            let all = routes(&ifaces()).into_iter();
            all.map(|b| (RTM_NEWROUTE, b)).collect()
        }
        (RTM_GETROUTE, false) => one_route(body, &ifaces())?,
        (RTM_GETRULE, true) if fam == 10 => Vec::new(),
        (RTM_GETRULE, true) => rules(),
        (RTM_GETQDISC, true) => ifaces().iter().map(qdisc).collect(),
        (
            RTM_GETNEIGH | RTM_GETTCLASS | RTM_GETTFILTER | RTM_GETACTION | RTM_GETNSID
            | RTM_GETSTATS | RTM_GETCHAIN | RTM_GETNEXTHOP,
            true,
        ) => Vec::new(),
        // NDA_DST: nobody there
        (RTM_GETNEIGH, false) if find(body.get(12..).unwrap_or_default(), 1).is_some() => {
            return Err(ENOENT);
        }
        (RTM_GETNEIGH, false) => return Err(EINVAL),
        _ => return Err(EOPNOTSUPP),
    })
}

/// What generic netlink answers to a message for family `ty`.
fn generic_answer(ty: u16, dump: bool, body: &[u8]) -> R<Vec<Body>> {
    if ty != GENL_ID_CTRL {
        return Err(ENOENT);
    }
    // struct genlmsghdr: command, version, reserved
    if body.len() < 4 {
        return Err(EINVAL);
    }
    if body[0] != CTRL_GETFAMILY {
        return Err(EOPNOTSUPP);
    }
    let (id, name) = (find(&body[4..], 1), find(&body[4..], 2));
    let known = match (id, name) {
        _ if dump => true,
        (None, None) => return Err(EINVAL),
        (id, name) => {
            id.is_none_or(|i| *i == GENL_ID_CTRL.to_le_bytes())
                && name.is_none_or(|n| n == b"nlctrl\0")
        }
    };
    if !known {
        return Err(ENOENT);
    }
    let mut b = vec![CTRL_NEWFAMILY, 2, 0, 0];
    attr(&mut b, 2, b"nlctrl\0"); // CTRL_ATTR_FAMILY_NAME
    attr(&mut b, 1, &GENL_ID_CTRL.to_le_bytes()); // _FAMILY_ID
    for (ty, v) in [(3, 2u32), (4, 0), (5, 0)] {
        attr(&mut b, ty, &v.to_le_bytes()); // _VERSION, _HDRSIZE, _MAXATTR
    }
    let mut op = Vec::new();
    attr(&mut op, 1, &(CTRL_GETFAMILY as u32).to_le_bytes()); // CTRL_ATTR_OP_ID
    attr(&mut op, 2, &0xeu32.to_le_bytes()); // _OP_FLAGS: do, dump, has a policy
    let mut ops = Vec::new();
    attr(&mut ops, 1, &op);
    attr(&mut b, 6, &ops); // CTRL_ATTR_OPS
    Ok(vec![(GENL_ID_CTRL, b)])
}

impl Netlink {
    pub fn new(pid: u32, ty: u32, proto: u32) -> Netlink {
        Netlink {
            q: Mutex::new(VecDeque::new()),
            pid,
            proto,
            ty,
            ino: crate::sockopt::new_ino(),
            st: Default::default(),
        }
    }

    /// Port and groups of a guest's sockaddr_nl.
    pub fn address(a: &[u8]) -> R<(u32, u32)> {
        match (int(a, 4), int(a, 8)) {
            (Some(port), Some(groups)) if a[..2] == (AF_NETLINK as u16).to_le_bytes() => {
                Ok((port, groups))
            }
            _ => Err(EINVAL),
        }
    }

    pub fn bind(&self, (port, groups): (u32, u32)) -> R<()> {
        let mut st = self.st.lock().unwrap();
        if st.port != 0 && port != st.port {
            return Err(EINVAL);
        }
        // shortcut: no EADDRINUSE
        st.port = if port != 0 { port } else { self.pid };
        st.groups = st.groups >> 32 << 32 | groups as u64;
        Ok(())
    }

    /// connect(); `to`: None for AF_UNSPEC. `admin`: may we talk to others than the kernel?
    pub fn connect(&self, to: Option<(u32, u32)>, admin: bool) -> R<()> {
        if to.is_some_and(|to| to != (0, 0)) && !admin {
            return Err(EPERM);
        }
        if to.is_some() {
            self.port();
        }
        self.st.lock().unwrap().peer = to.unwrap_or_default();
        Ok(())
    }

    /// The port; the first use of the socket gives it one.
    fn port(&self) -> u32 {
        let mut st = self.st.lock().unwrap();
        if st.port == 0 {
            st.port = self.pid;
        }
        st.port
    }

    /// getsockname / getpeername
    pub fn name(&self, peer: bool) -> [u8; 12] {
        let st = self.st.lock().unwrap();
        let (port, groups) = match peer {
            true => st.peer,
            false => (st.port, st.groups as u32),
        };
        let mut a = Netlink::sockaddr(port);
        a[8..].copy_from_slice(&groups.to_le_bytes());
        a
    }

    pub fn setopt(&self, level: u64, name: u64, val: &[u8], admin: bool) -> R<()> {
        let mut st = self.st.lock().unwrap();
        let key = (level as u32, name as u32);
        if let (SOL_SOCKET, 20 | 21) = key {
            st.timeouts[key.1 as usize - 20] = crate::sockopt::timeout(val)?;
            return Ok(());
        }
        let v = int(val, 0).ok_or(EINVAL)?;
        match key {
            // NETLINK_ADD_MEMBERSHIP, _DROP_MEMBERSHIP
            (SOL_NETLINK, 1 | 2) => {
                if !(1..=GROUPS).contains(&v) {
                    return Err(EINVAL);
                }
                let bit = 1u64 << (v - 1);
                st.groups = st.groups & !bit | if key.1 == 1 { bit } else { 0 };
            }
            // PKTINFO, BROADCAST_ERROR, NO_ENOBUFS, LISTEN_ALL_NSID, CAP_ACK, EXT_ACK, GET_STRICT_CHK
            // shortcut: only the first does anything
            (SOL_NETLINK, 3 | 4 | 5 | 8 | 10 | 11 | 12) => {
                st.opts.insert(key, (v != 0) as u32);
            }
            // read-only
            (SOL_SOCKET, 3 | 4 | 19 | 28 | 30 | 38 | 39) => return Err(ENOPROTOOPT),
            // SO_SNDBUF, SO_RCVBUF: doubled, within limits
            (SOL_SOCKET, 7 | 8) => {
                let least = if name == 7 { 4608 } else { 2304 };
                st.opts.insert(key, (v.min(212_992) * 2).max(least));
            }
            // SO_SNDBUFFORCE, SO_RCVBUFFORCE
            (SOL_SOCKET, 32 | 33) if !admin => return Err(EPERM),
            (SOL_SOCKET, 32 | 33) => {
                let key = (SOL_SOCKET, if name == 32 { 7 } else { 8 });
                st.opts.insert(key, v.saturating_mul(2));
            }
            // a filter: nothing comes that it could keep away but answers to our questions
            (SOL_SOCKET, 26 | 50) => drop(st.opts.insert((SOL_SOCKET, 26), 1)),
            (SOL_SOCKET, 27) => drop(st.opts.remove(&(SOL_SOCKET, 26)).ok_or(ENOENT)?),
            (SOL_SOCKET, 1 | 2 | 6 | 9 | 16 | 29 | 34 | 36 | 40) => {
                st.opts.insert(key, (v != 0) as u32);
            }
            (SOL_SOCKET, 1..80) => drop(st.opts.insert(key, v)),
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }

    pub fn getopt(&self, level: u64, name: u64) -> R<Vec<u8>> {
        let st = self.st.lock().unwrap();
        let key = (level as u32, name as u32);
        let stored = |or| st.opts.get(&key).copied().unwrap_or(or);
        let v = match key {
            (SOL_SOCKET, 20 | 21) => {
                let us = match st.timeouts[key.1 as usize - 20] {
                    crate::sockopt::NOWAIT => 0,
                    us => us,
                };
                return Ok([us / 1_000_000, us % 1_000_000]
                    .map(u64::to_le_bytes)
                    .concat());
            }
            (SOL_NETLINK, 9) if st.groups == 0 => return Ok(Vec::new()),
            (SOL_NETLINK, 9) => return Ok(st.groups.to_le_bytes().to_vec()),
            (SOL_NETLINK, 3 | 4 | 5 | 8 | 10 | 11 | 12) => stored(0),
            (SOL_SOCKET, 3) => self.ty,
            (SOL_SOCKET, 38) => self.proto,
            (SOL_SOCKET, 39) => AF_NETLINK as u32,
            (SOL_SOCKET, 7 | 8) => stored(212_992),
            (SOL_SOCKET, 18 | 19) => stored(1),
            (SOL_SOCKET, 1..80) => stored(0),
            _ => return Err(ENOPROTOOPT),
        };
        Ok(v.to_le_bytes().to_vec())
    }

    /// The control messages of a datagram, in `cap` bytes; false if they do not fit.
    pub fn control(&self, cap: usize) -> (Vec<u8>, bool) {
        let st = self.st.lock().unwrap();
        let (mut out, mut fits) = (Vec::new(), true);
        for (key, ty, data) in [
            (PKTINFO, 3, &[0u8; 4][..]), // of no group
            (PASSCRED, 2, &[0; 12]),     // SCM_CREDENTIALS of the kernel
        ] {
            if st.opts.get(&key).is_some_and(|&v| v != 0) {
                fits &= put_cmsg(cap, key.0 as i32, ty, data, &mut out);
            }
        }
        (out, fits)
    }

    /// sendto/sendmsg to `to`, or to whom connect() named.
    pub fn send_to(&self, data: &[u8], to: Option<(u32, u32)>, admin: bool) -> R<usize> {
        let to = to.unwrap_or_else(|| self.st.lock().unwrap().peer);
        if to != (0, 0) && !admin {
            return Err(EPERM);
        }
        if to.0 != 0 {
            return Err(ECONNREFUSED); // shortcut: also where another socket has that port
        }
        self.send(data)
    }

    /// sendto/sendmsg/write: handle each request in `data`, queue the replies.
    pub fn send(&self, data: &[u8]) -> R<usize> {
        self.port();
        let mut off = if self.proto == UEVENT { data.len() } else { 0 };
        while off + 16 <= data.len() {
            let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > data.len() {
                break; // the kernel ignores the rest (iproute2 sends zeros after a request)
            }
            let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
            let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
            let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            self.request(&data[off..off + len], ty, flags, seq);
            off += len.next_multiple_of(4);
        }
        Ok(data.len())
    }

    fn request(&self, req: &[u8], ty: u16, flags: u16, seq: u32) {
        let port = self.port();
        // types below 16 are netlink's own and ask for nothing
        let asks = ty >= 16 && flags & NLM_F_REQUEST != 0;
        let dump = asks && flags & NLM_F_DUMP != 0;
        let bodies = match (asks, self.proto) {
            (false, _) => Ok(Vec::new()),
            (_, GENERIC) => generic_answer(ty, dump, &req[16..]),
            _ => route_answer(ty, dump, &req[16..]),
        };
        let mut q = self.q.lock().unwrap();
        // struct nlmsgerr: -errno and the request, of which 0 has the header only
        let verdict = |e: i32, flags, req: &[u8]| {
            let b = [&(-e).to_le_bytes(), req].concat();
            msg(NLMSG_ERROR, flags, seq, port, &b)
        };
        let bodies = match bodies {
            Err(e) => return q.push_back(verdict(e, 0, req)),
            Ok(b) => b,
        };
        if !dump {
            for (t, b) in bodies {
                q.push_back(msg(t, 0, seq, port, &b));
            }
            if flags & NLM_F_ACK != 0 {
                q.push_back(verdict(0, NLM_F_CAPPED, &req[..16]));
            }
            return;
        }
        let mut dg = Vec::new();
        for (t, b) in bodies {
            let m = msg(t, NLM_F_MULTI, seq, port, &b);
            if !dg.is_empty() && dg.len() + m.len() > DGRAM_MAX {
                q.push_back(std::mem::take(&mut dg));
            }
            dg.extend_from_slice(&m);
        }
        // NLMSG_DONE is its own datagram, as Linux's rtnetlink dumps end
        if !dg.is_empty() {
            q.push_back(dg);
        }
        q.push_back(msg(NLMSG_DONE, NLM_F_MULTI, seq, port, &0i32.to_le_bytes()));
    }

    /// recv: one datagram -> (bytes copied, full length). Empty queue => EAGAIN.
    pub fn recv(&self, buf: &mut [u8], peek: bool) -> R<(usize, usize)> {
        let mut q = self.q.lock().unwrap();
        let d = q.front().ok_or(EAGAIN)?;
        let n = d.len().min(buf.len());
        buf[..n].copy_from_slice(&d[..n]);
        let full = d.len();
        if !peek {
            q.pop_front();
        }
        Ok((n, full))
    }

    pub fn readable(&self) -> bool {
        !self.q.lock().unwrap().is_empty()
    }

    /// What a blocking reader does before `recv`; `w`: the waiters of the open file.
    pub fn wait(&self, w: &Arc<Waiters>) -> R<()> {
        let limit = match self.st.lock().unwrap().timeouts[0] {
            0 => None,
            crate::sockopt::NOWAIT => return Ok(()),
            us => Some(std::time::Duration::from_micros(us)),
        };
        let until = crate::signal::deadline(limit);
        let _reg = w.join();
        while !self.readable() {
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            if until.is_some_and(|t| std::time::Instant::now() >= t) {
                return Err(EAGAIN);
            }
            crate::waiter::sleep(&[], until);
        }
        Ok(())
    }

    /// A datagram from the engine itself (mq_notify's cookie).
    pub fn push(&self, d: Vec<u8>) {
        self.q.lock().unwrap().push_back(d);
    }

    /// sockaddr_nl of this socket (or of the kernel, port 0, for recvfrom).
    pub fn sockaddr(port: u32) -> [u8; 12] {
        let mut a = [0u8; 12];
        a[..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
        a[4..8].copy_from_slice(&port.to_le_bytes());
        a
    }
}

/// SIOCGIF* ioctls on any socket (struct ifreq = name[16] + 24-byte union).
pub fn ifreq_ioctl(p: &crate::Process, req: u32, arg: u64) -> R<u64> {
    use crate::guest::{read_val, write, write_val};
    let m = &p.mem;
    let ifs = ifaces();
    if req == 0x8912 {
        // SIOCGIFCONF: struct ifconf {int len; pad; char *buf} -> one ifreq per IPv4 address
        let (len, buf): (i32, u64) = (read_val(m, arg)?, read_val(m, arg + 8)?);
        let mut out = Vec::new();
        for i in &ifs {
            for (a, _) in &i.addrs {
                if let IpAddr::V4(v) = a {
                    let mut r = [0u8; 40];
                    r[..i.name.len()].copy_from_slice(i.name.as_bytes());
                    r[16..18].copy_from_slice(&2u16.to_le_bytes());
                    r[20..24].copy_from_slice(&v.octets());
                    out.extend_from_slice(&r);
                }
            }
        }
        if buf != 0 {
            out.truncate((len.max(0) as usize) / 40 * 40);
            write(m, buf, &out)?;
        }
        write_val(m, arg, &(out.len() as i32))?;
        return Ok(0);
    }
    let name: [u8; 16] = read_val(m, arg)?;
    let i = if req == 0x8910 {
        // SIOCGIFNAME: by index
        let idx: i32 = read_val(m, arg + 16)?;
        ifs.iter().find(|i| i.index == idx as u32).ok_or(ENODEV)?
    } else {
        let n = name.split(|&b| b == 0).next().unwrap_or(&[]);
        ifs.iter().find(|i| i.name.as_bytes() == n).ok_or(ENODEV)?
    };
    let v4 = i.addrs.iter().find_map(|(a, p)| match a {
        IpAddr::V4(v) => Some((*v, *p)),
        _ => None,
    });
    let sin = |a: Ipv4Addr| {
        let mut s = [0u8; 16];
        s[..2].copy_from_slice(&2u16.to_le_bytes());
        s[4..8].copy_from_slice(&a.octets());
        s
    };
    let u = arg + 16;
    match req {
        0x8910 => {
            let mut n = [0u8; 16];
            n[..i.name.len()].copy_from_slice(i.name.as_bytes());
            write(m, arg, &n)?
        }
        0x8913 => write_val(m, u, &(i.flags as u16))?, // SIOCGIFFLAGS
        0x8921 => write_val(m, u, &(i.mtu as i32))?,   // SIOCGIFMTU
        0x8933 => write_val(m, u, &(i.index as i32))?, // SIOCGIFINDEX
        0x8942 => write_val(m, u, &1000i32)?,          // SIOCGIFTXQLEN
        0x8915 => write(m, u, &sin(v4.ok_or(EADDRNOTAVAIL)?.0))?, // SIOCGIFADDR
        0x8919 => {
            let (a, pf) = v4.ok_or(EADDRNOTAVAIL)?;
            write(m, u, &sin(bcast(a, pf)))? // SIOCGIFBRDADDR
        }
        0x891b => {
            let (_, pf) = v4.ok_or(EADDRNOTAVAIL)?;
            write(
                m,
                u,
                &sin(Ipv4Addr::from(!u32::from(bcast(Ipv4Addr::UNSPECIFIED, pf)))),
            )? // SIOCGIFNETMASK
        }
        0x8927 => {
            // SIOCGIFHWADDR: sockaddr {sa_family = ARPHRD, data = mac}
            let mut s = [0u8; 16];
            s[..2].copy_from_slice(&(if i.loopback { 772u16 } else { 1 }).to_le_bytes());
            let k = i.mac.len().min(14);
            s[2..2 + k].copy_from_slice(&i.mac[..k]);
            write(m, u, &s)?
        }
        0x8914 | 0x8916 | 0x8918 | 0x891a | 0x891c | 0x8922 | 0x8924 | 0x8943 => return Err(EPERM), // SIOCSIF*
        _ => return Err(EINVAL),
    }
    Ok(0)
}

/// /proc/net/dev
pub fn proc_net_dev() -> Vec<u8> {
    let mut s = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for i in ifaces() {
        s += &format!("{:>6}: {}\n", i.name, ["0"; 16].join(" "));
    }
    s.into_bytes()
}

/// /proc/net/route (IPv4, hex little-endian like the kernel)
pub fn proc_net_route() -> Vec<u8> {
    let mut s = String::from(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
    );
    let hex = |a: Ipv4Addr| format!("{:08X}", u32::from_le_bytes(a.octets()));
    for i in ifaces().iter().filter(|i| !i.loopback) {
        if let Some(g) = i.gw4 {
            s += &format!(
                "{}\t00000000\t{}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
                i.name,
                hex(g)
            );
        }
        for (a, p) in &i.addrs {
            if let IpAddr::V4(v) = a {
                let mask = Ipv4Addr::from(!u32::from(bcast(Ipv4Addr::UNSPECIFIED, *p)));
                let net = Ipv4Addr::from(u32::from(*v) & u32::from(mask));
                s += &format!(
                    "{}\t{}\t00000000\t0001\t0\t0\t0\t{}\t0\t0\t0\n",
                    i.name,
                    hex(net),
                    hex(mask)
                );
            }
        }
    }
    s.into_bytes()
}

/// The groups of `len` address bytes that sockets of this process joined.
/// shortcut: not those of other processes, and all are listed under lo.
fn joined(len: usize) -> Vec<Vec<u8>> {
    let Some(p) = crate::inotify::process() else {
        return Vec::new();
    };
    let files: Vec<_> = {
        let table = p.fds.lock().unwrap();
        table.fds.iter().flatten().map(|e| e.file.clone()).collect()
    };
    let mut all: Vec<_> = files
        .iter()
        .filter_map(|f| match &f.kind {
            crate::vfs::FileKind::Socket(s) => Some(s.groups()),
            _ => None,
        })
        .flatten()
        .filter(|g| g.len() == len)
        .collect();
    all.sort();
    all.dedup();
    all
}

/// /proc/net/igmp: every interface is in the all-hosts group, 224.0.0.1.
pub fn proc_net_igmp() -> Vec<u8> {
    let mut s = String::from("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n");
    for i in ifaces() {
        let mut groups = vec![[224, 0, 0, 1]];
        if i.loopback {
            let joined = joined(4).into_iter();
            groups.extend(joined.filter_map(|g| <[u8; 4]>::try_from(g).ok()));
        }
        s += &format!("{}\t{:<10}: {:>5}      V3\n", i.index, i.name, groups.len());
        for g in groups {
            // the address as the number it is on a little-endian machine
            let g = u32::from_le_bytes(g);
            s += &format!("\t\t\t\t{g:08X}     1 0:00000000\t\t0\n");
        }
    }
    s.into_bytes()
}

/// /proc/net/igmp6: all nodes (interface and link scope), and the solicited-node group of
/// each address.
pub fn proc_net_igmp6() -> Vec<u8> {
    let mut s = String::new();
    for i in ifaces() {
        let mut groups = vec![0xff02u128 << 112 | 1, 0xff01 << 112 | 1];
        if i.loopback {
            let joined = joined(16).into_iter().filter_map(|g| g.try_into().ok());
            groups.extend(joined.map(u128::from_be_bytes));
        }
        for (a, _) in i.addrs.iter().filter(|_| !i.loopback) {
            if let IpAddr::V6(v) = a {
                let g = 0xff02 << 112 | 0x1_ff00_0000 | u128::from(*v) & 0xff_ffff;
                if !groups.contains(&g) {
                    groups.push(g);
                }
            }
        }
        for g in groups {
            s += &format!("{:<4} {:<15} {g:032x}     1 0000000C 0\n", i.index, i.name);
        }
    }
    s.into_bytes()
}

/// /proc/net/if_inet6
pub fn proc_net_if_inet6() -> Vec<u8> {
    let mut s = String::new();
    for i in ifaces() {
        for (a, p) in &i.addrs {
            if let IpAddr::V6(v) = a {
                let scope = if v.is_loopback() {
                    0x10
                } else if v.segments()[0] & 0xffc0 == 0xfe80 {
                    0x20
                } else {
                    0
                };
                let h: String = v.octets().iter().map(|b| format!("{b:02x}")).collect();
                s += &format!("{h} {:02x} {p:02x} {scope:02x} 80 {:>8}\n", i.index, i.name);
            }
        }
    }
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_has_a_name_groups_and_a_time_limit() {
        let n = Netlink::new(42, 2, UEVENT);
        assert_eq!(n.name(false), Netlink::sockaddr(0), "not bound yet");
        assert_eq!(n.connect(Some((7, 0)), false), Err(EPERM));
        n.connect(None, false).unwrap();
        assert_eq!(n.name(false), Netlink::sockaddr(0));
        n.connect(Some((0, 0)), false).unwrap();
        assert_eq!(n.name(false), Netlink::sockaddr(42));
        assert_eq!(
            (n.bind((43, 0)), n.bind((0, 1))),
            (Err(EINVAL), Err(EINVAL))
        );
        n.bind((42, 1)).unwrap();
        let int = |v: u32| v.to_le_bytes();
        n.setopt(270, 1, &int(33), false).unwrap();
        assert_eq!(n.getopt(270, 9), Ok([int(1), int(1)].concat()));
        assert_eq!(n.setopt(270, 1, &int(65), false), Err(EINVAL));
        assert_eq!(n.setopt(270, 1, &[1], false), Err(EINVAL));
        assert_eq!(n.name(false)[8..], int(1));
        assert_eq!(n.getopt(1, 3), Ok(int(2).to_vec()));
        assert_eq!(n.send_to(b"abc", Some((0, 1)), false), Err(EPERM));
        // nobody answers, and the wait ends
        assert_eq!(n.send_to(&[0; 20], None, false), Ok(20));
        let limit = [0u64, 50_000].map(u64::to_le_bytes).concat();
        n.setopt(1, 20, &limit, false).unwrap();
        let t = std::time::Instant::now();
        assert_eq!(n.wait(&Arc::default()), Err(EAGAIN));
        assert!(t.elapsed().as_millis() >= 50);
        // what a control buffer has no room for is cut
        n.setopt(270, 3, &int(1), false).unwrap();
        assert_eq!(n.control(0), (Vec::new(), false));
        assert_eq!(n.control(64).0.len(), 24);
    }

    fn walk(d: &[u8]) -> Vec<u16> {
        let mut v = Vec::new();
        let mut off = 0;
        while off + 16 <= d.len() {
            let len = u32::from_le_bytes(d[off..off + 4].try_into().unwrap()) as usize;
            v.push(u16::from_le_bytes([d[off + 4], d[off + 5]]));
            off += len.next_multiple_of(4);
        }
        v
    }

    #[test]
    fn adapters_survive_the_broker() {
        let a = [
            ("fe80::1".parse().unwrap(), 64),
            ("10.0.0.2".parse().unwrap(), 24),
        ];
        for (mac, gw) in [
            (vec![2, 0x42, 255], Some(Ipv4Addr::new(10, 0, 0, 1))),
            (vec![], None),
        ] {
            let i = adapter(3, 1300, mac, a.to_vec(), gw);
            let b = to_wire(&i);
            let j = from_wire(3, std::str::from_utf8(&b).unwrap()).unwrap();
            assert_eq!(format!("{i:?}"), format!("{j:?}"));
        }
        assert!(from_wire(0, "1300 -0 -").is_some_and(|i| i.mac.is_empty()));
        assert!(from_wire(0, "x").is_none());
    }

    #[test]
    fn getlink_dump_ends_with_done_and_has_lo() {
        let n = Netlink::new(42, 3, ROUTE);
        let mut req = msg(RTM_GETLINK, 1 | NLM_F_DUMP, 7, 0, &[0; 16]);
        req[0] = req.len() as u8;
        n.send(&req).unwrap();
        let mut types = Vec::new();
        let mut buf = [0u8; 8192];
        while let Ok((k, full)) = n.recv(&mut buf, false) {
            assert_eq!(k, full);
            assert!(k <= DGRAM_MAX + 64);
            types.extend(walk(&buf[..k]));
        }
        assert_eq!(types.last(), Some(&NLMSG_DONE));
        assert!(types.iter().filter(|&&t| t == RTM_NEWLINK).count() >= 1);
        let lo = link(&ifaces()[0]);
        assert!(lo.windows(3).any(|w| w == b"lo\0"));
    }

    #[test]
    fn unknown_request_gets_error() {
        let n = Netlink::new(1, 3, ROUTE);
        n.send(&msg(RTM_NEWADDR, 5, 9, 0, &[0; 8])).unwrap();
        let mut buf = [0u8; 256];
        let (k, _) = n.recv(&mut buf, false).unwrap();
        assert_eq!(walk(&buf[..k]), vec![NLMSG_ERROR]);
        assert_eq!(i32::from_le_bytes(buf[16..20].try_into().unwrap()), -EPERM);
    }

    fn ask(proto: u32, ty: u16, flags: u16, body: &[u8]) -> (Vec<u16>, Vec<u8>) {
        let n = Netlink::new(1, 3, proto);
        n.send(&msg(ty, NLM_F_REQUEST | flags, 9, 0, body)).unwrap();
        let (mut types, mut all, mut buf) = (Vec::new(), Vec::new(), [0; 8192]);
        while let Ok((k, _)) = n.recv(&mut buf, false) {
            types.extend(walk(&buf[..k]));
            all.extend_from_slice(&buf[..k]);
        }
        (types, all)
    }

    #[test]
    fn a_get_finds_the_one_that_it_names() {
        let mut lo = vec![0; 16];
        attr(&mut lo, 3, b"lo\0");
        let (types, b) = ask(ROUTE, RTM_GETLINK, NLM_F_ACK, &lo);
        assert_eq!((types, b[20]), (vec![RTM_NEWLINK, NLMSG_ERROR], 1));
        lo[4] = 99; // an index goes before the name
        let e = |b: &[u8]| -i32::from_le_bytes(b[16..20].try_into().unwrap());
        assert_eq!(e(&ask(ROUTE, RTM_GETLINK, 0, &lo).1), ENODEV);
        assert_eq!(e(&ask(ROUTE, RTM_GETLINK, 0, &[0; 16]).1), EINVAL);
        // `ip neigh`: nobody
        let (types, _) = ask(ROUTE, RTM_GETNEIGH, NLM_F_DUMP, &[0; 12]);
        assert_eq!(types, [NLMSG_DONE]);

        let mut name = vec![CTRL_GETFAMILY, 1, 0, 0];
        attr(&mut name, 2, b"nl80211\0");
        assert_eq!(e(&ask(GENERIC, GENL_ID_CTRL, 0, &name).1), ENOENT);
        name.truncate(4);
        attr(&mut name, 2, b"nlctrl\0");
        assert_eq!(ask(GENERIC, GENL_ID_CTRL, 0, &name).0, [GENL_ID_CTRL]);
    }

    #[test]
    fn routes_lead_to_the_right_interface() {
        let a = vec![("10.1.2.3".parse().unwrap(), 24)];
        let gw = Some(Ipv4Addr::new(10, 1, 2, 1));
        let ifs = [ifaces().remove(0), adapter(0, 1500, vec![0; 6], a, gw)];
        let to = |ip: [u8; 4]| {
            let mut b = vec![2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            attr(&mut b, 1, &ip);
            let b = one_route(&b, &ifs).unwrap().remove(0).1;
            let ip = |ty| find(&b[12..], ty).map(|b| b.to_vec());
            (
                b[7],
                int(find(&b[12..], 4).unwrap(), 0).unwrap(),
                ip(7),
                ip(5),
            )
        };
        let me = Some(vec![10, 1, 2, 3]);
        assert_eq!(to([127, 0, 0, 1]), (2, 1, Some(vec![127, 0, 0, 1]), None));
        assert_eq!(to([10, 1, 2, 3]), (2, 1, me.clone(), None));
        assert_eq!(to([10, 1, 2, 9]), (1, 2, me.clone(), None));
        assert_eq!(to([8, 8, 8, 8]), (1, 2, me, Some(vec![10, 1, 2, 1])));
    }
}
