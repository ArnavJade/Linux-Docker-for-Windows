//! Synthesized NETLINK_ROUTE (S3-02): AF_NETLINK sockets answer RTM_GETLINK,
//! RTM_GETADDR and RTM_GETROUTE dumps from the host's adapters (host networking,
//! D21), so getifaddrs (node `os.networkInterfaces()`, python, `ip addr`,
//! `ip route`) works. Replies are queued at send time and read back as
//! datagrams of at most ~4 KiB of whole messages, like the kernel's dump skbs.
//! The same interface list feeds /proc/net/{dev,route,if_inet6}.
//! shortcut: no multicast groups / change notifications, no RTM_NEW*/DEL*
//! (they get EPERM like an unprivileged container), IPv4 routes only.
use crate::R;
use crate::waiter::Waiters;
use engine_abi::errno::*;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

pub const AF_NETLINK: u64 = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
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
    pub port: u32,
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
    attr(&mut b, 16, &[6]); // IFLA_OPERSTATE = UP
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

impl Netlink {
    pub fn new(pid: u32) -> Netlink {
        Netlink {
            q: Mutex::new(VecDeque::new()),
            port: pid,
        }
    }

    /// sendto/sendmsg/write: handle each request in `data`, queue the replies.
    pub fn send(&self, data: &[u8]) -> R<usize> {
        let mut off = 0;
        while off + 16 <= data.len() {
            let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > data.len() {
                break; // the kernel ignores the rest (iproute2 sends zeros after a request)
            }
            let ty = u16::from_le_bytes([data[off + 4], data[off + 5]]);
            let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
            let seq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            let fam = data.get(off + 16).copied().unwrap_or(0);
            self.request(&data[off..off + len], ty, flags, seq, fam);
            off += len.next_multiple_of(4);
        }
        Ok(data.len())
    }

    fn request(&self, req: &[u8], ty: u16, flags: u16, seq: u32, fam: u8) {
        let port = self.port;
        let bodies: Vec<(u16, Vec<u8>)> = match ty {
            RTM_GETLINK => ifaces().iter().map(|i| (RTM_NEWLINK, link(i))).collect(),
            RTM_GETADDR => {
                // the kernel dumps every IPv4 address, then every IPv6 one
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
            RTM_GETROUTE if fam != 10 => routes(&ifaces())
                .into_iter()
                .map(|b| (RTM_NEWROUTE, b))
                .collect(),
            RTM_GETROUTE => Vec::new(),
            _ => {
                // Anything else (RTM_NEW*/DEL*): EPERM, like an unprivileged container.
                let err = if ty >= 16 && ty % 4 <= 1 {
                    -EPERM
                } else {
                    -EOPNOTSUPP
                };
                let mut b = err.to_le_bytes().to_vec();
                b.extend_from_slice(&req[..16]);
                self.q
                    .lock()
                    .unwrap()
                    .push_back(msg(NLMSG_ERROR, 0, seq, port, &b));
                return;
            }
        };
        let mut q = self.q.lock().unwrap();
        if flags & NLM_F_DUMP == 0 {
            // a single GET: first match (or ENODEV), then the ack if asked
            match bodies.first() {
                Some((t, b)) => q.push_back(msg(*t, 0, seq, port, b)),
                None => {
                    let mut b = (-ENODEV).to_le_bytes().to_vec();
                    b.extend_from_slice(&req[..16]);
                    q.push_back(msg(NLMSG_ERROR, 0, seq, port, &b));
                    return;
                }
            }
            if flags & NLM_F_ACK != 0 {
                let mut b = 0i32.to_le_bytes().to_vec();
                b.extend_from_slice(&req[..16]);
                q.push_back(msg(NLMSG_ERROR, 0, seq, port, &b));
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
        let _reg = w.join();
        while !self.readable() {
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            crate::waiter::sleep(&[], None);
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
        let n = Netlink::new(42);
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
        let n = Netlink::new(1);
        n.send(&msg(RTM_NEWADDR, 5, 9, 0, &[0; 8])).unwrap();
        let mut buf = [0u8; 256];
        let (k, _) = n.recv(&mut buf, false).unwrap();
        assert_eq!(walk(&buf[..k]), vec![NLMSG_ERROR]);
        assert_eq!(i32::from_le_bytes(buf[16..20].try_into().unwrap()), -EPERM);
    }
}
