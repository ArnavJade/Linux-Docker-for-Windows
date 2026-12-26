//! Bridge networking (`--network bridge|none`, `-p`) without a network stack of our
//! own. A container's address 172.B.C.D (B = 17..=31, Docker's pools) stands for the
//! Windows loopback address 127.B.C.D: the socket layer (net.rs) translates every
//! sockaddr crossing the guest boundary. So containers listen on the same port without
//! a conflict, reach each other by address, and nothing listens on the LAN.
//!
//!   guest                         host
//!   127.0.0.0/8, 0.0.0.0, own IP  127.B.C.D (own)
//!   172.B'.C'.D'                  127.B'.C'.D'
//!   172.B.0.1 (gateway)           127.0.0.1: services of the Windows host
//!   127.0.0.11:53 (Docker's DNS)  127.(B+128).C.D:53, served by winlinux-dockerd
//!   anything else                 unchanged (NAT-like, the host's own stack), also
//!                                 172.B'.x.x outside our own /16 that no container has:
//!                                 real networks use these addresses too
//!
//! Isolation: `connect` and `sendto` refuse the address of a container that shares no
//! network with ours (`Members`), and a port it bound on its 127.0.0.1 (ports.rs). This
//! check runs in the sender's engine: it keeps honest programs apart, not hostile ones.
//! IPv6 exists only as `::`, `::1` and v4-mapped addresses.
use crate::R;
use engine_abi::errno::*;
use engine_vfs::named::OpenMutexW;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

/// `172.B.C.D`, or `none:172.B.C.D` for `--network none`. In the environment so that
/// forked children and `winlinux exec` share it.
const ENV: &str = "WINLINUX_NET";
const POOLS: std::ops::RangeInclusive<u8> = 17..=31;
const V4_MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

#[derive(Clone, Copy, Debug)]
pub struct Net {
    /// The container's address as it sees it.
    pub ip: Ipv4Addr,
    /// `--network none`: loopback only.
    pub none: bool,
}

/// This container's network; None = the host's (`--network host`).
pub fn net() -> Option<&'static Net> {
    static NET: OnceLock<Option<Net>> = OnceLock::new();
    NET.get_or_init(|| parse(&std::env::var(ENV).ok()?))
        .as_ref()
}

fn parse(v: &str) -> Option<Net> {
    let (none, ip) = match v.strip_prefix("none:") {
        Some(ip) => (true, ip),
        None => (false, v),
    };
    let ip: Ipv4Addr = ip.parse().ok()?;
    is_internal(ip).then_some(Net { ip, none })
}

/// Joins this process (and its children) to the network `v` (see `ENV`). Call before
/// any guest runs.
pub fn configure(v: &str) -> Result<(), String> {
    parse(v).ok_or_else(|| format!("invalid container address: {v} (172.17-31.x.x)"))?;
    // SAFETY: SetEnvironmentVariableW is thread-safe; nothing here reads the C environment.
    unsafe { std::env::set_var(ENV, v) };
    Ok(())
}

/// A machine-wide (logon session) name owned while this lives.
pub struct Claim(pub(crate) usize);

impl Drop for Claim {
    fn drop(&mut self) {
        // SAFETY: a mutex handle owned by this value.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0 as _) };
    }
}

fn own(kind: &str, ip: Ipv4Addr) -> Option<Claim> {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    let name: Vec<u16> = format!("Local\\winlinux-{kind}-{ip}")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: creates a named mutex; GetLastError directly after it.
    let (h, exists) = unsafe {
        let h = engine_vfs::named::CreateMutexW(engine_vfs::sandbox::shared(), 0, name.as_ptr());
        (h, GetLastError() == ERROR_ALREADY_EXISTS)
    };
    let c = (!h.is_null()).then(|| Claim(h as usize))?;
    (!exists).then_some(c)
}

/// Reserves `ip` for the life of this process; false if a live container has it.
pub fn claim(ip: Ipv4Addr) -> bool {
    own("ip", ip).map(std::mem::forget).is_some()
}

/// A daemon's hold on the address of a container it is about to run: None if a live
/// container or another daemon has it. The container itself still `claim`s it.
pub fn reserve(ip: Ipv4Addr) -> Option<Claim> {
    let r = own("ip-reserved", ip)?;
    own("ip", ip).map(|_| r)
}

/// The networks of the container with address `ip`, for all containers to read: a named
/// section that lives as long as this. winlinux-dockerd makes it; a container without one is
/// in the network of its /16.
pub struct Members {
    _section: Claim,
    view: usize,
}

const MEMBERS_SIZE: usize = 4096;

fn members_name(ip: Ipv4Addr) -> Vec<u16> {
    engine_vfs::sandbox::wide(format!("Local\\winlinux-nets-{ip}"))
}

impl Members {
    pub fn publish(ip: Ipv4Addr, nets: &[NetRef]) -> Option<Members> {
        use engine_vfs::named::CreateFileMappingW;
        use windows_sys::Win32::System::Memory::*;
        // SAFETY: a named pagefile section and a view of it, both owned by the result.
        let m = unsafe {
            let h = CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                engine_vfs::sandbox::shared(),
                PAGE_READWRITE,
                0,
                MEMBERS_SIZE as u32,
                members_name(ip).as_ptr(),
            );
            if h.is_null() {
                return None;
            }
            let section = Claim(h as usize);
            let v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, MEMBERS_SIZE);
            (!v.Value.is_null()).then_some(Members {
                _section: section,
                view: v.Value as usize,
            })?
        };
        m.set(nets);
        Some(m)
    }

    /// `docker network connect` and `disconnect` change it while the container runs.
    pub fn set(&self, nets: &[NetRef]) {
        let mut s = String::from("\n");
        for n in nets {
            s += if n.internal { "!" } else { "" };
            s += &n.id;
            s.push('\n');
        }
        // SAFETY: our own view of MEMBERS_SIZE bytes; the length is written last.
        // shortcut: at most 62 networks of 64-character ids fit, the rest is dropped.
        unsafe {
            let n = s.len().min(MEMBERS_SIZE - 4);
            let len = &*(self.view as *const std::sync::atomic::AtomicU32);
            len.store(0, std::sync::atomic::Ordering::SeqCst);
            std::ptr::copy_nonoverlapping(s.as_ptr(), (self.view + 4) as *mut u8, n);
            len.store(n as u32, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl Drop for Members {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::*;
        // SAFETY: unmaps our own view.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as _,
            })
        };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetRef {
    pub id: String,
    /// Has no way to the outside (`docker network create --internal`).
    pub internal: bool,
}

/// The networks of the container with address `ip`.
fn networks(ip: Ipv4Addr) -> Vec<NetRef> {
    use engine_vfs::named::OpenFileMappingW;
    use windows_sys::Win32::System::Memory::*;
    let read = || {
        // SAFETY: a named section of MEMBERS_SIZE bytes, copied out before it is unmapped.
        unsafe {
            let h = OpenFileMappingW(FILE_MAP_READ, 0, members_name(ip).as_ptr());
            if h.is_null() {
                return None;
            }
            let _h = Claim(h as usize);
            let v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, MEMBERS_SIZE);
            if v.Value.is_null() {
                return None;
            }
            let len = &*(v.Value as *const std::sync::atomic::AtomicU32);
            let mut n = 0;
            for _ in 0..1000 {
                n = len.load(std::sync::atomic::Ordering::SeqCst) as usize;
                if n != 0 {
                    break;
                }
                std::thread::yield_now(); // being written
            }
            let mut b = vec![0u8; n.min(MEMBERS_SIZE - 4)];
            let from = (v.Value as *const u8).add(4);
            std::ptr::copy_nonoverlapping(from, b.as_mut_ptr(), b.len());
            UnmapViewOfFile(v);
            Some(String::from_utf8_lossy(&b).into_owned())
        }
    };
    match read() {
        Some(s) => s
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| NetRef {
                id: l.trim_start_matches('!').to_string(),
                internal: l.starts_with('!'),
            })
            .collect(),
        None => vec![NetRef {
            id: format!("172.{}", ip.octets()[1]),
            internal: false,
        }],
    }
}

/// May the container `me` talk to the container `to`, or (None) to the outside?
fn allowed(me: Ipv4Addr, to: Option<Ipv4Addr>) -> bool {
    let mine = networks(me);
    match to {
        Some(ip) => networks(ip)
            .iter()
            .any(|n| mine.iter().any(|m| m.id == n.id)),
        None => mine.iter().any(|n| !n.internal),
    }
}

/// `allowed` for this process's container, remembered for a second: datagrams ask each time.
fn may_reach(me: Ipv4Addr, to: Option<Ipv4Addr>) -> bool {
    type Seen = std::collections::HashMap<Option<Ipv4Addr>, (bool, std::time::Instant)>;
    static SEEN: std::sync::Mutex<Option<Seen>> = std::sync::Mutex::new(None);
    let mut g = SEEN.lock().unwrap();
    let seen = g.get_or_insert_default();
    if let Some((ok, at)) = seen.get(&to)
        && at.elapsed() < std::time::Duration::from_secs(1)
    {
        return *ok;
    }
    let ok = allowed(me, to);
    if seen.len() > 1000 {
        seen.clear();
    }
    seen.insert(to, (ok, std::time::Instant::now()));
    ok
}

/// Does a live container have `ip`?
fn claimed(ip: Ipv4Addr) -> bool {
    held(&format!("Local\\winlinux-ip-{ip}"))
}

/// Holds `name` along with whoever else holds it.
pub(crate) fn hold(name: &str) -> Option<Claim> {
    let name = engine_vfs::sandbox::wide(name);
    // SAFETY: NUL-terminated name; the handle is closed by the Claim.
    let h =
        unsafe { engine_vfs::named::CreateMutexW(engine_vfs::sandbox::shared(), 0, name.as_ptr()) };
    (!h.is_null()).then(|| Claim(h as usize))
}

/// Does anyone hold `name`?
pub(crate) fn held(name: &str) -> bool {
    use windows_sys::Win32::System::Threading::SYNCHRONIZATION_SYNCHRONIZE;
    let name = engine_vfs::sandbox::wide(name);
    // SAFETY: NUL-terminated name; the handle is closed by the Claim.
    let h = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
    !h.is_null() && {
        drop(Claim(h as usize));
        true
    }
}

/// Is 172.`b`.0.0/16 free of the host's own networks? Containers there could not reach
/// those (a phone hotspot is 172.20.10.0/28).
pub fn pool_free(b: u8) -> bool {
    let host = crate::netlink::adapters();
    let mut nets = host.iter().flat_map(|i| &i.addrs);
    nets.all(|&(ip, prefix)| match ip {
        std::net::IpAddr::V4(ip) => !overlaps(b, ip, prefix),
        _ => true,
    })
}

fn overlaps(b: u8, ip: Ipv4Addr, prefix: u8) -> bool {
    let pool = u32::from(Ipv4Addr::new(172, b, 0, 0));
    let mask = u32::MAX.checked_shl(32 - prefix.min(16) as u32);
    (pool ^ u32::from(ip)) & mask.unwrap_or(0) == 0
}

/// A free address for a container started without winlinux-dockerd's address management.
pub fn allocate() -> Option<Ipv4Addr> {
    // 172.30, or from the top if the host is in there; dockerd's networks start at 18
    let b = [30, 31, 29].into_iter().find(|&b| pool_free(b))?;
    (2..=254)
        .map(|d| Ipv4Addr::new(172, b, 0, d))
        .find(|&ip| claim(ip))
}

fn is_internal(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 172 && POOLS.contains(&o[1])
}

impl Net {
    /// The container's address on the Windows side.
    pub fn host_ip(&self) -> Ipv4Addr {
        let [_, b, c, d] = self.ip.octets();
        Ipv4Addr::new(127, b, c, d)
    }

    /// Where 127.0.0.11:53 is served for this container.
    pub fn dns_ip(&self) -> Ipv4Addr {
        let [_, b, c, d] = self.ip.octets();
        Ipv4Addr::new(127, b + 128, c, d)
    }

    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::new(172, self.ip.octets()[1], 0, 1)
    }

    fn dest(&self, ip: Ipv4Addr, port: u16) -> R<Ipv4Addr> {
        let [_, b, c, d] = ip.octets();
        Ok(if ip == Ipv4Addr::new(127, 0, 0, 11) && port == 53 {
            self.dns_ip()
        } else if ip.is_loopback() || ip.is_unspecified() || ip == self.ip {
            self.host_ip()
        } else if self.none {
            return Err(ENETUNREACH);
        } else if ip == self.gateway() {
            Ipv4Addr::LOCALHOST // also in an internal network, as with Docker
        } else if is_internal(ip) && (b == self.ip.octets()[1] || claimed(ip)) {
            // Docker drops the packets and the caller waits for minutes: say it at once
            if !may_reach(self.ip, Some(ip)) {
                return Err(EHOSTUNREACH);
            }
            Ipv4Addr::new(127, b, c, d)
        } else if !may_reach(self.ip, None) {
            return Err(ENETUNREACH);
        } else {
            ip
        })
    }

    /// A peer's Windows-side address as the guest sees it.
    pub fn peer(&self, ip: Ipv4Addr) -> Ipv4Addr {
        let [a, b, c, d] = ip.octets();
        if ip == self.host_ip() {
            Ipv4Addr::LOCALHOST
        } else if ip == Ipv4Addr::LOCALHOST {
            self.gateway()
        } else if a == 127 && POOLS.contains(&b) {
            Ipv4Addr::new(172, b, c, d)
        } else if a == 127 && b >= 128 && POOLS.contains(&(b - 128)) {
            Ipv4Addr::new(127, 0, 0, 11)
        } else {
            ip
        }
    }

    /// A local Windows-side address as the guest sees it.
    fn local(&self, ip: Ipv4Addr) -> Ipv4Addr {
        if ip.is_unspecified() { ip } else { self.ip }
    }
}

/// The IPv4 address in a sockaddr_in or (v4-mapped, `::`, `::1`) sockaddr_in6.
pub fn ip_of(a: &[u8]) -> Option<Ipv4Addr> {
    let v4 = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    if a.first() == Some(&2) {
        return a.get(4..8).map(v4);
    }
    let ip = a.get(8..24)?;
    match (&ip[..12], &ip[12..]) {
        (p, v) if p == V4_MAPPED => Some(v4(v)),
        (p, [0, 0, 0, 0]) if p == [0; 12] => Some(Ipv4Addr::UNSPECIFIED),
        (p, [0, 0, 0, 1]) if p == [0; 12] => Some(Ipv4Addr::LOCALHOST),
        _ => None,
    }
}

/// `a` (Windows family numbers) with its address replaced.
pub fn with_ip(mut a: Vec<u8>, ip: Ipv4Addr) -> Vec<u8> {
    if a[0] == 2 {
        a[4..8].copy_from_slice(&ip.octets());
    } else if !(ip.is_unspecified() && a[8..24] == [0; 16]) {
        a[8..20].copy_from_slice(&V4_MAPPED);
        a[20..24].copy_from_slice(&ip.octets());
    }
    a
}

pub fn port_of(a: &[u8]) -> u16 {
    u16::from_be_bytes([a[2], a[3]])
}

pub fn with_port(mut a: Vec<u8>, port: u16) -> Vec<u8> {
    a[2..4].copy_from_slice(&port.to_be_bytes());
    a
}

/// Destination sockaddr (connect, sendto) -> Windows side.
pub fn dest(a: Vec<u8>, udp: bool) -> R<Vec<u8>> {
    let Some(n) = net() else { return Ok(a) };
    let side = match crate::ports::Side::of(&a) {
        // 0.0.0.0 and `::` as a destination are the loopback address
        crate::ports::Side::Any if a[0] == 2 => crate::ports::Side::Loopback4,
        crate::ports::Side::Any => crate::ports::Side::Loopback6,
        s => s,
    };
    let a = dest_in(n, a)?;
    let Some(ip) = ip_of(&a).filter(|&ip| is_container(ip)) else {
        return Ok(a);
    };
    let port = port_of(&a);
    match crate::ports::real(udp, ip, port, side) {
        Some(real) => Ok(with_port(a, real)),
        // an unnamed socket's port: not registered
        None if udp && crate::ports::sides(udp, ip, port).next().is_none() => Ok(a),
        None => Err(ECONNREFUSED), // or only on another address
    }
}

/// 127.B.C.D of some container.
pub(crate) fn is_container(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 127 && POOLS.contains(&o[1])
}

/// `a` (Windows side) with its Windows port replaced by the container's.
fn guest_port(a: Vec<u8>, udp: bool) -> Vec<u8> {
    match ip_of(&a) {
        Some(ip) if is_container(ip) => {
            let p = crate::ports::guest(udp, ip, port_of(&a));
            with_port(a, p)
        }
        _ => a,
    }
}

/// `dest` for what has no ports.
pub(crate) fn dest_ip(a: Vec<u8>) -> R<Vec<u8>> {
    match net() {
        Some(n) => dest_in(n, a),
        None => Ok(a),
    }
}

/// Is there anybody at this address, which `dest` takes to Windows' loopback?
pub(crate) fn lives(ip: Ipv4Addr) -> bool {
    match net() {
        Some(n) => ip.is_loopback() || ip == n.ip || ip == n.gateway() || claimed(ip),
        None => true,
    }
}

fn dest_in(n: &Net, a: Vec<u8>) -> R<Vec<u8>> {
    if a.len() < 8 || a[0] == 0 {
        return Ok(a); // AF_UNSPEC
    }
    let ip = ip_of(&a).ok_or(ENETUNREACH)?; // no IPv6 route, like Docker's default bridge
    let ip = n.dest(ip, port_of(&a))?;
    Ok(with_ip(a, ip))
}

/// Peer sockaddr (accept, recvfrom, getpeername) -> guest side.
pub fn peer(a: Vec<u8>, udp: bool) -> Vec<u8> {
    match (net(), ip_of(&a)) {
        (Some(n), Some(ip)) => with_ip(guest_port(a, udp), n.peer(ip)),
        _ => a,
    }
}

/// getpeername: as `peer`, but a socket of this same container has the address that it was bound
/// to, not always 127.0.0.1.
pub fn called(raw: Vec<u8>, udp: bool) -> Vec<u8> {
    use crate::ports::Side;
    let a = peer(raw.clone(), udp);
    let Some(n) = net().filter(|n| ip_of(&raw) == Some(n.host_ip())) else {
        return a;
    };
    let side = crate::ports::sides(udp, n.host_ip(), port_of(&a)).find(|s| s.1 == port_of(&raw));
    match side {
        Some((Side::Own, _)) => with_ip(a, n.ip),
        Some((Side::Loopback6, _)) if a[0] != 2 => {
            let mut a = a;
            a[8..24].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            a
        }
        _ => a,
    }
}

/// Local sockaddr (getsockname without a remembered bind address) -> guest side.
/// `own_peer`: the socket is connected to this same container.
pub fn local(a: Vec<u8>, own_peer: bool, udp: bool) -> Vec<u8> {
    match (net(), ip_of(&a)) {
        (Some(_), Some(_)) if own_peer => with_ip(guest_port(a, udp), Ipv4Addr::LOCALHOST),
        (Some(n), Some(ip)) => with_ip(guest_port(a, udp), n.local(ip)),
        _ => a,
    }
}

/// bind address -> Windows side. An unnamed UDP socket (0.0.0.0:0) keeps the real
/// wildcard, so it can send both inside and outside.
/// shortcut: a socket bound to a fixed port on 0.0.0.0 lives on the container's
/// loopback address, so it cannot itself send to the outside (DNS forwarders that
/// query from port 53), until binds are split per destination.
pub fn bind(a: Vec<u8>, udp: bool) -> R<Vec<u8>> {
    match net() {
        Some(n) => bind_in(n, a, udp),
        None => Ok(a),
    }
}

fn bind_in(n: &Net, a: Vec<u8>, udp: bool) -> R<Vec<u8>> {
    let ip = ip_of(&a).ok_or(EADDRNOTAVAIL)?;
    if udp && ip.is_unspecified() && port_of(&a) == 0 {
        return Ok(a);
    }
    if ip.is_unspecified() || ip.is_loopback() || ip == n.ip {
        return Ok(with_ip(a, n.host_ip()));
    }
    Err(EADDRNOTAVAIL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_one_owner() {
        let ip = Ipv4Addr::new(172, 31, 255, 248);
        let r = reserve(ip).unwrap();
        assert!(reserve(ip).is_none());
        assert!(claim(ip)); // the reserved container itself
        drop(r);
        assert!(reserve(ip).is_none() && !claim(ip));
    }

    fn v4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut a = vec![2, 0];
        a.extend(port.to_be_bytes());
        a.extend(ip);
        a.resize(16, 0);
        a
    }

    #[test]
    fn pools_avoid_the_hosts_networks() {
        let ip = |s: &str| s.parse().unwrap();
        assert!(overlaps(20, ip("172.20.10.2"), 28));
        assert!(!overlaps(21, ip("172.20.10.2"), 28));
        assert!(overlaps(21, ip("172.16.5.1"), 12));
        assert!(!overlaps(17, ip("192.168.1.2"), 24));
        assert!(overlaps(17, ip("1.2.3.4"), 0));
    }

    #[test]
    fn addresses_map_both_ways() {
        let n = parse("172.18.3.4").unwrap();
        let out = |ip, port| dest_in(&n, v4(ip, port)).map(|a| ip_of(&a).unwrap().octets());
        assert_eq!(out([127, 0, 0, 1], 80), Ok([127, 18, 3, 4]));
        assert_eq!(out([172, 18, 3, 4], 80), Ok([127, 18, 3, 4]));
        assert_eq!(out([172, 18, 0, 9], 80), Ok([127, 18, 0, 9]));
        assert_eq!(out([172, 18, 0, 1], 80), Ok([127, 0, 0, 1]));
        assert_eq!(out([127, 0, 0, 11], 53), Ok([127, 146, 3, 4]));
        assert_eq!(out([8, 8, 8, 8], 53), Ok([8, 8, 8, 8]));
        // another pool: a container's address or one of the host's network
        let other = Ipv4Addr::new(172, 31, 255, 247);
        assert_eq!(out(other.octets(), 53), Ok(other.octets()));
        assert!(claim(other));
        assert_eq!(out(other.octets(), 53), Err(EHOSTUNREACH)); // of another network
        for (host, guest) in [
            ([127, 18, 3, 4], [127, 0, 0, 1]),
            ([127, 0, 0, 1], [172, 18, 0, 1]),
            ([127, 18, 0, 9], [172, 18, 0, 9]),
            ([127, 146, 3, 4], [127, 0, 0, 11]),
            ([8, 8, 8, 8], [8, 8, 8, 8]),
        ] {
            assert_eq!(n.peer(host.into()).octets(), guest);
        }
        // `::` and `::1` become v4-mapped; a global IPv6 address has no route
        let mut any6 = vec![23, 0, 0, 80];
        any6.resize(28, 0);
        let w = bind_in(&n, any6.clone(), false).unwrap();
        assert_eq!(
            (&w[8..20], &w[20..24]),
            (&V4_MAPPED[..], &[127, 18, 3, 4][..])
        );
        any6[8] = 0x20;
        assert_eq!(dest_in(&n, any6), Err(ENETUNREACH));
        // unnamed UDP keeps the wildcard; foreign addresses cannot be bound
        assert_eq!(bind_in(&n, v4([0; 4], 0), true), Ok(v4([0; 4], 0)));
        assert_eq!(bind_in(&n, v4([10, 0, 0, 1], 1), false), Err(EADDRNOTAVAIL));
        // networks: a container without a list is in that of its /16
        let nets = |l: &[&str]| -> Vec<NetRef> {
            let r = |s: &&str| NetRef {
                id: s.trim_start_matches('!').into(),
                internal: s.starts_with('!'),
            };
            l.iter().map(r).collect()
        };
        let far = Ipv4Addr::new(172, 31, 255, 246);
        assert!(claim(far));
        assert!(!allowed(n.ip, Some(far)));
        assert_eq!(networks(far), nets(&["172.31"]));
        let (a, b) = (
            Ipv4Addr::new(172, 31, 254, 1),
            Ipv4Addr::new(172, 29, 254, 1),
        );
        let ma = Members::publish(a, &nets(&["!back"])).unwrap();
        let _mb = Members::publish(b, &nets(&["front", "back"])).unwrap();
        assert_eq!(networks(b), nets(&["front", "back"]));
        assert!(allowed(a, Some(b)));
        assert!(!allowed(a, None), "internal network");
        assert!(!allowed(a, Some(far)));
        ma.set(&nets(&["other"]));
        assert!(!allowed(a, Some(b)) && allowed(a, None));

        let none = parse("none:172.30.0.2").unwrap();
        assert_eq!(dest_in(&none, v4([8, 8, 8, 8], 53)), Err(ENETUNREACH));
        assert!(dest_in(&none, v4([127, 0, 0, 1], 53)).is_ok());
        assert!(parse("10.0.0.1").is_none());
    }
}
