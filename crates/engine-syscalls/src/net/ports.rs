//! Ports bound inside bridge containers, visible to every process of this logon session.
//! Each bound (address, port) owns a 4-byte named section holding the Windows port behind
//! it; the section lives as long as a socket keeps its handle. That gives three things:
//! * a container can bind a port that a Windows service holds on 0.0.0.0 (PostgreSQL,
//!   SMB, ...): the socket gets another Windows port, and connectors look it up;
//! * a connection to a container port nobody listens on is refused, instead of reaching
//!   that Windows service;
//! * 127.0.0.1, ::1 and the container's own address, which are one address on the Windows
//!   side, can each have a socket on the same port (`Side`), as Java servers do.
//!
//! shortcut: a connection that outlives a remapped listener shows the Windows port in
//! getsockname, until accepted sockets carry the registration too.
use engine_vfs::named::{CreateFileMappingW, OpenFileMappingW};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::SeqCst;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::*;

/// Which of a container's addresses a socket is bound to, or somebody calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// 0.0.0.0 or `::`
    Any,
    Loopback4,
    Loopback6,
    /// 172.B.C.D: the only one, with `Any`, that others can call.
    Own,
}
use Side::*;

impl Side {
    /// For the address of a bind(), or for one inside the container that is called.
    pub fn of(guest: &[u8]) -> Side {
        let v6 = guest.first() != Some(&2);
        match crate::bridge::ip_of(guest) {
            Some(ip) if ip.is_unspecified() => Any,
            // `::1`; an IPv4 address in a v6 socket has ffff before it
            Some(ip) if ip.is_loopback() && v6 && guest[18..20] == [0, 0] => Loopback6,
            Some(ip) if ip.is_loopback() => Loopback4,
            _ => Own,
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Any => "port",
            Loopback4 => "port.lo4",
            Loopback6 => "port.lo6",
            Own => "port.own",
        }
    }
}

/// Keeps a port registered while it lives.
pub struct Reg {
    /// The port as the guest knows it.
    pub guest: u16,
    pub(crate) handles: Vec<usize>,
}

impl Drop for Reg {
    fn drop(&mut self) {
        for &h in &self.handles {
            // SAFETY: section handles owned by this value.
            unsafe { CloseHandle(h as _) };
        }
    }
}

fn name(kind: &str, udp: bool, ip: Ipv4Addr, port: u16) -> Vec<u16> {
    let proto = if udp { "udp" } else { "tcp" };
    format!(r"Local\winlinux-{kind}-{proto}-{ip}-{port}")
        .encode_utf16()
        .chain([0])
        .collect()
}

fn get(name: &[u16]) -> Option<u32> {
    // SAFETY: NUL-terminated name; the view is 4 readable bytes until unmapped.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_READ, 0, name.as_ptr());
        if h.is_null() {
            return None;
        }
        let v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 4);
        CloseHandle(h);
        if v.Value.is_null() {
            return None;
        }
        let cell = v.Value as *const std::sync::atomic::AtomicU32;
        let mut port = 0;
        for _ in 0..1000 {
            port = (*cell).load(SeqCst);
            if port != 0 {
                break;
            }
            std::thread::yield_now(); // created, value not stored yet
        }
        UnmapViewOfFile(v);
        (port != 0).then_some(port)
    }
}

fn put(name: &[u16], value: u32) -> Option<usize> {
    // SAFETY: as in `get`, with a section we create (or one that already says the same).
    unsafe {
        let h = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            engine_vfs::sandbox::shared(),
            PAGE_READWRITE,
            0,
            4,
            name.as_ptr(),
        );
        if h.is_null() {
            return None;
        }
        let v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 4);
        if !v.Value.is_null() {
            let cell = v.Value as *const std::sync::atomic::AtomicU32;
            (*cell).store(value, SeqCst);
            UnmapViewOfFile(v);
        }
        Some(h as usize)
    }
}

/// Registers `guest` on `ip` (Windows side, 127.B.C.D) as served by Windows port `real`.
pub fn register(udp: bool, ip: Ipv4Addr, guest: u16, real: u16, side: Side) -> Reg {
    let mut handles: Vec<usize> = put(&name(side.kind(), udp, ip, guest), real as u32)
        .into_iter()
        .collect();
    if guest != real {
        handles.extend(put(&name("real", udp, ip, real), guest as u32));
    }
    Reg { guest, handles }
}

fn on(udp: bool, ip: Ipv4Addr, guest: u16, side: Side) -> Option<u16> {
    get(&name(side.kind(), udp, ip, guest)).map(|v| v as u16)
}

/// Windows port behind the container port `ip`:`guest` for who calls `side`; None = nobody
/// bound it there.
pub fn real(udp: bool, ip: Ipv4Addr, guest: u16, side: Side) -> Option<u16> {
    let on = |s| on(udp, ip, guest, s);
    on(side).or_else(|| (side != Any).then(|| on(Any)).flatten())
}

/// Windows port of a socket that keeps another one from binding `side`: one of them has all
/// addresses, or both have the same.
pub fn in_the_way(udp: bool, ip: Ipv4Addr, guest: u16, side: Side) -> Option<u16> {
    match side {
        Any => sides(udp, ip, guest).next().map(|s| s.1),
        _ => real(udp, ip, guest, side),
    }
}

/// Where `guest` is bound, and the Windows port behind it.
pub fn sides(udp: bool, ip: Ipv4Addr, guest: u16) -> impl Iterator<Item = (Side, u16)> {
    [Any, Loopback4, Loopback6, Own]
        .into_iter()
        .filter_map(move |s| Some((s, on(udp, ip, guest, s)?)))
}

/// Does a live socket of the container at `ip` hold the Windows port `real`?
pub(crate) fn registered(udp: bool, ip: Ipv4Addr, real: u16) -> bool {
    sides(udp, ip, guest(udp, ip, real)).any(|s| s.1 == real)
}

/// Container port served by the Windows port `ip`:`real`.
pub fn guest(udp: bool, ip: Ipv4Addr, real: u16) -> u16 {
    get(&name("real", udp, ip, real)).map_or(real, |v| v as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registration_lives_as_long_as_its_handles() {
        let ip = Ipv4Addr::new(127, 31, 255, 250);
        let real = |udp, ip, port| real(udp, ip, port, Own);
        assert_eq!(real(false, ip, 80), None);
        let a = register(false, ip, 80, 5000, Any);
        let b = register(false, ip, 80, 5000, Any); // a forked child's copy
        drop(a);
        assert!(registered(false, ip, 5000) && !registered(false, ip, 80));
        assert_eq!(
            (real(false, ip, 80), guest(false, ip, 5000)),
            (Some(5000), 80)
        );
        assert_eq!((real(true, ip, 80), guest(false, ip, 81)), (None, 81));
        drop(b);
        assert_eq!((real(false, ip, 80), guest(false, ip, 5000)), (None, 5000));
        assert!(!registered(false, ip, 5000));
    }

    #[test]
    fn each_address_has_its_own_ports() {
        let ip = Ipv4Addr::new(127, 31, 255, 249);
        let _lo6 = register(false, ip, 80, 80, Loopback6);
        let own = register(false, ip, 80, 5001, Own);
        let real = |side| real(false, ip, 80, side);
        let blocks = |side| in_the_way(false, ip, 80, side);
        assert_eq!((real(Loopback6), real(Own)), (Some(80), Some(5001)));
        assert_eq!((real(Loopback4), blocks(Loopback4)), (None, None));
        assert_eq!((blocks(Loopback6), blocks(Own)), (Some(80), Some(5001)));
        assert!(blocks(Any).is_some());
        drop(own);
        assert_eq!(real(Own), None, "::1 is not for others");
        let _any = register(false, ip, 81, 5002, Any);
        assert_eq!(super::real(false, ip, 81, Loopback4), Some(5002));
        assert_eq!(in_the_way(false, ip, 81, Own), Some(5002));

        let v6 = |ip: [u8; 16]| [&[23, 0, 0, 80, 0, 0, 0, 0][..], &ip, &[0; 4]].concat();
        let mut a = [0; 16];
        assert_eq!(Side::of(&v6(a)), Any);
        a[15] = 1;
        assert_eq!(Side::of(&v6(a)), Loopback6);
        a[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        assert_eq!(Side::of(&v6(a)), Loopback4);
        assert_eq!(Side::of(&[2, 0, 0, 80, 172, 17, 0, 2]), Own);
    }
}
