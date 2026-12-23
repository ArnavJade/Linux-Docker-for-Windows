//! Ports bound inside bridge containers, visible to every process of this logon session.
//! Each bound (address, port) owns a 4-byte named section holding the Windows port behind
//! it and whether it was bound on the container's 127.0.0.1 (then others may not use it); the section lives as long as a socket keeps its handle. That gives two things:
//! * a container can bind a port that a Windows service holds on 0.0.0.0 (PostgreSQL,
//!   SMB, ...): the socket gets another Windows port, and connectors look it up;
//! * a connection to a container port nobody listens on is refused, instead of reaching
//!   that Windows service.
//!
//! shortcut: a connection that outlives a remapped listener shows the Windows port in
//! getsockname, until accepted sockets carry the registration too.
use engine_vfs::named::{CreateFileMappingW, OpenFileMappingW};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::SeqCst;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::*;

/// Keeps a port registered while it lives.
pub struct Reg {
    /// The port as the guest knows it.
    pub guest: u16,
    handles: Vec<usize>,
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

/// Set in a section's value: bound on 127.0.0.1.
const LOOPBACK: u32 = 1 << 16;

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

/// Registers `guest` on `ip` (Windows side, 127.B.C.D) as served by Windows port `real`;
/// `loopback`: only for the container itself.
pub fn register(udp: bool, ip: Ipv4Addr, guest: u16, real: u16, loopback: bool) -> Reg {
    let value = real as u32 | if loopback { LOOPBACK } else { 0 };
    let mut handles: Vec<usize> = put(&name("port", udp, ip, guest), value)
        .into_iter()
        .collect();
    if guest != real {
        handles.extend(put(&name("real", udp, ip, real), guest as u32));
    }
    Reg { guest, handles }
}

/// (Windows port behind the container port `ip`:`guest`, only for the container itself);
/// None = nobody bound it.
pub fn real(udp: bool, ip: Ipv4Addr, guest: u16) -> Option<(u16, bool)> {
    let v = get(&name("port", udp, ip, guest))?;
    Some((v as u16, v & LOOPBACK != 0))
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
        assert_eq!(real(false, ip, 80), None);
        let a = register(false, ip, 80, 5000, true);
        let b = register(false, ip, 80, 5000, false); // a forked child's copy
        drop(a);
        assert_eq!(
            (real(false, ip, 80), guest(false, ip, 5000)),
            (Some((5000, false)), 80)
        );
        assert_eq!((real(true, ip, 80), guest(false, ip, 81)), (None, 81));
        drop(b);
        assert_eq!((real(false, ip, 80), guest(false, ip, 5000)), (None, 5000));
    }
}
