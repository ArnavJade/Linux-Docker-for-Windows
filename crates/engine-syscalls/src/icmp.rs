//! ICMP echo: what `ping` and Java's isReachable need of SOCK_RAW and SOCK_DGRAM sockets with
//! IPPROTO_ICMP. Windows gives raw sockets to administrators only, but IcmpSendEcho to every user: the
//! supervisor calls it, as sandboxed processes may not.
//! So such a socket is a UDP socket of Windows' that is connected to itself: an answer is sent to
//! it, as an IPv4 packet, and poll, timeouts and fork work as with any other.
//! shortcut: only answers to one's own questions arrive, no errors ("host unreachable") and
//! nothing that others send; what is not an echo request goes nowhere, nor does IP_HDRINCL.
use crate::R;
use crate::bridge::ip_of;
use crate::events::EPOLLIN;
use crate::net::{Sock, here, last, map_err};
use crate::sockopt::ECHO;
use crate::tcp::WSAEWOULDBLOCK;
use engine_abi::errno::*;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::Relaxed;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
use windows_sys::Win32::Networking::WinSock as ws;

/// An IPv4 header without options, and that of an ICMP echo.
const IP: usize = 20;
const HEAD: usize = 8;
/// What fits into one datagram beside the header.
const MOST: usize = 65507 - IP;
const PEEK: u32 = 2;

/// The internet checksum.
pub(crate) fn sum(b: &[u8]) -> [u8; 2] {
    let words = b
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32);
    let mut s: u32 = words.sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    (!(s as u16)).to_be_bytes()
}

/// The answer to the echo request `ask`, which `from` gives.
fn answer(ask: &[u8], from: Ipv4Addr, ttl: u8) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, ttl, 1, 0, 0];
    p.extend(from.octets());
    // shortcut: the address that it went to is always this one
    p.extend(Ipv4Addr::LOCALHOST.octets());
    p.extend_from_slice(ask);
    let len = (p.len() as u16).to_be_bytes();
    p[2..4].copy_from_slice(&len);
    let s = sum(&p[..IP]);
    p[10..12].copy_from_slice(&s);
    p[IP] = 0; // echo reply
    p[IP + 2..IP + 4].fill(0);
    let s = sum(&p[IP..]);
    p[IP + 2..IP + 4].copy_from_slice(&s);
    p
}

/// Asks the host `to`; the TTL of its answer, None without one within 10 seconds.
pub fn ask(to: [u8; 4], ttl: u8, data: &[u8]) -> Option<u8> {
    let len = u16::try_from(data.len()).ok()?;
    let mut out = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + data.len() + 32).div_ceil(8)];
    // SAFETY: plain integers and a null pointer.
    let mut o: IP_OPTION_INFORMATION = unsafe { std::mem::zeroed() };
    o.Ttl = ttl;
    // SAFETY: the buffers live through the calls, are as long as told, and `out` is aligned.
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let n = IcmpSendEcho(
            h,
            u32::from_ne_bytes(to),
            data.as_ptr().cast(),
            len,
            &o,
            out.as_mut_ptr().cast(),
            (out.len() * 8) as u32,
            10_000,
        );
        IcmpCloseHandle(h);
        let r = &*out.as_ptr().cast::<ICMP_ECHO_REPLY>();
        (n > 0 && r.Status == 0).then_some(r.Options.Ttl)
    }
}

impl Sock {
    /// `ty`: 3 = SOCK_RAW, 2 = SOCK_DGRAM.
    pub(crate) fn echo(ty: u32) -> R<Sock> {
        // SAFETY: plain Winsock calls on a socket of our own, with a sockaddr of 16 bytes.
        unsafe {
            let flags = ws::WSA_FLAG_OVERLAPPED | ws::WSA_FLAG_NO_HANDLE_INHERIT;
            let s = ws::WSASocketW(2, 2, 17, std::ptr::null(), 0, flags);
            if s == ws::INVALID_SOCKET {
                return Err(map_err(last()));
            }
            let sock = Sock::wrap(s, ty, 2, crate::tcp::NEW);
            let mut a = [2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0u8];
            let mut n = 16;
            if ws::bind(s, a.as_ptr().cast(), 16) != 0
                || ws::getsockname(s, a.as_mut_ptr().cast(), &mut n) != 0
                || ws::connect(s, a.as_ptr().cast(), 16) != 0
            {
                return Err(map_err(last()));
            }
            sock.set_echo_peer(Vec::new());
            Ok(sock)
        }
    }

    pub(crate) fn is_echo(&self) -> bool {
        self.is_echo.load(Relaxed)
    }

    /// connect(); empty = to nobody.
    pub(crate) fn set_echo_peer(&self, a: Vec<u8>) {
        self.opts.lock().unwrap().insert((ECHO, 0), a);
        self.is_echo.store(true, Relaxed);
    }

    pub(crate) fn echo_peer(&self) -> Option<Vec<u8>> {
        let a = self.opts.lock().unwrap().get(&(ECHO, 0)).cloned();
        a.filter(|a| !a.is_empty())
    }

    /// `to`: a guest's address, not one of Windows'.
    pub(crate) fn echo_send(&self, buf: &[u8], to: Option<&[u8]>) -> R<usize> {
        let to = to.map(<[u8]>::to_vec).or_else(|| self.echo_peer());
        let to = here(to.ok_or(EDESTADDRREQ)?);
        let ip = ip_of(&to).ok_or(EINVAL)?;
        if buf.len() > MOST {
            return Err(EMSGSIZE);
        }
        let host = ip_of(&crate::bridge::dest_ip(to)?).ok_or(EINVAL)?;
        if buf.len() < HEAD || buf[..2] != [8, 0] {
            return if self.ty == 2 {
                Err(EINVAL)
            } else {
                Ok(buf.len())
            };
        }
        if host.is_loopback() {
            if crate::bridge::lives(ip) {
                self.deliver(&answer(buf, ip, 64));
            }
            return Ok(buf.len());
        }
        let ttl = match self.flag(0, 2) {
            0 => 64,
            n => n as u8,
        };
        // a handle of its own: the program may close the socket before the answer comes
        let info = self.duplicate_for(std::process::id()).ok_or(ENOBUFS)?;
        let (buf, len) = (buf.to_vec(), buf.len());
        std::thread::spawn(move || {
            let Some(s) = Sock::from_duplicate(&info, 2, 2) else {
                return;
            };
            // Windows opens its ICMP device to our users, but not to sandboxed processes
            let ask = match engine_vfs::sandbox::active() {
                true => engine_vfs::broker::ping,
                false => ask,
            };
            if let Some(ttl) = ask(host.octets(), ttl, &buf[HEAD..]) {
                s.deliver(&answer(&buf, ip, ttl));
            }
        });
        Ok(len)
    }

    /// Queues an answer; lost if there is no room, as in any network.
    pub(crate) fn deliver(&self, packet: &[u8]) {
        // what recvmsg says of the TTL (IP_RECVTTL) is that of this datagram
        let _ = self.win_set(0, 4, &(packet[8] as i32).to_le_bytes());
        // SAFETY: valid socket and buffer.
        unsafe { ws::send(self.s(), packet.as_ptr(), packet.len() as i32, 0) };
    }

    /// The length of the message, which may be more than fits into `buf`. `ctl` as in `recv_with`.
    pub(crate) fn echo_recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        from: Option<&mut Vec<u8>>,
        mut ctl: Option<&mut Vec<u8>>,
    ) -> R<usize> {
        let mut p = vec![0u8; 1 << 16];
        let (mut addr, mut alen) = ([0u8; 128], 128);
        let peek = (flags & PEEK) as i32;
        let n = self.block(nonblock, EPOLLIN, self.rcvtimeo_ms.load(Relaxed), || {
            let n = match ctl.as_deref_mut() {
                Some(c) => self.recv_with(&mut p, peek, &mut addr, &mut alen, c),
                // SAFETY: valid socket and buffer.
                None => unsafe { ws::recv(self.s(), p.as_mut_ptr(), p.len() as i32, peek) },
            };
            match n {
                -1 => Err(crate::udp::error(last())),
                n if (n as usize) < IP + HEAD => Err(WSAEWOULDBLOCK),
                n => Ok(n as usize),
            }
        })?;
        self.dgram.read();
        if let Some(f) = from {
            *f = vec![0; 16];
            f[0] = 2;
            f[4..8].copy_from_slice(&p[12..16]);
        }
        let data = &p[if self.ty == 2 { IP } else { 0 }..n];
        let k = data.len().min(buf.len());
        buf[..k].copy_from_slice(&data[..k]);
        Ok(data.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_have_right_checksums() {
        let ask = [8, 0, 1, 2, 0, 7, 0, 1, b'a', b'b', b'c'];
        let p = answer(&ask, Ipv4Addr::new(172, 17, 0, 2), 64);
        assert_eq!((sum(&p[..IP]), sum(&p[IP..])), ([0; 2], [0; 2]));
        assert_eq!((p[IP], &p[IP + 4..]), (0, &ask[4..]));
        assert_eq!(p[12..16], [172, 17, 0, 2]);
    }

    #[test]
    fn windows_answers() {
        assert!(ask([127, 0, 0, 1], 64, b"hello").is_some());
    }
}
