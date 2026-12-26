//! The sending side of packet sockets (packet.rs). No kernel here sees a frame, so they are
//! rebuilt from the socket calls of this container's processes (connect, accept, send), as
//! Linux's `lo` would show them. So they cannot show: anything that no process of this container
//! sent, retransmits, windows, SACK, real sequence numbers and segment sizes, delayed
//! acknowledgements, timing, ARP, ICMP, injected packets, or a packet lost on the way.
//!
//! With no capture open each hook is one look at `open`. Whatever goes wrong here is dropped:
//! the program's own call never sees it.
//!
//! shortcut: TCP over IPv4 within the container only (loopback and its own address): no UDP, no
//! FIN or RST (a close or a refused connect shows no answer), no IPv6, no eth0, no other
//! container of the same network (`container:ID`). The answer to a SYN shows when the server
//! accepts or the client sends.
use crate::bridge::port_of;
use crate::net::Sock;
use engine_abi::errno::EINPROGRESS;
use std::cell::UnsafeCell;
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::atomic::{AtomicPtr, AtomicU32};
use windows_sys::Win32::Foundation::{HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::Networking::WinSock as ws;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{ReleaseMutex, WaitForSingleObject};

/// Captures that a container can have open at once.
const CAPTURES: usize = 8;
/// Connections that are remembered; the oldest makes room.
const FLOWS: usize = 256;
/// Payload of one frame: a frame travels in one datagram.
const SEGMENT: usize = 32 << 10;
/// Frames of data that one send gives at most; the rest of it is not shown.
const MOST: usize = 32;
/// Before the frame in a datagram: the cookie, seconds, nanoseconds.
pub(crate) const HEAD: usize = 24;

const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

// What is known of a connection
const CLIENT: u8 = 1;
const SERVER: u8 = 2;
const SENT_SYN: u8 = 4;
const UP: u8 = 8;
/// Not IPv4 for the program: nothing of it is shown.
const OFF: u8 = 16;

/// A connection, by its two Windows ports: `[0]` is the client.
#[repr(C)]
#[derive(Clone, Copy)]
struct Flow {
    seq: [u32; 2],
    /// The last TCP timestamp of each side.
    ts: [u32; 2],
    ip: [[u8; 4]; 2],
    /// The ports as the program sees them.
    guest: [u16; 2],
    port: [u16; 2],
    state: u8,
}

#[repr(C)]
struct State {
    /// When the captures' processes were last looked at.
    checked: u64,
    cookie: [u8; 16],
    /// [Windows process, UDP port]; process 0 = free.
    captures: [[u32; 2]; CAPTURES],
    next: u32,
    flows: [Flow; FLOWS],
}

/// A part of the process table's section (proctab.rs); zero is a valid start.
#[repr(C)]
pub(crate) struct Shared {
    /// How many captures are open: what every hook looks at, without the lock.
    open: AtomicU32,
    /// Only under the lock.
    state: UnsafeCell<State>,
}

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(std::ptr::null_mut());
static HOST: OnceLock<String> = OnceLock::new();

/// # Safety
/// `view`: `size_of::<Shared>()` bytes, 8-aligned, zero or written by this code, mapped from
/// now on.
pub(crate) unsafe fn attach(view: *const u8, host: &[u8]) {
    HOST.get_or_init(|| String::from_utf8_lossy(host).into_owned());
    SHARED.store(view.cast::<Shared>().cast_mut(), Release);
}

fn shared() -> Option<&'static Shared> {
    // SAFETY: null, or what `attach` was promised.
    unsafe { SHARED.load(Acquire).as_ref() }
}

/// The look that every hook takes first: is there a capture?
#[inline]
pub(crate) fn on() -> Option<&'static Shared> {
    shared().filter(|s| s.open.load(Relaxed) != 0)
}

/// The tables, locked across processes until drop.
struct Locked {
    s: &'static mut State,
    open: &'static AtomicU32,
    mutex: HANDLE,
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: taken by this thread in `lock`.
        unsafe { ReleaseMutex(self.mutex) };
    }
}

fn lock(t: &'static Shared, ms: u32) -> Option<Locked> {
    static MUTEX: OnceLock<usize> = OnceLock::new();
    let mutex = *MUTEX.get_or_init(|| {
        let name = engine_vfs::sandbox::wide(format!("Local\\winlinux-tap-{}", HOST.wait()));
        let sa = engine_vfs::sandbox::private();
        // SAFETY: a NUL-terminated name; the handle lives as long as the process.
        unsafe { engine_vfs::named::CreateMutexW(sa, 0, name.as_ptr()) as usize }
    });
    // SAFETY: our own handle (0 fails). A holder that died left plain numbers: carry on.
    let got = unsafe { WaitForSingleObject(mutex as HANDLE, ms) };
    matches!(got, WAIT_OBJECT_0 | WAIT_ABANDONED).then(|| Locked {
        // SAFETY: the state is only reached through here, under the mutex.
        s: unsafe { &mut *t.state.get() },
        open: &t.open,
        mutex: mutex as HANDLE,
    })
}

impl Locked {
    /// Frees the captures of processes that are gone, at most once a second.
    fn sweep(&mut self, now: bool) {
        // SAFETY: no preconditions.
        let tick = unsafe { GetTickCount64() };
        if now || tick.wrapping_sub(self.s.checked) > 1000 {
            self.s.checked = tick;
            for c in &mut self.s.captures {
                if c[0] != 0 && !crate::proctab::alive(c[0]) {
                    *c = [0; 2];
                }
            }
            self.count();
        }
    }

    fn count(&self) {
        let n = self.s.captures.iter().filter(|c| c[0] != 0).count();
        self.open.store(n as u32, Relaxed);
    }
}

/// Opens a capture that reads at UDP port `port` of 127.0.0.1: its place and the cookie that
/// its datagrams carry. None: there is no room.
pub(crate) fn watch(port: u16) -> Option<(usize, [u8; 16])> {
    let mut l = lock(shared()?, 1000)?;
    l.sweep(true);
    if l.s.cookie == [0; 16] {
        let mut c = [0u8; 16];
        // SAFETY: writes exactly the buffer's length.
        let r = unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
                std::ptr::null_mut(),
                c.as_mut_ptr(),
                c.len() as u32,
                windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if r != 0 {
            return None;
        }
        l.s.cookie = c;
    }
    let free = l.s.captures.iter().position(|c| c[0] == 0)?;
    l.s.captures[free] = [std::process::id(), port as u32];
    l.count();
    Some((free, l.s.cookie))
}

pub(crate) fn unwatch(at: usize, port: u16) {
    let Some(l) = shared().and_then(|t| lock(t, 1000)) else {
        return;
    };
    let mine = [std::process::id(), port as u32];
    if let Some(c) = l.s.captures.get_mut(at).filter(|c| **c == mine) {
        *c = [0; 2];
    }
    l.count();
}

/// The IPv4 address and port of a sockaddr, of Linux or of Windows; None for IPv6 proper.
fn v4(a: &[u8]) -> Option<(Ipv4Addr, u16)> {
    let ip: [u8; 4] = match a.first()? {
        2 => a.get(4..8)?.try_into().ok()?,
        10 | 23 if a.get(8..20)? == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] => {
            a.get(20..24)?.try_into().ok()?
        }
        _ => return None,
    };
    Some((ip.into(), port_of(a)))
}

/// The Windows port of `a` if it is a socket of this container: its own address, or with the
/// host's network the loopback address.
fn inside(a: &[u8]) -> Option<u16> {
    let ip = crate::bridge::ip_of(a)?;
    let here = match crate::bridge::net() {
        Some(n) => ip == n.host_ip(),
        None => ip.is_loopback(),
    };
    here.then(|| port_of(a)).filter(|&p| p != 0)
}

/// What one end of a connection is to the program.
type End = (Ipv4Addr, u16);

impl State {
    /// The connection between the Windows ports `a` and `b`, and which side `a` is.
    fn find(&mut self, a: u16, b: u16) -> Option<(&mut Flow, usize)> {
        let f = self
            .flows
            .iter_mut()
            .find(|f| f.state != 0 && (f.port == [a, b] || f.port == [b, a]))?;
        let side = (f.port[0] != a) as usize;
        Some((f, side))
    }

    /// A new connection, in the place of an earlier one with these ports or of the oldest.
    fn add(&mut self, port: [u16; 2], ends: Option<[End; 2]>, bits: u8) -> &mut Flow {
        let again = self
            .flows
            .iter()
            .position(|f| f.state != 0 && (f.port == port || f.port == [port[1], port[0]]));
        let at = again.unwrap_or_else(|| {
            self.next = self.next.wrapping_add(1);
            self.next as usize % FLOWS
        });
        let (_, nanos) = now();
        let isn = (nanos ^ (port[0] as u32) << 16 ^ port[1] as u32).wrapping_mul(0x9E37_79B1);
        let [a, b] = ends.unwrap_or([(Ipv4Addr::UNSPECIFIED, 0); 2]);
        let f = &mut self.flows[at % FLOWS];
        *f = Flow {
            seq: [isn, isn.rotate_left(16) ^ 0x5851_F42D],
            ts: [0; 2],
            ip: [a.0.octets(), b.0.octets()],
            guest: [a.1, b.1],
            port,
            state: bits | if ends.is_none() { OFF } else { 0 },
        };
        f
    }

    /// The connection for the side `mine` that has just made it: what the other side has
    /// recorded of it, or a new one (what else is there is of an earlier connection).
    fn join(&mut self, port: [u16; 2], ends: Option<[End; 2]>, mine: u8) -> &mut Flow {
        let theirs = |f: &Flow| f.state & (CLIENT | SERVER) != 0 && f.state & mine == 0;
        let at = self
            .flows
            .iter()
            .position(|f| f.state != 0 && f.port == port && theirs(f));
        match at {
            Some(at) => {
                self.flows[at].state |= mine;
                &mut self.flows[at]
            }
            None => self.add(port, ends, mine),
        }
    }
}

/// Seconds and nanoseconds since 1970.
fn now() -> (u32, u32) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.map_or((0, 0), |t| (t.as_secs() as u32, t.subsec_nanos()))
}

/// The socket from which this process sends frames to the captures.
fn sender() -> Option<ws::SOCKET> {
    static S: OnceLock<usize> = OnceLock::new();
    let s = *S.get_or_init(|| {
        // SAFETY: plain Winsock calls on a new socket of our own.
        unsafe {
            let flags = ws::WSA_FLAG_OVERLAPPED | ws::WSA_FLAG_NO_HANDLE_INHERIT;
            let s = ws::WSASocketW(2, 2, 17, std::ptr::null(), 0, flags);
            if s == ws::INVALID_SOCKET {
                return ws::INVALID_SOCKET;
            }
            let lo = [2u8, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            ws::bind(s, lo.as_ptr().cast(), 16);
            let mut on = 1u32;
            ws::ioctlsocket(s, ws::FIONBIO, &mut on);
            s
        }
    }) as ws::SOCKET;
    (s != ws::INVALID_SOCKET).then_some(s)
}

/// One TCP segment in an Ethernet frame of `lo`, appended to `out`.
pub(crate) struct Segment<'a> {
    pub from: End,
    pub to: End,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// A multiple of 4 bytes.
    pub options: &'a [u8],
    pub data: &'a [u8],
}

impl Segment<'_> {
    pub(crate) fn frame(&self, id: u16, out: &mut Vec<u8>) {
        let tcp = 20 + self.options.len();
        out.extend([0; 12]); // lo's addresses
        out.extend([8, 0]);
        let ip = out.len();
        out.extend([0x45, 0]);
        out.extend(((20 + tcp + self.data.len()) as u16).to_be_bytes());
        out.extend(id.to_be_bytes());
        out.extend([0x40, 0, 64, 6, 0, 0]);
        out.extend(self.from.0.octets());
        out.extend(self.to.0.octets());
        let s = crate::icmp::sum(&out[ip..]);
        out[ip + 10..ip + 12].copy_from_slice(&s);
        let at = out.len();
        out.extend(self.from.1.to_be_bytes());
        out.extend(self.to.1.to_be_bytes());
        out.extend(self.seq.to_be_bytes());
        out.extend(self.ack.to_be_bytes());
        out.extend([(tcp as u8 / 4) << 4, self.flags]);
        out.extend(self.window.to_be_bytes());
        out.extend([0; 4]);
        out.extend_from_slice(self.options);
        out.extend_from_slice(self.data);
        // the checksum counts the addresses, the protocol and the length too
        let mut pseudo = [self.from.0.octets(), self.to.0.octets()].concat();
        pseudo.extend([0, 6]);
        pseudo.extend(((tcp + self.data.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&out[at..]);
        let s = crate::icmp::sum(&pseudo);
        out[at + 16..at + 18].copy_from_slice(&s);
    }
}

impl Locked {
    /// Sends one frame of `f`, from its side `side`, to every capture.
    fn emit(&mut self, f: &mut Flow, side: usize, flags: u8, data: &[u8]) {
        let other = 1 - side;
        let (sec, nanos) = now();
        let ts = sec.wrapping_mul(1000).wrapping_add(nanos / 1_000_000);
        let ack = if flags & ACK != 0 { f.seq[other] } else { 0 };
        let echo = if flags & ACK != 0 { f.ts[other] } else { 0 };
        let mut options = Vec::with_capacity(20);
        let stamp = |o: &mut Vec<u8>| {
            o.extend([8, 10]);
            o.extend(ts.to_be_bytes());
            o.extend(echo.to_be_bytes());
        };
        if flags & SYN != 0 {
            options.extend([2, 4, 0xff, 0xd7, 4, 2]); // MSS 65495, SACK permitted
            stamp(&mut options);
            options.extend([1, 3, 3, 10]); // window scale
        } else {
            options.extend([1, 1]);
            stamp(&mut options);
        }
        f.ts[side] = ts;
        let window = match (flags & SYN != 0, flags & ACK != 0) {
            (true, false) => 65495,
            (true, true) => 65483,
            _ => 64,
        };
        let end = |i: usize| (Ipv4Addr::from(f.ip[i]), f.guest[i]);
        let seg = Segment {
            from: end(side),
            to: end(other),
            seq: f.seq[side],
            ack,
            flags,
            window,
            options: &options,
            data,
        };
        static ID: AtomicU32 = AtomicU32::new(1);
        let mut d = Vec::with_capacity(HEAD + 74 + data.len());
        d.extend(self.s.cookie);
        d.extend(sec.to_le_bytes());
        d.extend(nanos.to_le_bytes());
        seg.frame(ID.fetch_add(1, Relaxed) as u16, &mut d);
        f.seq[side] = f.seq[side].wrapping_add(data.len() as u32 + (flags & SYN != 0) as u32);
        let Some(s) = sender() else { return };
        for c in self.s.captures.iter().filter(|c| c[0] != 0) {
            let mut to = [2u8, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            to[2..4].copy_from_slice(&(c[1] as u16).to_be_bytes());
            // SAFETY: valid socket, buffers of the given lengths; a full queue loses the frame.
            unsafe { ws::sendto(s, d.as_ptr(), d.len() as i32, 0, to.as_ptr().cast(), 16) };
        }
    }

    /// As far as it has not been shown yet: the client's SYN, and with `up` the answer to it
    /// and the client's acknowledgement.
    fn handshake(&mut self, f: &mut Flow, up: bool) {
        if f.state & (SENT_SYN | OFF) == 0 {
            f.state |= SENT_SYN;
            self.emit(f, 0, SYN, &[]);
        }
        if up && f.state & (SENT_SYN | UP | OFF) == SENT_SYN {
            f.state |= UP;
            self.emit(f, 1, SYN | ACK, &[]);
            self.emit(f, 0, ACK, &[]);
        }
    }

    /// Runs `op` on a copy of the flow (which the tables hold) and stores what it made of it.
    fn with(&mut self, pick: impl FnOnce(&mut State) -> &mut Flow, up: bool) {
        let f = pick(self.s);
        let port = f.port;
        let mut copy = *f;
        self.handshake(&mut copy, up);
        if let Some((f, _)) = self.s.find(port[0], port[1]) {
            *f = copy;
        }
    }
}

/// A connect() that a capture watches.
pub(crate) struct Connecting {
    t: &'static Shared,
    /// Windows port that is called.
    to: u16,
    /// Client and server as the program sees them; None: not IPv4.
    ends: Option<[End; 2]>,
    /// The SYN is out already.
    begun: bool,
}

/// Before connect() of `s` to `win` (Windows side), `guest` as the program said it. None: the
/// connection leaves the container.
pub(crate) fn connecting(
    t: &'static Shared,
    s: &Sock,
    win: &[u8],
    guest: &[u8],
) -> Option<Connecting> {
    let to = inside(win)?;
    let ends = v4(guest).map(|(ip, port)| {
        // 0.0.0.0 is this host, and whoever calls 127.x calls from 127.0.0.1
        let ip = if ip.is_unspecified() {
            Ipv4Addr::LOCALHOST
        } else {
            ip
        };
        let from = if ip.is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            ip
        };
        [(from, 0), (ip, port)]
    });
    let mut c = Connecting {
        t,
        to,
        ends,
        begun: false,
    };
    // with an address of its own the socket is bound by now: the SYN goes before the server can
    // know of the connection
    if s.conn.get() == crate::tcp::NEW
        && let Some(own) = own_port(s)
        && let Some(mut l) = lock(t, 20)
    {
        l.sweep(false);
        let ends = c.ends(own);
        l.with(|st| st.add([own, to], ends, CLIENT), false);
        c.begun = true;
    }
    Some(c)
}

fn own_port(s: &Sock) -> Option<u16> {
    s.raw_name(false)
        .ok()
        .map(|a| port_of(&a))
        .filter(|&p| p != 0)
}

impl Connecting {
    fn ends(&self, own: u16) -> Option<[End; 2]> {
        self.ends.map(|[from, to]| [(from.0, own), to])
    }

    /// After it: `r` is what connect() answers.
    pub(crate) fn answered(self, s: &Sock, r: &Result<(), i32>) {
        let up = match r {
            Ok(()) => true,
            Err(EINPROGRESS) => false,
            _ => return,
        };
        let Some(own) = own_port(s) else { return };
        let Some(mut l) = lock(self.t, 20) else {
            return;
        };
        l.sweep(false);
        let (ends, port) = (self.ends(own), [own, self.to]);
        if self.begun && l.s.find(own, self.to).is_some() {
            l.with(|st| st.join(port, ends, 0), up);
        } else {
            l.with(|st| st.join(port, ends, CLIENT), up);
        }
    }
}

/// After accept() has made `s`.
pub(crate) fn accepted(t: &'static Shared, s: &Sock) {
    let (Ok(own), Ok(peer)) = (s.raw_name(false), s.raw_name(true)) else {
        return;
    };
    let (Some(peer), own) = (inside(&peer), port_of(&own)) else {
        return;
    };
    let name = |other| s.name(other).ok().and_then(|a| v4(&a));
    let ends = name(true).zip(name(false)).map(|(c, s)| [c, s]);
    let Some(mut l) = lock(t, 20) else { return };
    l.sweep(false);
    l.with(|st| st.join([peer, own], ends, SERVER), true);
}

/// After a send of `n` bytes at `data` (guest memory) on the TCP socket `s`.
pub(crate) fn sent(t: &'static Shared, s: &Sock, data: *const u8, n: usize) {
    let (Ok(own), Ok(peer)) = (s.raw_name(false), s.raw_name(true)) else {
        return;
    };
    let (Some(peer), own) = (inside(&peer), port_of(&own)) else {
        return;
    };
    let Some(mut l) = lock(t, 20) else { return };
    l.sweep(false);
    if l.s.find(own, peer).is_none() {
        // it was there before the capture: no handshake, the data is all there is to show
        let name = |other| s.name(other).ok().and_then(|a| v4(&a));
        let ends = name(false).zip(name(true)).map(|(a, b)| [a, b]);
        l.s.add([own, peer], ends, SENT_SYN | UP);
    }
    let Some((f, side)) = l.s.find(own, peer) else {
        return;
    };
    let mut f = *f;
    if f.state & OFF != 0 {
        return;
    }
    l.handshake(&mut f, true); // the client may send before the server has accepted
    let mut buf = vec![0u8; n.min(SEGMENT)];
    let mut at = 0;
    for _ in 0..MOST {
        let len = (n - at).min(SEGMENT);
        // SAFETY: `buf` has `len` bytes; a fault of the guest's side is caught.
        let ok = len > 0
            && unsafe { engine_cpu::cpu::copy_guest(buf.as_mut_ptr(), data.wrapping_add(at), len) };
        if !ok {
            break;
        }
        l.emit(&mut f, side, PSH | ACK, &buf[..len]);
        l.emit(&mut f, 1 - side, ACK, &[]);
        at += len;
    }
    // what is not shown still counts, so that the next frame's number is right
    f.seq[side] = f.seq[side].wrapping_add((n - at) as u32);
    if let Some((slot, _)) = l.s.find(own, peer) {
        *slot = f;
    }
}

/// `sent` where there is only the Windows socket (cork.rs).
pub(crate) fn sent_by(t: &'static Shared, s: ws::SOCKET, family: u16, data: &[u8]) {
    let look = Sock::wrap(s, 1, family, crate::tcp::UP);
    sent(t, &look, data.as_ptr(), data.len());
    look.h.store(ws::INVALID_SOCKET, Relaxed); // it is not ours to close
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_have_right_lengths_and_checksums() {
        let mut f = Vec::new();
        Segment {
            from: (Ipv4Addr::LOCALHOST, 40000),
            to: (Ipv4Addr::new(172, 17, 0, 2), 8000),
            seq: 7,
            ack: 9,
            flags: PSH | ACK,
            window: 64,
            options: &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2],
            data: b"abc",
        }
        .frame(5, &mut f);
        assert_eq!((f.len(), &f[12..14]), (69, &[8, 0][..]));
        let (ip, tcp) = (&f[14..34], &f[34..]);
        assert_eq!(crate::icmp::sum(ip), [0, 0]);
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 55);
        let mut pseudo = ip[12..20].to_vec();
        pseudo.extend([0, 6, 0, tcp.len() as u8]);
        pseudo.extend_from_slice(tcp);
        assert_eq!(crate::icmp::sum(&pseudo), [0, 0]);
        assert_eq!((tcp[12] >> 4, tcp[13], &tcp[32..]), (8, 0x18, &b"abc"[..]));
    }

    #[test]
    fn a_side_that_comes_later_joins_the_connection() {
        let end = |p| (Ipv4Addr::LOCALHOST, p);
        // SAFETY: zero is a valid State.
        let mut s: Box<State> = unsafe { Box::new(std::mem::zeroed()) };
        let ends = Some([end(5), end(80)]);
        let first = s.join([5, 80], ends, CLIENT).seq;
        assert_eq!(s.join([5, 80], ends, SERVER).state, CLIENT | SERVER);
        assert_eq!(
            s.find(80, 5).map(|(f, side)| (f.seq, side)),
            Some((first, 1))
        );
        // the same ports again: another connection
        assert_eq!(s.join([5, 80], ends, SERVER).state, SERVER);
        assert_eq!(s.flows.iter().filter(|f| f.state != 0).count(), 1);
        assert_eq!(s.join([6, 80], None, CLIENT).state, CLIENT | OFF);
    }

    #[test]
    fn only_ipv4_counts() {
        let mut a = [0u8; 28];
        a[0] = 10;
        a[23] = 1;
        assert_eq!(v4(&a), None, "::1");
        a[18..24].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        a[3] = 80;
        assert_eq!(v4(&a), Some((Ipv4Addr::LOCALHOST, 80)));
        assert_eq!(v4(&[2, 0, 0, 80, 172, 17, 0, 2]).map(|e| e.1), Some(80));
    }
}
