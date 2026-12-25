//! AF_PACKET SOCK_RAW as tcpdump (libpcap) uses it: bind, socket filter, TPACKET_V2 ring or
//! recvfrom, statistics.
//!
//! No kernel here sees a frame: each one is rebuilt from the socket calls of this container's
//! processes (tap.rs), as Linux's `lo` would show it. So a capture cannot show: what no
//! process of this container sent, retransmits, windows, SACK, true sequence numbers and
//! segment sizes, delayed acknowledgements, timing, checksum offload, ARP, ICMP, injected
//! packets, or a frame lost on the way.
//!
//! The frames arrive as datagrams at a UDP socket on 127.0.0.1 and wait there until the
//! program looks. shortcut: what does not fit in its buffer is lost without being counted.
//! shortcut: SOCK_RAW only (no SOCK_DGRAM), no TPACKET_V3 (libpcap takes V2), no sendto or
//! recvmsg, and a child after fork does not inherit the socket.
use crate::bpf::Insn;
use crate::net::Sock;
use crate::tap::HEAD;
use crate::vfs::OpenFile;
use crate::{Flow, Process, R, guest};
use engine_abi::errno::*;
use engine_cpu::GuestMemory;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Networking::WinSock as ws;

pub(crate) const AF_PACKET: u64 = 17;
const SOL_SOCKET: u64 = 1;
const SOL_PACKET: u64 = 263;
/// htons(ETH_P_ALL), as bytes
const ALL: [u8; 2] = [0, 3];
const OUTGOING: u8 = 4;
const HOST: u8 = 0;
const TPACKET_V2: u32 = 1;
/// struct tpacket2_hdr, and the sockaddr_ll behind it
const HDR: u32 = 32;
const LL: u32 = 20;
/// Frames that wait for recvfrom hold about this much, as Linux's default buffer.
const QUEUE: usize = 212992;
/// A ring is at most this long.
const RING: u64 = 256 << 20;

pub struct Packet {
    /// The UDP socket where the frames arrive; its SOL_SOCKET options are this socket's.
    pub(crate) sock: Sock,
    port: u16,
    /// Where the ring is mapped.
    mem: Arc<GuestMemory>,
    st: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// As given, in network byte order; [0, 0] = receives nothing.
    proto: [u8; 2],
    ifindex: i32,
    filter: Option<Vec<Insn>>,
    version: u32,
    reserve: u32,
    auxdata: u32,
    ignore_outgoing: u32,
    ring: Option<Ring>,
    queue: VecDeque<Queued>,
    queued: usize,
    packets: u32,
    drops: u32,
    /// Where tap.rs knows this capture, and the cookie of its datagrams.
    tap: Option<(usize, [u8; 16])>,
}

struct Queued {
    kind: u8,
    data: Vec<u8>,
}

/// The ring's shape and place as we know them: the program can write anything into it.
struct Ring {
    block: u32,
    per_block: u32,
    slot: u32,
    frames: u32,
    head: u32,
    /// Where it is mapped; 0 = nowhere.
    base: u64,
}

impl Ring {
    /// struct tpacket_req, checked as Linux does. None: no ring (all zero).
    fn new(req: [u32; 4], reserve: u32) -> R<Option<Ring>> {
        let [block, blocks, slot, frames] = req;
        if blocks == 0 {
            return if frames == 0 { Ok(None) } else { Err(EINVAL) };
        }
        let total = block as u64 * blocks as u64;
        if block == 0
            || block % 4096 != 0
            || slot % 16 != 0
            || (slot as u64) < HDR as u64 + LL as u64 + reserve as u64
            || slot > block
            || frames as u64 != (block / slot) as u64 * blocks as u64
        {
            return Err(EINVAL);
        }
        if total > RING {
            return Err(ENOMEM);
        }
        Ok(Some(Ring {
            block,
            per_block: block / slot,
            slot,
            frames,
            head: 0,
            base: 0,
        }))
    }

    fn len(&self) -> u64 {
        self.frames as u64 / self.per_block as u64 * self.block as u64
    }

    fn at(&self, i: u32) -> u64 {
        self.base
            + (i / self.per_block) as u64 * self.block as u64
            + (i % self.per_block) as u64 * self.slot as u64
    }

    /// The status of slot `i`, if our mapping is still there.
    fn status(&self, m: &GuestMemory, name: &str, i: u32) -> Option<u32> {
        let at = self.at(i);
        let ours = self.base != 0 && m.vma_at(at).is_some_and(|(_, v)| v.name == name);
        ours.then(|| guest::read_val(m, at).ok()).flatten()
    }
}

/// Where the frame starts in a slot: behind the headers, its IP header at 16 bytes.
fn frame_at(reserve: u32) -> u32 {
    (HDR + LL + 16).next_multiple_of(16) + reserve - 14
}

/// struct sockaddr_ll of a frame that came over lo.
fn source(kind: u8, proto: &[u8]) -> [u8; 20] {
    let mut a = [0; 20];
    a[0] = AF_PACKET as u8;
    a[2..4].copy_from_slice(proto);
    a[4] = 1; // lo
    a[8..10].copy_from_slice(&772u16.to_le_bytes()); // ARPHRD_LOOPBACK
    a[10] = kind;
    a[11] = 6;
    a
}

impl State {
    /// A frame that tap.rs sent: once or twice to this socket, as on lo.
    fn arrive(&mut self, m: &GuestMemory, name: &str, time: (u32, u32), frame: &[u8]) {
        let all = self.proto == ALL;
        if self.ifindex > 1 || !all && self.proto != frame[12..14] {
            return;
        }
        if all && self.ignore_outgoing == 0 {
            self.deliver(m, name, OUTGOING, time, frame);
        }
        self.deliver(m, name, HOST, time, frame);
    }

    fn deliver(&mut self, m: &GuestMemory, name: &str, kind: u8, time: (u32, u32), frame: &[u8]) {
        let keep = self
            .filter
            .as_ref()
            .map_or(u32::MAX, |f| crate::bpf::run(f, frame));
        if keep == 0 {
            return;
        }
        self.packets = self.packets.wrapping_add(1);
        let keep = frame.len().min(keep as usize);
        let lost = self.drops != 0;
        let Some(r) = &mut self.ring else {
            if self.queued + keep + 512 > QUEUE {
                self.drops = self.drops.wrapping_add(1);
                return;
            }
            self.queued += keep + 512;
            self.queue.push_back(Queued {
                kind,
                data: frame[..keep].to_vec(),
            });
            return;
        };
        if r.status(m, name, r.head) != Some(0) {
            self.drops = self.drops.wrapping_add(1);
            return;
        }
        let at = r.at(r.head);
        let mac = frame_at(self.reserve);
        let snap = keep.min(r.slot.saturating_sub(mac) as usize);
        let mut h = Vec::with_capacity((HDR + LL) as usize);
        h.extend([0; 4]); // the status comes last
        h.extend((frame.len() as u32).to_le_bytes());
        h.extend((snap as u32).to_le_bytes());
        h.extend((mac as u16).to_le_bytes());
        h.extend((mac as u16 + 14).to_le_bytes());
        h.extend(time.0.to_le_bytes());
        h.extend(time.1.to_le_bytes());
        h.extend([0; 8]); // no VLAN
        h.extend(source(kind, &frame[12..14]));
        // TP_STATUS_USER, with TP_STATUS_LOSING after drops
        let status = 1u32 | if lost { 4 } else { 0 };
        let written = guest::write(m, at + 4, &h[4..])
            .and_then(|()| guest::write(m, at + mac as u64, &frame[..snap]))
            .and_then(|()| {
                std::sync::atomic::fence(Ordering::Release);
                guest::write_val(m, at, &status)
            });
        match written {
            Ok(()) => r.head = (r.head + 1) % r.frames,
            Err(_) => self.drops = self.drops.wrapping_add(1),
        }
    }
}

impl Packet {
    pub(crate) fn new(mem: Arc<GuestMemory>, proto: u16) -> R<Packet> {
        let sock = Sock::new(crate::net::AF_INET, 2, 17)?;
        let lo = [2u8, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let room = 4i32 << 20;
        // SAFETY: valid socket; a sockaddr_in and an int.
        unsafe {
            if ws::bind(sock.s(), lo.as_ptr().cast(), 16) != 0 {
                return Err(ENOBUFS);
            }
            let room = (&raw const room).cast();
            ws::setsockopt(sock.s(), ws::SOL_SOCKET, ws::SO_RCVBUF, room, 4);
        }
        let port = crate::bridge::port_of(&sock.raw_name(false)?);
        let k = Packet {
            sock,
            port,
            mem,
            st: Default::default(),
        };
        k.hear(&mut k.st.lock().unwrap(), proto.to_le_bytes())?;
        Ok(k)
    }

    /// Takes the protocol of socket() or bind(); 0 keeps the one there is.
    fn hear(&self, st: &mut State, proto: [u8; 2]) -> R<()> {
        if proto == [0, 0] {
            return Ok(());
        }
        if st.tap.is_none() {
            st.tap = Some(crate::tap::watch(self.port).ok_or(ENOBUFS)?);
        }
        st.proto = proto;
        Ok(())
    }

    fn name(&self) -> String {
        format!("socket:[{}]", self.sock.ino())
    }

    /// Takes in what has arrived.
    fn drain(&self, st: &mut State) {
        let (name, mut buf) = (self.name(), vec![0u8; HEAD + (40 << 10)]);
        // as many as one look can take; a sender that never stops must not hold us here
        for _ in 0..1024 {
            // SAFETY: valid non-blocking socket and buffer.
            let n = unsafe { ws::recv(self.sock.s(), buf.as_mut_ptr(), buf.len() as i32, 0) };
            if n < 0 {
                // SAFETY: no preconditions.
                match unsafe { ws::WSAGetLastError() } {
                    ws::WSAEMSGSIZE | ws::WSAECONNRESET => continue,
                    _ => break,
                }
            }
            let d = &buf[..n as usize];
            // whoever does not know the cookie is not listened to
            let ours = st
                .tap
                .is_some_and(|(_, c)| d.len() >= HEAD + 14 && d[..16] == c);
            if ours {
                let word = |i| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
                st.arrive(&self.mem, &name, (word(16), word(20)), &d[HEAD..]);
            }
        }
    }

    /// poll and epoll.
    pub(crate) fn readiness(&self, events: u32) -> u32 {
        let mut st = self.st.lock().unwrap();
        self.drain(&mut st);
        let data = match &st.ring {
            // Linux looks at the slot before the next one to fill
            Some(r) => {
                let last = (r.head + r.frames - 1) % r.frames;
                r.status(&self.mem, &self.name(), last)
                    .is_some_and(|s| s != 0)
            }
            None => !st.queue.is_empty(),
        };
        // POLLIN, POLLRDNORM; POLLOUT, POLLWRNORM
        events & (if data { 0x41 } else { 0 } | 0x104)
    }

    fn recv(&self, nonblock: bool, flags: u32) -> R<(usize, Queued)> {
        const PEEK: u32 = 2;
        const DONTWAIT: u32 = 0x40;
        let nonblock = nonblock || flags & DONTWAIT != 0;
        let timeout = self.sock.rcvtimeo_ms.load(Ordering::Relaxed);
        self.sock.block(nonblock, 1, timeout, || {
            let mut st = self.st.lock().unwrap();
            self.drain(&mut st);
            let q = if flags & PEEK != 0 {
                st.queue.front().map(|q| Queued {
                    kind: q.kind,
                    data: q.data.clone(),
                })
            } else {
                st.queue.pop_front()
            };
            let q = q.ok_or(crate::tcp::WSAEWOULDBLOCK)?;
            if flags & PEEK == 0 {
                st.queued -= q.data.len() + 512;
            }
            Ok((q.data.len(), q))
        })
    }

    /// read(): the next frame, cut to the buffer.
    pub(crate) fn read(&self, nonblock: bool, buf: &mut [u8]) -> R<usize> {
        let (len, q) = self.recv(nonblock, 0)?;
        let n = len.min(buf.len());
        buf[..n].copy_from_slice(&q.data[..n]);
        Ok(n)
    }

    /// mmap of the ring.
    pub(crate) fn map(&self, at: engine_cpu::mem::At, len: u64, prot: u32, off: u64) -> R<u64> {
        let mut st = self.st.lock().unwrap();
        let r = st.ring.as_mut().ok_or(EINVAL)?;
        if off != 0 || engine_cpu::mem::page_up(len) != r.len() {
            return Err(EINVAL);
        }
        let start = self.mem.map_at(at, len, prot, &self.name())?;
        r.base = start;
        r.head = 0;
        Ok(start)
    }

    fn setsockopt(&self, p: &Process, level: u64, name: u64, ptr: u64, len: u64) -> R<()> {
        if (len as i32) < 0 {
            return Err(EINVAL);
        }
        let val = guest::copy(&p.mem, ptr, (len as usize).min(256))?;
        let word = |i: usize| {
            let b = val.get(i * 4..i * 4 + 4).ok_or(EINVAL)?;
            Ok::<u32, i32>(u32::from_le_bytes(b.try_into().unwrap()))
        };
        let mut st = self.st.lock().unwrap();
        // what has arrived so far is judged by the settings so far
        self.drain(&mut st);
        match (level, name) {
            (SOL_PACKET, 1 | 2) => {
                // PACKET_ADD/DROP_MEMBERSHIP (promiscuous mode): every frame is seen anyway
                if val.len() < 16 {
                    return Err(EINVAL);
                }
                let index = word(0)?;
                if !crate::netlink::ifaces().iter().any(|i| i.index == index) {
                    return Err(ENODEV);
                }
            }
            (SOL_PACKET, 5) => {
                if st.version != TPACKET_V2 {
                    return Err(EINVAL); // shortcut: V2 rings only
                }
                let req = [word(0)?, word(1)?, word(2)?, word(3)?];
                let ring = Ring::new(req, st.reserve)?;
                if let Some(old) = &st.ring {
                    let mapped = old.base != 0
                        && p.mem
                            .vma_at(old.base)
                            .is_some_and(|(_, v)| v.name == self.name());
                    if ring.is_some() || mapped {
                        return Err(EBUSY);
                    }
                }
                st.queue.clear();
                st.queued = 0;
                st.ring = ring;
            }
            (SOL_PACKET, 8) => st.auxdata = word(0)?,
            (SOL_PACKET, 10 | 12) => {
                let v = word(0)?;
                if st.ring.is_some() {
                    return Err(EBUSY);
                }
                match name {
                    10 if v <= TPACKET_V2 => st.version = v,
                    12 if v <= 1 << 16 => st.reserve = v,
                    _ => return Err(EINVAL),
                }
            }
            (SOL_PACKET, 23) => {
                st.ignore_outgoing = word(0)?;
                if st.ignore_outgoing > 1 {
                    return Err(EINVAL);
                }
            }
            (SOL_SOCKET, 26) => {
                // struct sock_fprog { u16 len; padding; u64 filter }
                if len != 16 {
                    return Err(EINVAL);
                }
                let n = u16::from_le_bytes([val[0], val[1]]) as usize;
                if n == 0 || n > crate::bpf::MOST {
                    return Err(EINVAL);
                }
                let code = u64::from_le_bytes(val[8..16].try_into().unwrap());
                st.filter = Some(crate::bpf::parse(&guest::copy(&p.mem, code, n * 8)?)?);
            }
            (SOL_SOCKET, 27) => {
                st.filter.take().ok_or(ENOENT)?;
            }
            (SOL_SOCKET, 8 | 33) => {} // the buffer that counts is ours
            (SOL_SOCKET, _) => self.sock.setopt(level, name, &val)?,
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }

    fn getsockopt(&self, p: &Process, level: u64, name: u64, out: u64, lenp: u64) -> R<()> {
        let cap: i32 = guest::read_val(&p.mem, lenp)?;
        if cap < 0 {
            return Err(EINVAL);
        }
        let int = |v: u32| v.to_le_bytes().to_vec();
        let mut st = self.st.lock().unwrap();
        let v = match (level, name) {
            (SOL_PACKET, 6) => {
                // PACKET_STATISTICS, dropped ones included in the first; reading resets
                self.drain(&mut st);
                let v = [int(st.packets), int(st.drops)].concat();
                (st.packets, st.drops) = (0, 0);
                v
            }
            // PACKET_HDRLEN of the version asked about
            (SOL_PACKET, 11) => match guest::read_val(&p.mem, out)? {
                TPACKET_V2 => int(HDR),
                _ => return Err(EINVAL),
            },
            (SOL_PACKET, 8) => int(st.auxdata),
            (SOL_PACKET, 10) => int(st.version),
            (SOL_PACKET, 12) => int(st.reserve),
            (SOL_PACKET, 23) => int(st.ignore_outgoing),
            (SOL_SOCKET, 3) => int(3), // SO_TYPE: SOCK_RAW
            (SOL_SOCKET, 4) => int(0), // SO_ERROR
            (SOL_SOCKET, 39) => int(AF_PACKET as u32),
            (SOL_SOCKET, 38) => int(u16::from_le_bytes(st.proto) as u32),
            (SOL_SOCKET, 48) => int(0), // SO_BPF_EXTENSIONS: none (bpf.rs)
            (SOL_SOCKET, _) => self.sock.getopt(level, name)?,
            _ => return Err(ENOPROTOOPT),
        };
        let n = v.len().min(cap as usize);
        guest::write(&p.mem, out, &v[..n])?;
        guest::write_val(&p.mem, lenp, &(n as u32))
    }

    /// The socket calls (42-55, 288).
    pub(crate) fn call(&self, p: &Process, f: &OpenFile, nr: u64, a: [u64; 6]) -> R<Flow> {
        let m = &p.mem;
        let ok = |n: u64| Ok(Flow::Ret(n));
        match nr {
            45 => {
                // recvfrom(fd, buf, len, flags, addr, alen)
                const TRUNC: u32 = 0x20;
                let flags = a[3] as u32;
                let (len, q) = self.recv(f.nonblock(), flags)?;
                let n = len.min(a[2] as usize);
                guest::write(m, a[1], &q.data[..n])?;
                if a[4] != 0 && a[5] != 0 {
                    let from = source(q.kind, q.data.get(12..14).unwrap_or(&[8, 0]));
                    crate::net::put_addr(p, a[4], a[5], &from)?;
                }
                ok(if flags & TRUNC != 0 { len } else { n } as u64)
            }
            49 => {
                if (a[2] as i32) < 20 {
                    return Err(EINVAL);
                }
                let b = guest::copy(m, a[1], 20)?;
                if b[..2] != [AF_PACKET as u8, 0] {
                    return Err(EINVAL);
                }
                let index = i32::from_le_bytes(b[4..8].try_into().unwrap());
                let there = |i: &crate::netlink::Iface| i.index == index as u32;
                if index != 0 && !crate::netlink::ifaces().iter().any(there) {
                    return Err(ENODEV);
                }
                let mut st = self.st.lock().unwrap();
                self.drain(&mut st);
                self.hear(&mut st, [b[2], b[3]])?;
                st.ifindex = index;
                ok(0)
            }
            51 => {
                let st = self.st.lock().unwrap();
                let mut name = source(0, &st.proto);
                name[4..8].copy_from_slice(&st.ifindex.to_le_bytes());
                let lo = st.ifindex == 1;
                if !lo {
                    name[8..].fill(0);
                }
                crate::net::put_addr(p, a[1], a[2], &name[..if lo { 18 } else { 12 }])?;
                ok(0)
            }
            54 => {
                self.setsockopt(p, a[1], a[2], a[3], a[4])?;
                ok(0)
            }
            55 => {
                self.getsockopt(p, a[1], a[2], a[3], a[4])?;
                ok(0)
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        let st = self.st.get_mut().unwrap_or_else(|e| e.into_inner());
        if let Some((at, _)) = st.tap {
            crate::tap::unwatch(at, self.port);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine_cpu::mem::At;

    /// Both halves over real sockets: what the hooks send is what the capture reads and what
    /// lands in its ring. Under Wine it needs WINLINUX_NO_SANDBOX=1 (no private namespaces).
    #[test]
    fn a_capture_gets_a_connection() {
        use crate::net::{AF_INET, to_win};
        let shared = vec![0u64; size_of::<crate::tap::Shared>().div_ceil(8)].leak();
        // SAFETY: zeroed, aligned, large enough and never freed.
        unsafe { crate::tap::attach(shared.as_ptr().cast(), b"packet-test") };
        assert!(crate::tap::on().is_none());
        let mem = Arc::new(GuestMemory::new().unwrap());
        let k = Packet::new(mem.clone(), u16::from_le_bytes(ALL)).unwrap();
        let t = crate::tap::on().unwrap();

        let any = to_win(vec![2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let l = Sock::new(AF_INET, 1, 0).unwrap();
        // SAFETY: valid socket + sockaddr.
        unsafe {
            assert_eq!(ws::bind(l.s(), any.as_ptr().cast(), 16), 0);
            assert_eq!(ws::listen(l.s(), 4), 0);
        }
        let addr = l.name(false).unwrap();
        // other tests of this binary talk on loopback meanwhile: keep to our port
        let port = u16::from_be_bytes([addr[2], addr[3]]) as u32;
        let ours = [
            (0x28, 34),
            (0x02_0015, port),
            (0x28, 36),
            (0x0100_0015, port),
            (6, 0x40000),
            (6, 0),
        ];
        let code: Vec<u8> = ours
            .iter()
            .flat_map(|&(op, k): &(u32, u32)| [op.to_le_bytes(), k.to_le_bytes()].concat())
            .collect();
        k.st.lock().unwrap().filter = Some(crate::bpf::parse(&code).unwrap());
        let c = Sock::new(AF_INET, 1, 0).unwrap();
        let seen = crate::tap::connecting(t, &c, &addr, &addr).unwrap();
        // SAFETY: valid socket + sockaddr; non-blocking connect.
        unsafe { ws::connect(c.s(), addr.as_ptr().cast(), 16) };
        let srv = l
            .block(false, 1, 2000, || {
                // SAFETY: valid socket; no address asked for.
                match unsafe { ws::accept(l.s(), std::ptr::null_mut(), std::ptr::null_mut()) } {
                    ws::INVALID_SOCKET => Err(crate::tcp::WSAEWOULDBLOCK),
                    n => Ok(n),
                }
            })
            .unwrap();
        let srv = Sock::wrap(srv, 1, 2, crate::tcp::UP);
        seen.answered(&c, &Ok(()));
        crate::tap::accepted(t, &srv);
        assert_eq!(c.send(b"abc", 0, false, None).unwrap(), 3);
        std::thread::sleep(std::time::Duration::from_millis(100));

        // the first half through the queue, the rest into a ring
        let mut b = [0u8; 256];
        let mut flags = Vec::new();
        let mut lengths = Vec::new();
        for _ in 0..4 {
            lengths.push(k.read(true, &mut b).unwrap());
            flags.push(b[14 + 20 + 13]);
        }
        assert_eq!(flags, [2, 2, 0x12, 0x12]);
        assert_eq!(lengths, [74; 4]);
        let ring = Ring::new([4096, 1, 256, 16], 4).unwrap().unwrap();
        let base = mem.map_at(At::Hint(0), 4096, 3, &k.name()).unwrap();
        {
            let mut st = k.st.lock().unwrap();
            st.queue.clear();
            st.ring = Some(Ring { base, ..ring });
            st.reserve = 4;
            st.packets = 0;
        }
        assert_eq!(k.readiness(1), 0);
        assert_eq!(c.send(b"de", 0, false, None).unwrap(), 2);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(k.readiness(1), 1);
        let mut slot = [0u8; 256];
        guest::read(&mem, base, &mut slot).unwrap();
        let word = |i: usize| u32::from_le_bytes(slot[i..i + 4].try_into().unwrap());
        assert_eq!(
            (word(0), word(4), word(8), word(12)),
            (1, 68, 68, 84 << 16 | 70)
        );
        assert_eq!(
            (slot[32], slot[42], &slot[70 + 66..70 + 68]),
            (17, OUTGOING, &b"de"[..])
        );
        let st = k.st.lock().unwrap();
        assert_eq!((st.packets, st.drops), (4, 0));
        drop(st);
        drop(k);
        assert!(crate::tap::on().is_none(), "the capture is gone");
    }

    #[test]
    fn a_ring_is_checked_like_linux() {
        let ring = |req| Ring::new(req, 4).map(|r| r.map(|r| (r.len(), r.per_block)));
        assert_eq!(ring([131072, 16, 65616, 16]), Ok(Some((2 << 20, 1))));
        assert_eq!(ring([0, 0, 0, 0]), Ok(None));
        assert_eq!(ring([4096, 0, 64, 1]), Err(EINVAL));
        assert_eq!(ring([100, 1, 100, 1]), Err(EINVAL));
        assert_eq!(ring([4096, 1, 48, 85]), Err(EINVAL), "no room for headers");
        assert_eq!(ring([8192, 8, 4096, 15]), Err(EINVAL));
        assert_eq!(ring([1 << 30, 8, 4096, 8 << 18]), Err(ENOMEM));
        assert_eq!(frame_at(4), 70);
    }
}
