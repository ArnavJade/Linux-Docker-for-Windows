//! AF_PACKET SOCK_RAW as tcpdump (libpcap) and suricata use it: bind, socket filter, a
//! TPACKET_V2 ring, a TPACKET_V3 ring of blocks or recvfrom, statistics.
//!
//! No kernel here sees a frame: each one is rebuilt from the socket calls of this container's
//! processes (tap.rs), as Linux's `lo` would show it. So a capture cannot show: what no
//! process of this container sent, retransmits, windows, SACK, true sequence numbers and
//! segment sizes, delayed acknowledgements, timing, checksum offload, ARP, ICMP, injected
//! packets, or a frame lost on the way.
//!
//! The frames arrive as datagrams at a UDP socket on 127.0.0.1 and wait there until the
//! program looks. shortcut: what does not fit in its buffer is lost without being counted.
//! shortcut: SOCK_RAW only (no SOCK_DGRAM), no TPACKET_V1, no sendto or recvmsg, and a child
//! after fork does not inherit the socket. A V3 block is handed over when it is full, or when
//! the program looks and has no other: the time of `tp_retire_blk_tov` is not measured, and no
//! frame has an rxhash.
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
const TPACKET_V3: u32 = 2;
/// struct tpacket2_hdr, and the sockaddr_ll behind it
const HDR: u32 = 32;
/// struct tpacket3_hdr, and struct tpacket_block_desc before the frames of a block
const HDR3: u32 = 48;
const BLOCK_HDR: u32 = 48;
/// tp_status
const USER: u32 = 1;
const LOSING: u32 = 4;
const TIMED_OUT: u32 = 32;
const LL: u32 = 20;
/// Frames that wait for recvfrom hold about this much, as Linux's default buffer.
const QUEUE: usize = 212992;
/// A ring is at most this long. Linux ends where its memory does; suricata with one thread
/// asks for 2049 blocks of 128 KiB.
const RING: u64 = 4 << 30;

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
    timestamp: u32,
    ignore_outgoing: u32,
    ring: Option<Ring>,
    queue: VecDeque<Queued>,
    queued: usize,
    packets: u32,
    drops: u32,
    /// How often a V3 ring was found full.
    froze: u32,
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
    /// The slot to fill next; of a V3 ring the block.
    head: u32,
    /// Where it is mapped; 0 = nowhere.
    base: u64,
    /// TPACKET_V3: frames fill blocks, which are handed over.
    blocks: Option<Blocks>,
}

/// The block that a V3 ring fills.
struct Blocks {
    /// Where its first frame goes: behind its header and what the program keeps there.
    first: u32,
    /// Where the next one goes; 0: it holds none.
    end: u32,
    /// Where the last one is, and its time.
    last: (u32, (u32, u32)),
    count: u32,
    seq: u64,
    /// Was not free when the last frame came.
    full: bool,
}

impl Ring {
    /// struct tpacket_req, checked as Linux does; `private`: tp_sizeof_priv of a V3 ring.
    /// None: no ring (all zero).
    fn new(req: [u32; 4], reserve: u32, private: Option<u32>) -> R<Option<Ring>> {
        let [block, blocks, slot, frames] = req;
        if blocks == 0 {
            return if frames == 0 { Ok(None) } else { Err(EINVAL) };
        }
        let total = block as u64 * blocks as u64;
        let header = if private.is_some() { HDR3 } else { HDR };
        let least = header as u64 + LL as u64 + reserve as u64;
        let first = private.map(|p| BLOCK_HDR as u64 + (p as u64).next_multiple_of(8));
        if block == 0
            || block % 4096 != 0
            || slot % 16 != 0
            || (slot as u64) < least
            || first.is_some_and(|f| (block as u64) < f + least)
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
            blocks: first.map(|f| Blocks {
                first: f as u32,
                end: 0,
                last: (0, (0, 0)),
                count: 0,
                seq: 0,
                full: false,
            }),
        }))
    }

    fn len(&self) -> u64 {
        self.frames as u64 / self.per_block as u64 * self.block as u64
    }

    /// Slots, or of a V3 ring blocks: what `head` counts.
    fn places(&self) -> u32 {
        match self.blocks {
            Some(_) => self.frames / self.per_block,
            None => self.frames,
        }
    }

    fn at(&self, i: u32) -> u64 {
        if self.blocks.is_some() {
            return self.base + i as u64 * self.block as u64;
        }
        self.base
            + (i / self.per_block) as u64 * self.block as u64
            + (i % self.per_block) as u64 * self.slot as u64
    }

    /// The status of place `i`, if our mapping is still there.
    fn status(&self, m: &GuestMemory, name: &str, i: u32) -> Option<u32> {
        let at = self.at(i);
        let ours = self.base != 0 && m.vma_at(at).is_some_and(|(_, v)| v.name == name);
        let word = if self.blocks.is_some() { 8 } else { 0 };
        ours.then(|| guest::read_val(m, at + word).ok()).flatten()
    }
}

/// Where the frame starts behind its `header`: the IP header at a multiple of 16 bytes.
fn frame_at(header: u32, reserve: u32) -> u32 {
    (header + LL + 16).next_multiple_of(16) + reserve - 14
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
        if r.blocks.is_some() {
            return self.append(m, name, kind, time, frame, keep);
        }
        let at = r.at(r.head);
        let mac = frame_at(HDR, self.reserve);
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

    /// TPACKET_V3: the frame goes behind those of the open block.
    fn append(
        &mut self,
        m: &GuestMemory,
        name: &str,
        kind: u8,
        time: (u32, u32),
        frame: &[u8],
        keep: usize,
    ) {
        let mac = frame_at(HDR3, self.reserve);
        let Some((r, b)) = self
            .ring
            .as_ref()
            .and_then(|r| Some((r, r.blocks.as_ref()?)))
        else {
            return;
        };
        // what is longer than a block is cut to it
        let snap = keep.min(r.block.saturating_sub(b.first + mac) as usize);
        let size = (mac + snap as u32).next_multiple_of(8);
        if b.end != 0 && b.end + size >= r.block {
            self.hand_over(m, name, 0);
        }
        let lost = self.drops != 0;
        let Some(r) = &mut self.ring else { return };
        let free = r.status(m, name, r.head) == Some(0);
        let at = r.at(r.head);
        let Some(b) = &mut r.blocks else { return };
        if !free {
            self.drops = self.drops.wrapping_add(1);
            self.froze = self
                .froze
                .wrapping_add(!std::mem::replace(&mut b.full, true) as u32);
            return;
        }
        let open = b.end == 0;
        let o = if open { b.first } else { b.end };
        let mut h = Vec::with_capacity((HDR3 + LL) as usize);
        for v in [
            size, // tp_next_offset; of the last one 0, see hand_over
            time.0,
            time.1,
            snap as u32,
            frame.len() as u32,
            USER | if lost { LOSING } else { 0 },
            mac | (mac + 14) << 16,
        ] {
            h.extend(v.to_le_bytes());
        }
        h.resize(HDR3 as usize, 0); // no rxhash, no VLAN
        h.extend(source(kind, &frame[12..14]));
        let written = guest::write(m, at + o as u64, &h)
            .and_then(|()| guest::write(m, at + (o + mac) as u64, &frame[..snap]))
            .and_then(|()| {
                if !open {
                    return Ok(());
                }
                // struct tpacket_block_desc but for what hand_over says
                let desc = [TPACKET_V3, BLOCK_HDR, 0, 0, b.first, 0];
                let mut d: Vec<u8> = desc.iter().flat_map(|v| v.to_le_bytes()).collect();
                d.extend((b.seq + 1).to_le_bytes());
                d.extend(time.0.to_le_bytes());
                d.extend(time.1.to_le_bytes());
                guest::write(m, at, &d)
            });
        if written.is_err() {
            self.drops = self.drops.wrapping_add(1);
            return;
        }
        if open {
            (b.seq, b.count, b.full) = (b.seq + 1, 0, false);
        }
        (b.end, b.last, b.count) = (o + size, (o, time), b.count + 1);
    }

    /// Gives the open V3 block to the program, if it holds a frame.
    fn hand_over(&mut self, m: &GuestMemory, name: &str, why: u32) {
        let why = USER | why | if self.drops != 0 { LOSING } else { 0 };
        let Some(r) = &mut self.ring else { return };
        let (at, places) = (r.at(r.head), r.places());
        let ours = r.status(m, name, r.head).is_some();
        let Some(b) = r.blocks.as_mut().filter(|b| b.end != 0) else {
            return;
        };
        let (o, time) = b.last;
        let written = ours
            && guest::write_val(m, at + o as u64, &0u32)
                .and_then(|()| guest::write_val(m, at + 12, &b.count))
                .and_then(|()| guest::write_val(m, at + 20, &b.end))
                .and_then(|()| guest::write_val(m, at + 40, &[time.0, time.1]))
                .and_then(|()| {
                    std::sync::atomic::fence(Ordering::Release);
                    guest::write_val(m, at + 8, &why)
                })
                .is_ok();
        b.end = 0;
        if written {
            r.head = (r.head + 1) % places;
        }
    }

    /// The timer of a V3 ring, which is run when the program looks: an open block is handed
    /// over if the program has given back the one before, so that it has nothing else to read.
    fn retire(&mut self, m: &GuestMemory, name: &str) {
        let Some(r) = self.ring.as_ref().filter(|r| r.blocks.is_some()) else {
            return;
        };
        let before = (r.head + r.places() - 1) % r.places();
        if r.status(m, name, before) == Some(0) {
            self.hand_over(m, name, TIMED_OUT);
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
        st.retire(&self.mem, &name);
    }

    /// poll and epoll.
    pub(crate) fn readiness(&self, events: u32) -> u32 {
        let mut st = self.st.lock().unwrap();
        self.drain(&mut st);
        let data = match &st.ring {
            // Linux looks at the slot before the next one to fill
            Some(r) => {
                let last = (r.head + r.places() - 1) % r.places();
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
        if let Some(b) = &mut r.blocks {
            b.end = 0;
        }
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
                let private = match st.version {
                    TPACKET_V2 => None,
                    // struct tpacket_req3: retire_blk_tov (see `retire`), sizeof_priv and
                    // feature_req_word, which must all be there
                    TPACKET_V3 => Some(word(6).and_then(|_| word(5))?),
                    _ => return Err(EINVAL), // shortcut: no V1 rings
                };
                let req = [word(0)?, word(1)?, word(2)?, word(3)?];
                let ring = Ring::new(req, st.reserve, private)?;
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
                    10 if v <= TPACKET_V3 => st.version = v,
                    12 if v <= 1 << 16 => st.reserve = v,
                    _ => return Err(EINVAL),
                }
            }
            (SOL_PACKET, 17) => {
                // PACKET_TIMESTAMP asks for a hardware clock, which lo has on no machine
                if len != 4 {
                    return Err(EINVAL);
                }
                st.timestamp = word(0)?;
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
                let mut v = [int(st.packets), int(st.drops)].concat();
                if st.version == TPACKET_V3 {
                    v.extend(int(st.froze)); // struct tpacket_stats_v3
                }
                (st.packets, st.drops, st.froze) = (0, 0, 0);
                v
            }
            // PACKET_HDRLEN of the version asked about
            (SOL_PACKET, 11) => match guest::read_val(&p.mem, out)? {
                TPACKET_V2 => int(HDR),
                TPACKET_V3 => int(HDR3),
                _ => return Err(EINVAL),
            },
            (SOL_PACKET, 8) => int(st.auxdata),
            (SOL_PACKET, 10) => int(st.version),
            (SOL_PACKET, 12) => int(st.reserve),
            (SOL_PACKET, 17) => int(st.timestamp),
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
        let ring = Ring::new([4096, 1, 256, 16], 4, None).unwrap().unwrap();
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
        let ring = |req| Ring::new(req, 4, None).map(|r| r.map(|r| (r.len(), r.per_block)));
        assert_eq!(ring([131072, 16, 65616, 16]), Ok(Some((2 << 20, 1))));
        assert_eq!(ring([0, 0, 0, 0]), Ok(None));
        assert_eq!(ring([4096, 0, 64, 1]), Err(EINVAL));
        assert_eq!(ring([100, 1, 100, 1]), Err(EINVAL));
        assert_eq!(ring([4096, 1, 48, 85]), Err(EINVAL), "no room for headers");
        assert_eq!(ring([8192, 8, 4096, 15]), Err(EINVAL));
        assert_eq!(ring([1 << 30, 8, 4096, 8 << 18]), Err(ENOMEM));
        assert_eq!((frame_at(HDR, 4), frame_at(HDR3, 4)), (70, 86));
        // V3: a block must hold its header, what the program keeps there and one header
        let v3 = |block, private| Ring::new([block, 2, 4096, 2 * (block / 4096)], 4, Some(private));
        assert_eq!(v3(4096, 4096).err(), Some(EINVAL));
        assert_eq!(v3(4096, u32::MAX).err(), Some(EINVAL));
        let r = v3(8192, 100).unwrap().unwrap();
        assert_eq!((r.places(), r.blocks.unwrap().first), (2, 152));
    }

    /// The layout of TPACKET_V3 as Linux fills it (tests/fixtures/packet.rs asserts it there).
    #[test]
    fn a_v3_block_is_filled_like_linux() {
        const B: u64 = 4096;
        let mem = GuestMemory::new().unwrap();
        let base = mem.map_at(At::Hint(0), 2 * B, 3, "ring").unwrap();
        let ring = Ring::new([4096, 2, 2048, 4], 4, Some(100))
            .unwrap()
            .unwrap();
        let mut st = State {
            ring: Some(Ring { base, ..ring }),
            reserve: 4,
            ..Default::default()
        };
        let frame: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let add = |st: &mut State, n, sec| st.deliver(&mem, "ring", HOST, (sec, 7), &frame[..n]);
        let word = |at: u64| guest::read_val::<u32>(&mem, base + at).unwrap();
        let desc = |block: u64| -> Vec<u32> { (0..12).map(|i| word(block * B + i * 4)).collect() };

        // no frame, no block
        st.retire(&mem, "ring");
        assert_eq!(word(8), 0);
        add(&mut st, 74, 5);
        add(&mut st, 66, 6);
        assert_eq!(word(8), 0, "not before the program looks");
        st.retire(&mem, "ring");
        // the frames: 86 + 74 and 86 + 66 bytes, on multiples of 8
        assert_eq!(
            desc(0),
            [2, 48, 33, 2, 152, 152 + 160 + 152, 1, 0, 5, 7, 6, 7]
        );
        let header: Vec<u32> = (0..7).map(|i| word(152 + i * 4)).collect();
        assert_eq!(header, [160, 5, 7, 74, 74, 1, 86 | 100 << 16]);
        assert_eq!((word(152 + 160), word(152 + 48) & 0xffff), (0, 17));
        let mut got = [0u8; 74];
        guest::read(&mem, base + 152 + 86, &mut got).unwrap();
        assert_eq!(got, frame[..74]);

        // the second block waits while the program has the first
        add(&mut st, 74, 8);
        st.retire(&mem, "ring");
        assert_eq!(word(B + 8), 0);
        // one that fits no more closes it, and both are the program's: the frame is lost
        add(&mut st, 5000, 9);
        assert_eq!((word(B + 8), word(B + 12)), (1, 1));
        assert_eq!((st.packets, st.drops, st.froze), (4, 1, 1));
        add(&mut st, 74, 9);
        assert_eq!((st.drops, st.froze), (2, 1));

        // given back: a frame longer than a block is cut to it
        guest::write_val(&mem, base + 8, &0u32).unwrap();
        add(&mut st, 5000, 10);
        assert_eq!((word(152 + 12), word(152 + 16)), (4096 - 152 - 86, 5000));
        assert_eq!(word(152 + 20), 1 | 4, "frames were lost");
        guest::write_val(&mem, base + B + 8, &0u32).unwrap();
        st.retire(&mem, "ring");
        assert_eq!((word(8), word(24)), (1 | 4 | 32, 3));
    }
}
