//! AF_UNIX sockets in software (design §2.6: Windows AF_UNIX lacks SOCK_DGRAM,
//! SOCK_SEQPACKET and SCM_RIGHTS). There is no broker (HANDOFF D16), so every
//! connection is one duplex, overlapped, *message-mode* named pipe between the two
//! processes, and every pipe message is a `Hdr` + payload: datagram boundaries,
//! sender credentials and passed fds travel with the data.
//!
//! Names: bind(path) creates an S_IFSOCK inode whose inline data is the pipe name;
//! abstract names (`\0name`) hash to a pipe name scoped by the container hostname.
//! A listening (or bound datagram) socket serves its name with a per-process
//! `Pump` thread that queues accepted connections / received datagrams. Connections go
//! to one `Queue` per name, so whichever process accepts gets them; a datagram stays in
//! the process that received it (shortcut: a prefork datagram server). A process that
//! inherits such a socket starts its own pump once it accepts, receives or polls.
//!
//! SCM_RIGHTS: the sender duplicates each handle into itself and sends its value;
//! the receiver pulls it with DUPLICATE_CLOSE_SOURCE (see `fork::files_to_bytes`).
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use crate::pipe::{self, Handle};
use crate::rest::{Kept, Rest};
use crate::sockopt::NOWAIT;
use crate::vfs::{FileKind, OpenFile, Target};
use crate::waiter::{LOOK, WaitSet, Waiters};
use crate::{Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_vfs::inode::{Data, Inode};
use engine_vfs::named::{CreateEventW as NamedEvent, CreateFileMappingW, CreateMutexW, OpenEventW};
use engine_vfs::peer;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;

pub const STREAM: u32 = 1;
pub const DGRAM: u32 = 2;
const RAW: u32 = 3;
pub const SEQPACKET: u32 = 5;
const HDR: usize = 36;
const KIND_DATA: u32 = 0;
const KIND_HELLO: u32 = 1;
const KIND_EOF: u32 = 2;
/// Carries nothing: wakes the peer's waiters after a shutdown.
const KIND_WAKE: u32 = 3;
/// Bits of a `Link` end: shutdown(SHUT_RD), shutdown(SHUT_WR), closed with unread data.
const SHUT_RD: u32 = 1;
const SHUT_WR: u32 = 2;
const UNREAD: u32 = 4;
/// Without SO_PASSCRED: credentials go with a message only if one side wants them when it is
/// sent. What a client sends before it is accepted always has them (as before Linux 6.16).
const PLAIN: u32 = 8;
/// Largest datagram (Linux default wmem_max-ish); stream writes are chunked to this.
const MAX_MSG: usize = 212_992;
const PIPE_ROOM: u32 = 1 << 19;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
/// The credentials of a message that was sent without any.
const NO_CRED: Cred = [0, 65534, 65534];
/// Linux's wmem_max / rmem_max.
const BUF_MAX: u32 = 212_992;
const MSG_PEEK: u32 = 2;
const MSG_TRUNC: u32 = 0x20;
pub(crate) const MSG_CTRUNC: u32 = 8;
const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;
pub(crate) const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

/// Linux (pid, euid, egid) of a process.
pub type Cred = [u32; 3];

pub fn cred_of(p: &Process) -> Cred {
    let c = p.cred.lock().unwrap();
    [p.pid, c.uid[1], c.gid[1]]
}

/// One received pipe message, parsed.
struct Msg {
    data: Vec<u8>,
    off: usize,
    fds: Vec<Arc<OpenFile>>,
    from: Vec<u8>,
    cred: Cred,
}

/// What the two ends of a connection know of each other beyond the pipe: a shared section
/// with a `Shared`. The client names it in its hello. A datagram socket with a name has one
/// for all who send to it (`served`): they are side 0 together.
/// shortcut: so what others have queued there counts against a sender's SO_SNDBUF; Linux
/// counts it alone, and stops at 11 messages those that the receiver is not connected to.
struct Link {
    name: String,
    _map: Handle,
    at: *const Shared,
    /// 0 = the client's end, 1 = the server's.
    side: usize,
    /// Per side: set when that side's send buffer has room again (auto reset).
    room: [OnceLock<Handle>; 2],
}

/// Every field per side.
#[repr(C)]
struct Shared {
    /// SHUT_ bits and UNREAD.
    bits: [AtomicU32; 2],
    /// Sent and not yet taken by the peer: what SO_SNDBUF limits.
    queued: [AtomicU32; 2],
    /// Not 0: a sender waits, to be woken once `queued` is below this.
    want: [AtomicU32; 2],
    /// Messages sent: each is a new edge for the peer's epoll.
    sent: [AtomicU32; 2],
    /// Bytes sent and not yet taken by the peer, of a connection: its FIONREAD. Below zero while
    /// the peer is faster than the sender's count.
    bytes: [AtomicI32; 2],
}

/// What a queued message costs the send buffer besides its bytes (Linux counts the skb).
const SKB: usize = 512;

// SAFETY: the view lives as long as the Link and holds only atomics.
unsafe impl Send for Link {}
// SAFETY: as above.
unsafe impl Sync for Link {}

impl Link {
    fn open(name: String, side: usize) -> Option<Arc<Link>> {
        let w = wide(&name);
        let size = size_of::<Shared>();
        // SAFETY: a pagefile section of `size` bytes (one page), mapped until `drop`.
        unsafe {
            let h = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                engine_vfs::sandbox::shared(),
                PAGE_READWRITE,
                0,
                size as u32,
                w.as_ptr(),
            );
            if h.is_null() {
                return None;
            }
            let _map = Handle(h);
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size);
            (!v.Value.is_null()).then(|| {
                Arc::new(Link {
                    name,
                    _map,
                    at: v.Value.cast(),
                    side,
                    room: Default::default(),
                })
            })
        }
    }

    fn shared(&self) -> &Shared {
        // SAFETY: mapped and aligned, see `open`.
        unsafe { &*self.at }
    }

    fn end(&self, other: bool) -> &AtomicU32 {
        &self.shared().bits[self.side ^ other as usize]
    }

    /// Our end has SO_PASSCRED, or not.
    fn passcred(&self, on: bool) {
        if on {
            self.end(false).fetch_and(!PLAIN, Ordering::SeqCst);
        } else {
            self.end(false).fetch_or(PLAIN, Ordering::SeqCst);
        }
    }

    /// What we have on the way to the peer.
    fn queued(&self) -> usize {
        self.shared().queued[self.side].load(Ordering::SeqCst) as usize
    }

    /// The event that says `side` has room again.
    fn room(&self, side: usize) -> HANDLE {
        let h = self.room[side].get_or_init(|| {
            let name = wide(&format!("{}-room{side}", self.name));
            // SAFETY: a NUL-terminated name.
            Handle(unsafe { NamedEvent(engine_vfs::sandbox::shared(), 0, 0, name.as_ptr()) })
        });
        h.0
    }

    /// We are about to wait for room: the event, which the peer sets once a quarter of
    /// `sndbuf` or less is in use (as Linux wakes its writers, not for every message).
    fn want_room(&self, sndbuf: usize) -> HANDLE {
        let h = self.room(self.side);
        self.shared().want[self.side].store(sndbuf as u32 / 4 + 1, Ordering::SeqCst);
        h
    }

    /// `len` bytes of `side` are not on their way any more; what is.
    fn less(&self, side: usize, len: usize) -> u32 {
        let cost = (len + SKB) as u32;
        let less = |q: u32| Some(q.saturating_sub(cost));
        let was = self.shared().queued[side].try_update(Ordering::SeqCst, Ordering::SeqCst, less);
        was.map_or(0, |q| q.saturating_sub(cost))
    }

    /// We took a message of `len` bytes that the peer sent.
    fn took(&self, len: usize) {
        self.shared().bytes[self.side ^ 1].fetch_sub(len as i32, Ordering::SeqCst);
        self.left(self.less(self.side ^ 1, len));
    }

    /// We have nothing of the peer's: what still counts was lost with a process that had taken it.
    fn took_all(&self) {
        let queued = &self.shared().queued[self.side ^ 1];
        if queued.load(Ordering::SeqCst) != 0 {
            queued.store(0, Ordering::SeqCst);
            self.left(0);
        }
    }

    /// Wakes the peer if it waits for no more than `left` to be on its way.
    fn left(&self, left: u32) {
        let peer = self.side ^ 1;
        if left < self.shared().want[peer].load(Ordering::SeqCst)
            && self.shared().want[peer].swap(0, Ordering::SeqCst) != 0
        {
            // SAFETY: our event.
            unsafe { SetEvent(self.room(peer)) };
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // SAFETY: the view that `open` mapped.
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.at.cast_mut().cast(),
                },
            )
        };
    }
}

const QUEUE: usize = 256;

/// The connections a listening name has waiting, for every process that serves it (a
/// prefork server's parent must not keep what a worker is to accept): their pipe handles,
/// each in the process whose pump connected it.
struct Queue {
    _map: Handle,
    lock: Handle,
    /// Manual reset: set while the queue has entries.
    ev: Handle,
    at: *const Ring,
}

struct Ring {
    pumps: AtomicU32,
    head: AtomicU32,
    len: AtomicU32,
    /// Who called listen(): SO_PEERCRED of its clients.
    cred: [AtomicU32; 3],
    /// Windows pid << 32 | handle there.
    at: [AtomicU64; QUEUE],
}

// SAFETY: the view lives as long as the Queue and holds only atomics.
unsafe impl Send for Queue {}
// SAFETY: as above.
unsafe impl Sync for Queue {}

impl Queue {
    fn open(pipe_name: &str) -> Option<Queue> {
        let base = format!(r"Local\winlinux-uq-{}", pipe_name.replace('\\', "."));
        let [m, l, e] = ["m", "l", "e"].map(|k| wide(&format!("{base}-{k}")));
        let sa = engine_vfs::sandbox::shared();
        let size = size_of::<Ring>();
        // SAFETY: names are NUL-terminated; the section is mapped until `drop`.
        unsafe {
            let map = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                sa,
                PAGE_READWRITE,
                0,
                size as u32,
                m.as_ptr(),
            );
            let lock = CreateMutexW(sa, 0, l.as_ptr());
            let ev = NamedEvent(sa, 1, 0, e.as_ptr());
            if map.is_null() || lock.is_null() || ev.is_null() {
                return None;
            }
            let (_map, lock, ev) = (Handle(map), Handle(lock), Handle(ev));
            let v = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, size);
            (!v.Value.is_null()).then(|| Queue {
                _map,
                lock,
                ev,
                at: v.Value.cast(),
            })
        }
    }

    fn ring(&self) -> &Ring {
        // SAFETY: mapped, see `open`.
        unsafe { &*self.at }
    }

    fn len(&self) -> usize {
        self.ring().len.load(Ordering::SeqCst) as usize
    }

    fn locked<T>(&self, f: impl FnOnce(&Ring) -> T) -> T {
        // SAFETY: our mutex; an abandoned one (its holder died) is taken as well.
        unsafe { WaitForSingleObject(self.lock.0, INFINITE) };
        let r = f(self.ring());
        // SAFETY: we own it now.
        unsafe { ReleaseMutex(self.lock.0) };
        r
    }

    /// Hands a connected instance to whoever accepts; dropped (closed) if there is no room.
    fn push(&self, h: Handle) {
        self.locked(|r| {
            let (head, len) = (r.head.load(Ordering::SeqCst), self.len());
            if len < QUEUE {
                // SAFETY: trivially safe.
                let me = unsafe { GetCurrentProcessId() } as u64;
                let v = me << 32 | h.raw() & 0xffff_ffff;
                r.at[(head as usize + len) % QUEUE].store(v, Ordering::SeqCst);
                r.len.store(len as u32 + 1, Ordering::SeqCst);
                std::mem::forget(h);
                // SAFETY: our event.
                unsafe { SetEvent(self.ev.0) };
            }
        })
    }

    /// The oldest connection, brought over from the process that holds it.
    fn pop(&self) -> Option<Handle> {
        self.locked(|r| {
            let mut got = None;
            while got.is_none() && self.len() > 0 {
                let head = r.head.load(Ordering::SeqCst) as usize;
                let v = r.at[head % QUEUE].load(Ordering::SeqCst);
                r.head.store(((head + 1) % QUEUE) as u32, Ordering::SeqCst);
                r.len.fetch_sub(1, Ordering::SeqCst);
                let (pid, h) = ((v >> 32) as u32, (v & 0xffff_ffff) as usize as HANDLE);
                // SAFETY: the entry names a handle that its process gave up to the queue;
                // if the process is gone, opening or duplicating fails.
                unsafe {
                    if pid == GetCurrentProcessId() {
                        got = Some(Handle(h));
                        continue;
                    }
                    let Some(src) = peer::open(pid, peer::HANDLES) else {
                        continue;
                    };
                    let mut out: HANDLE = std::ptr::null_mut();
                    let me = GetCurrentProcess();
                    let how = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
                    if DuplicateHandle(src.0, h, me, &mut out, 0, 0, how) != 0 {
                        got = Some(Handle(out));
                    }
                }
            }
            if self.len() == 0 {
                // SAFETY: our event.
                unsafe { ResetEvent(self.ev.0) };
            }
            got
        })
    }

    fn set_cred(&self, c: Cred) {
        for (to, v) in self.ring().cred.iter().zip(c) {
            to.store(v, Ordering::SeqCst);
        }
    }

    fn cred(&self) -> Option<Cred> {
        let c = self
            .ring()
            .cred
            .each_ref()
            .map(|v| v.load(Ordering::SeqCst));
        (c[0] != 0).then_some(c)
    }

    /// A pump serves the name (+1) or has ended (-1); the last one closes what waits.
    fn serve(&self, delta: i32) {
        let left = self.locked(|r| {
            r.pumps
                .fetch_add(delta as u32, Ordering::SeqCst)
                .wrapping_add(delta as u32)
        });
        if left == 0 {
            while let Some(h) = self.pop() {
                reset_unaccepted(&h);
            }
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // SAFETY: the view that `open` mapped.
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.at.cast_mut().cast(),
                },
            )
        };
    }
}

/// The listener closed before it accepted this connection: its client gets ECONNRESET.
fn reset_unaccepted(h: &Handle) {
    if let Ok(Some(m)) = read_msg(h.0, true)
        && m.len() >= HDR
        && u32_at(&m, 0) == KIND_HELLO
        && let Some(l) = Link::open(client_hello(&m).1, 1)
    {
        l.end(false).fetch_or(UNREAD, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct St {
    /// sun_path bytes (no trailing NUL; abstract names start with 0); empty = unbound.
    local: Vec<u8>,
    peer: Vec<u8>,
    /// Pipe name this socket serves (bound).
    name: Option<String>,
    /// Held by every descriptor of a bound socket, in every process: while it exists, the
    /// name is taken (abstract) and somebody may still accept (`bound`).
    token: Option<Handle>,
    backlog: Option<usize>,
    conn: Option<Arc<Handle>>,
    /// Datagrams have no peer any more, though `conn` is there.
    /// shortcut: a forked child or a receiver of the socket finds out for itself.
    cut: bool,
    /// Datagram sendto() connection cache: pipe name, client handle, the receiver's `own`.
    dest: Option<(String, Arc<Handle>, Option<Arc<Link>>)>,
    /// A named datagram socket's link with its senders.
    own: Option<Arc<Link>>,
    /// The `own` of the socket that this datagram socket is connected to.
    far: Option<Arc<Link>>,
    /// Pipe name connect() reached.
    server: Option<String>,
    pump: Option<Arc<Pump>>,
    /// Our own SHUT_ bits (also in `link`, for the other processes and the peer).
    shut: u32,
    link: Option<Arc<Link>>,
    peer_cred: Option<Cred>,
    /// SOL_SOCKET options that are only remembered.
    opts: BTreeMap<u32, Vec<u8>>,
}

impl St {
    /// Where what we send is counted.
    fn out(&self) -> Option<&Arc<Link>> {
        self.link.as_ref().or(self.far.as_ref())
    }
}

#[derive(Default)]
struct Rx {
    pending: Option<Msg>,
    /// A message that `drain_hello` met.
    raw: Option<Vec<u8>>,
    eof: bool,
}

pub struct Unix {
    /// SOCK_STREAM / SOCK_DGRAM / SOCK_SEQPACKET
    pub ty: u32,
    /// What fchmod() set: bind() makes the file with it.
    /// shortcut: a fork child starts at 0777 again.
    pub mode: std::sync::atomic::AtomicU32,
    st: Mutex<St>,
    /// Serializes readers and holds a partly read (stream) or peeked message.
    rx: Mutex<Rx>,
    /// Holds that message instead once the connection was handed on (fork, SCM_RIGHTS).
    rest: OnceLock<Rest>,
    passcred: AtomicBool,
    /// SO_RCVTIMEO and SO_SNDTIMEO in microseconds; 0 = none, or `sockopt::NOWAIT`.
    timeo: [AtomicU64; 2],
    /// Credentials of the owning process, for sends that come without a Process (write()).
    me: Mutex<Cred>,
}

impl Drop for Unix {
    fn drop(&mut self) {
        if let Some(pump) = &self.st.get_mut().unwrap().pump {
            pump.stop();
            // when close() returns, no client gets through and those waiting are reset
            let thread = pump.thread.lock().unwrap().take();
            if let Some(t) = thread {
                let _ = t.join();
            }
            pump.discard();
        }
        // The last close with unread data resets the peer (ECONNRESET). The hello of a server
        // that a client never read from is none, and may hide some; nor is the word of the
        // peer's shutdown.
        let st = self.st.get_mut().unwrap();
        let conn = st.conn.as_ref().filter(|h| Arc::strong_count(h) == 1);
        if let Some(h) = conn.map(|h| h.0).filter(|h| last_handle(*h)) {
            self.drain_hello(&mut self.rx.lock().unwrap(), h);
        }
        let (st, rx) = (self.st.get_mut().unwrap(), self.rx.get_mut().unwrap());
        if let (Some(h), Some(l)) = (&st.conn, &st.link)
            && Arc::strong_count(h) == 1
            && last_handle(h.0)
        {
            let unread = rx.pending.is_some()
                || rx.raw.is_some()
                || self.rest.get().is_some_and(|r| !r.is_empty())
                || first_kind(h.0) == Some(KIND_DATA);
            if unread {
                l.end(false).fetch_or(UNREAD, Ordering::SeqCst);
            } else {
                l.end(false).fetch_and(!UNREAD, Ordering::SeqCst);
            }
        }
        // What was passed to us and not received is closed with the last descriptor.
        // shortcut: not for unaccepted connections.
        if let Some(h) = &st.conn
            && Arc::strong_count(h) == 1
            && last_handle(h.0)
        {
            let mut closed = rx.raw.as_ref().is_some_and(|m| close_fds(m));
            // only what is queued now: a sender that waits for room would go on for ever
            let mut queued = pipe::available(h.0).unwrap_or(0) as usize;
            while queued > 0 {
                let Ok(Some(m)) = read_msg(h.0, true) else {
                    break;
                };
                queued = queued.saturating_sub(m.len());
                closed |= close_fds(&m);
            }
            if closed {
                // a pipe that lost its last writer this way must look again at once
                crate::futex_shared::recheck();
            }
        }
    }
}

enum Item {
    Conn(Handle),
    Dgram(Vec<u8>),
}

/// Serves a pipe name: queues connections (stream/seqpacket) or datagrams.
struct Pump {
    /// Datagrams; connections go to `conns`.
    q: Mutex<VecDeque<Item>>,
    /// None for datagram sockets (and if the objects cannot be made: then `q` is used).
    conns: Option<Queue>,
    /// Wakes the pump's own thread (room in the backlog, stop).
    cv: Condvar,
    /// Guest threads waiting for an item.
    w: Arc<Waiters>,
    stop: AtomicBool,
    /// Set with `stop`: ends the wait for a client.
    stop_ev: Handle,
    /// Ends the readers of `clients`: once none waits for a sender any more, or one whose way
    /// ended would still find an instance, and lose its message there.
    end_ev: Handle,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The instance the next client gets (a stream listener's), or 0. Changed under `q`
    /// whenever the handle may go away.
    waiting: AtomicU64,
    /// A datagram socket's instances, while their threads run. Locked after `q`.
    clients: Mutex<Vec<u64>>,
    /// Those of them that wait for a sender. Changed under `q`.
    free: AtomicU32,
    /// Datagrams that came: each is a new edge for epoll. Changed under `q`.
    came: AtomicU32,
    /// `St::own`.
    own: Option<Arc<Link>>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A new server instance of `name` (not inheritable until it is accepted).
fn instance(name: &str, first: bool) -> Result<Handle, u32> {
    let w = wide(name);
    let mut open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: w is NUL-terminated; static attributes, not inheritable.
    let h = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            open,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            // above the largest SO_SNDBUF: that is what limits a sender, not the pipe
            PIPE_ROOM,
            PIPE_ROOM,
            0,
            engine_vfs::sandbox::shared(), // a socket on a volume serves other containers
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: trivially safe.
        return Err(unsafe { GetLastError() });
    }
    Ok(Handle(h))
}

/// Client end of `name` (message read mode; fork duplicates it explicitly, F30).
fn open_client(name: &str) -> Result<Handle, u32> {
    let w = wide(name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: w is NUL-terminated; sa is a valid local.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &sa,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: trivially safe.
        return Err(unsafe { GetLastError() });
    }
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: valid pipe handle; mode is a local.
    unsafe { SetNamedPipeHandleState(h, &mode, std::ptr::null(), std::ptr::null()) };
    Ok(Handle(h))
}

/// Waits for a client on server instance `h`; false if `stop` was signalled or it failed.
fn connect_wait(h: &Handle, stop: &Handle) -> bool {
    // SAFETY: `h` is a pipe's server end; see `until_stop` for the OVERLAPPED.
    until_stop(h, stop, |o| unsafe { ConnectNamedPipe(h.0, o) })
}

/// Waits, without taking anything, for a message in `h`; false if `stop` was signalled or
/// nobody can send any more.
fn message_wait(h: &Handle, stop: &Handle) -> bool {
    let mut b = 0u8;
    // SAFETY: a read of zero bytes touches no buffer.
    until_stop(h, stop, |o| unsafe {
        ReadFile(h.0, &mut b, 0, std::ptr::null_mut(), o)
    })
}

/// Runs the overlapped `op` on `h` until it is done or `stop` is signalled.
fn until_stop(h: &Handle, stop: &Handle, op: impl FnOnce(*mut OVERLAPPED) -> i32) -> bool {
    // SAFETY: event creation; OVERLAPPED is plain data and outlives the operation
    // (we always wait for it to finish or cancel it before returning).
    unsafe {
        let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let _ev = Handle(ev);
        let mut o: OVERLAPPED = std::mem::zeroed();
        o.hEvent = ev;
        if op(&mut o) != 0 {
            return true;
        }
        match GetLastError() {
            // NO_DATA: the client has connected and gone; what it sent is still there.
            // MORE_DATA: the message that a read of nothing met
            ERROR_PIPE_CONNECTED | ERROR_NO_DATA | ERROR_MORE_DATA => return true,
            ERROR_IO_PENDING => {}
            _ => return false,
        }
        if WaitForMultipleObjects(2, [ev, stop.0].as_ptr(), 0, INFINITE) != WAIT_OBJECT_0 {
            CancelIoEx(h.0, &o);
        }
        let mut n = 0;
        GetOverlappedResult(h.0, &o, &mut n, 1) != 0 || GetLastError() == ERROR_MORE_DATA
    }
}

impl Pump {
    fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        // SAFETY: our event.
        unsafe { SetEvent(self.stop_ev.0) };
        drop(self.q.lock().unwrap()); // the thread is waiting on `cv` or will see `stop`
        self.cv.notify_all();
        self.w.notify();
    }

    /// `first` = a listener's first instance, `own` = a datagram socket's link with its senders.
    fn start(
        name: String,
        dgram: bool,
        backlog: usize,
        first: Option<Handle>,
        own: Option<Arc<Link>>,
    ) -> Arc<Pump> {
        let waiting = first.as_ref().map_or(0, Handle::raw);
        // SAFETY: a plain manual-reset event.
        let event = || Handle(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
        let pump = Arc::new(Pump {
            q: Mutex::new(VecDeque::new()),
            conns: (!dgram).then(|| Queue::open(&name)).flatten(),
            cv: Condvar::new(),
            w: Default::default(),
            stop: AtomicBool::new(false),
            stop_ev: event(),
            end_ev: event(),
            thread: Default::default(),
            waiting: waiting.into(),
            clients: Default::default(),
            free: 0.into(),
            came: AtomicU32::new(0),
            own,
        });
        if let Some(c) = &pump.conns {
            c.serve(1);
        }
        if dgram {
            // a sender must get through as soon as we have looked for its message (F50), and
            // the next one before the thread of the first gets to run
            for _ in 0..2 {
                pump.clone().await_sender(&name);
            }
            return pump;
        }
        let pm = pump.clone();
        let thread = std::thread::spawn(move || {
            let mut next = first;
            while !pm.stop.load(Ordering::Relaxed) {
                if next.is_none() {
                    // Like a listen backlog: Linux holds `backlog` + 1 unaccepted connections.
                    let q = pm.q.lock().unwrap();
                    if pm.queued(&q) > backlog && !pm.stop.load(Ordering::Relaxed) {
                        drop(pm.cv.wait_timeout(q, Duration::from_millis(200)).unwrap());
                        continue;
                    }
                }
                let new = {
                    // `on_the_way` must know the instance before a client can have sent there
                    let _q = pm.q.lock().unwrap();
                    let new = next.take().map_or_else(|| instance(&name, false), Ok);
                    if let Ok(h) = &new {
                        pm.waiting.store(h.raw(), Ordering::SeqCst);
                    }
                    new
                };
                let Ok(h) = new else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                if !connect_wait(&h, &pm.stop_ev) {
                    let _q = pm.q.lock().unwrap();
                    pm.waiting.store(0, Ordering::SeqCst);
                    continue;
                }
                let mut q = pm.q.lock().unwrap();
                match &pm.conns {
                    Some(c) => c.push(h),
                    None => q.push_back(Item::Conn(h)),
                }
                // the next instance right away: a client must not find them all taken
                if pm.queued(&q) <= backlog {
                    next = instance(&name, false).ok();
                }
                pm.waiting
                    .store(next.as_ref().map_or(0, Handle::raw), Ordering::SeqCst);
                drop(q);
                pm.w.notify();
            }
            {
                let _q = pm.q.lock().unwrap();
                pm.waiting.store(0, Ordering::SeqCst);
            }
            if let Some(c) = &pm.conns {
                // a client that got through before the stop waits like the others
                if let Some(h) = next.take().filter(|h| pipe::available(h.0) > Some(0)) {
                    c.push(h);
                }
                c.serve(-1);
            }
        });
        *pump.thread.lock().unwrap() = Some(thread);
        pump
    }

    /// One more instance for a sender that comes, with a thread of its own.
    fn await_sender(self: Arc<Self>, name: &str) {
        let first = self.free_instance(name);
        let name = name.to_string();
        std::thread::spawn(move || {
            let mut h = first;
            while h.is_none() && !self.stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
                h = self.free_instance(&name);
            }
            let Some(h) = h else { return };
            // true also if one came before the stop: its message is taken then
            let came = connect_wait(&h, &self.stop_ev);
            if !self.stop.load(Ordering::Relaxed) {
                self.clone().await_sender(&name);
            }
            {
                let _q = self.q.lock().unwrap();
                self.free.fetch_sub(1, Ordering::SeqCst);
                self.cv.notify_all();
            }
            if came {
                self.receive(&h);
            }
            let _q = self.q.lock().unwrap();
            self.clients.lock().unwrap().retain(|&c| c != h.raw());
            drop(h); // under the lock: `discard` returns when no sender gets through any more
            self.cv.notify_all();
        });
    }

    /// None after `stop`, or if Windows gives none.
    fn free_instance(&self, name: &str) -> Option<Handle> {
        let _q = self.q.lock().unwrap();
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        let h = instance(name, false).ok()?;
        self.clients.lock().unwrap().push(h.raw());
        self.free.fetch_add(1, Ordering::SeqCst);
        Some(h)
    }

    /// Queues the datagrams of one sender.
    fn receive(&self, h: &Handle) {
        loop {
            match pipe::available(h.0) {
                None => break,
                // wait without taking: only who has the queue takes, see `look`
                Some(0) => {
                    if !message_wait(h, &self.end_ev) {
                        break;
                    }
                }
                Some(_) => {
                    if !self.take(h.0, &mut self.q.lock().unwrap()) {
                        break;
                    }
                    self.w.notify();
                }
            }
        }
    }

    /// Moves the datagrams that are in the pipe `h` to the queue; false if it is broken.
    fn take(&self, h: HANDLE, q: &mut VecDeque<Item>) -> bool {
        while pipe::available(h) > Some(0) {
            let m = match read_msg(h, true) {
                Ok(Some(m)) => m,
                Err(EAGAIN) => break,
                _ => return false,
            };
            if m.len() >= HDR && u32_at(&m, 0) == KIND_DATA {
                let before = |i: &Item| matches!(i, Item::Dgram(o) if sent_at(o) <= sent_at(&m));
                q.insert(q.partition_point(before), Item::Dgram(m));
                self.came.fetch_add(1, Ordering::SeqCst);
            }
        }
        true
    }

    /// The queue, with all datagrams that have been sent by now, in that order: each sender
    /// has a pipe of its own, whose thread may not have run yet.
    fn look(&self) -> MutexGuard<'_, VecDeque<Item>> {
        let mut q = self.q.lock().unwrap();
        let clients = self.clients.lock().unwrap();
        let mut seen = q.len();
        loop {
            for &c in clients.iter() {
                self.take(c as HANDLE, &mut q);
            }
            if q.len() == seen {
                return q;
            }
            // one that is older than these can have come where we had looked already
            seen = q.len();
            self.w.notify();
        }
    }

    /// The last close, after `stop`: senders find nobody from now on, and the files in what
    /// nobody received are closed.
    /// shortcut: not those of a message that is sent while this runs.
    fn discard(&self) {
        let mut q = self.q.lock().unwrap();
        while self.free.load(Ordering::SeqCst) != 0 {
            q = self.cv.wait(q).unwrap();
        }
        // SAFETY: our event.
        unsafe { SetEvent(self.end_ev.0) };
        while !self.clients.lock().unwrap().is_empty() {
            q = self.cv.wait(q).unwrap();
        }
        if let Some(l) = &self.own {
            // gone, which is something else. shortcut: also if another process has the socket
            l.end(false).fetch_and(!SHUT_RD, Ordering::SeqCst);
        }
        let mut closed = false;
        for i in q.drain(..) {
            if let Item::Dgram(m) = i {
                closed |= close_fds(&m);
                if let Some(l) = &self.own {
                    l.took(payload(&m));
                }
            }
        }
        if closed {
            crate::futex_shared::recheck(); // see `Unix::drop`
        }
    }

    fn queued(&self, q: &VecDeque<Item>) -> usize {
        q.len() + self.conns.as_ref().map_or(0, Queue::len)
    }

    /// A connect() has returned, but its connection is not queued yet.
    fn on_the_way(&self, q: &VecDeque<Item>) -> bool {
        let h = self.waiting.load(Ordering::SeqCst);
        self.queued(q) == 0 && h != 0 && pipe::available(h as HANDLE) > Some(0)
    }

    /// Something to accept or receive.
    fn ready(&self) -> bool {
        let q = self.look();
        self.queued(&q) > 0 || self.on_the_way(&q)
    }

    /// How many datagrams have come.
    fn arrivals(&self) -> u32 {
        let _q = self.look();
        self.came.load(Ordering::SeqCst)
    }

    /// Bytes of the first datagram.
    fn first_len(&self) -> usize {
        match self.look().front() {
            Some(Item::Dgram(m)) => payload(m),
            _ => 0,
        }
    }

    /// Pops the next item, waiting unless `nonblock` (until `by` at most); EINTR when
    /// `intr()` says so.
    fn pop(&self, nonblock: bool, by: Option<Instant>, intr: &dyn Fn() -> bool) -> R<Item> {
        let _reg = self.w.join();
        loop {
            {
                let mut q = self.look();
                let conn = || self.conns.as_ref().and_then(Queue::pop).map(Item::Conn);
                if let Some(it) = q.pop_front().or_else(conn) {
                    self.cv.notify_all();
                    return Ok(it);
                }
                if !self.on_the_way(&q) {
                    if let Some(l) = &self.own {
                        l.took_all();
                    }
                    if nonblock {
                        return Err(EAGAIN);
                    }
                }
            }
            if intr() {
                return Err(EINTR);
            }
            if by.is_some_and(|t| Instant::now() >= t) {
                return Err(EAGAIN);
            }
            // another process's pump may be the one that queues
            let ev: &[HANDLE] = match &self.conns {
                Some(c) => &[c.ev.0],
                None => &[],
            };
            crate::waiter::sleep(ev, by);
        }
    }
}

fn token_name(pipe_name: &str) -> Vec<u16> {
    wide(&format!(
        r"Local\winlinux-ub-{}",
        pipe_name.replace('\\', ".")
    ))
}

/// The `Link` of the datagram socket that serves `pipe_name`: it has side 1.
fn served(pipe_name: &str, side: usize) -> Option<Arc<Link>> {
    let name = format!(r"Local\winlinux-ud-{}", pipe_name.replace('\\', "."));
    Link::open(name, side)
}

/// What a bound socket holds (`St::token`), and whether another one has that name.
fn token(pipe_name: &str) -> (Handle, bool) {
    let name = token_name(pipe_name);
    // SAFETY: a NUL-terminated name; the last error is read at once.
    unsafe {
        let h = NamedEvent(engine_vfs::sandbox::shared(), 1, 0, name.as_ptr());
        let taken = GetLastError() == ERROR_ALREADY_EXISTS;
        (Handle(h), taken)
    }
}

/// Is the socket that serves `pipe_name` still open anywhere?
fn bound(pipe_name: &str) -> bool {
    // SAFETY: a NUL-terminated name; SYNCHRONIZE.
    let h = unsafe { OpenEventW(0x10_0000, 0, token_name(pipe_name).as_ptr()) };
    (!h.is_null()).then(|| Handle(h)).is_some()
}

/// `open_client`, waiting while every instance is taken (a full backlog). A non-blocking
/// caller gives the listener 20 ms to make the next one: Linux would not fail here.
fn open_server(name: &str, nonblock: bool, by: Option<Instant>) -> R<Handle> {
    let by = if nonblock {
        Some(Instant::now() + Duration::from_millis(20))
    } else {
        by
    };
    loop {
        match open_client(name) {
            Ok(h) => return Ok(h),
            // instances of accepted connections outlive their listener
            Err(ERROR_PIPE_BUSY) if bound(name) => {}
            // the listener moves to a child that has not started to serve it yet
            Err(ERROR_FILE_NOT_FOUND)
                if bound(name) && Queue::open(name).is_some_and(|q| q.cred().is_some()) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return Err(ECONNREFUSED),
        }
        if by.is_some_and(|t| Instant::now() >= t) {
            return Err(EAGAIN);
        }
        if crate::signal::interrupted() {
            return Err(EINTR);
        }
        let w = wide(name);
        // SAFETY: w is NUL-terminated.
        unsafe { WaitNamedPipeW(w.as_ptr(), if nonblock { 1 } else { 50 }) };
    }
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

/// A client's hello: the name it is bound to, and that of its `Link`.
fn client_hello(m: &[u8]) -> (Vec<u8>, String) {
    let (from, link) = m[HDR..].split_at((u32_at(m, 20) as usize).min(m.len() - HDR));
    (from.to_vec(), String::from_utf8_lossy(link).into_owned())
}

/// When a message was sent, for the order among those of several senders.
fn sent_at(m: &[u8]) -> u64 {
    u64::from_le_bytes(m[HDR - 8..HDR].try_into().unwrap())
}

/// Bytes of data in a message.
fn payload(m: &[u8]) -> usize {
    m.len() - (HDR + u32_at(m, 20) as usize + u32_at(m, 24) as usize).min(m.len())
}

/// The next message carries no data (a hello or a wake).
fn control_first(h: HANDLE) -> bool {
    matches!(first_kind(h), Some(KIND_HELLO | KIND_WAKE))
}

fn first_kind(h: HANDLE) -> Option<u32> {
    let mut hdr = [0u8; 4];
    (pipe::peek(h, &mut hdr) >= Some(4)).then(|| u32::from_le_bytes(hdr))
}

/// Bytes of data in the message that is read next.
fn first_payload(h: HANDLE) -> usize {
    let mut hdr = [0u8; HDR];
    let mut more = 0u32;
    // SAFETY: valid pipe handle; the out-pointers are locals of the sizes given.
    let ok = unsafe {
        PeekNamedPipe(
            h,
            hdr.as_mut_ptr().cast(),
            HDR as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut more,
        )
    };
    // of an empty pipe nothing is copied, and `more` is 0
    if ok == 0 || u32_at(&hdr, 0) != KIND_DATA {
        return 0;
    }
    (more as usize).saturating_sub((u32_at(&hdr, 20) + u32_at(&hdr, 24)) as usize)
}

/// Reads one whole pipe message; None = the peer closed the pipe.
fn read_msg(h: HANDLE, nonblock: bool) -> R<Option<Vec<u8>>> {
    if nonblock {
        match pipe::available(h) {
            Some(0) => return Err(EAGAIN),
            None => return Ok(None),
            Some(_) => {}
        }
    }
    let mut buf = vec![0u8; 1 << 16];
    let mut got = 0;
    loop {
        let (p, len) = (buf[got..].as_mut_ptr(), (buf.len() - got) as u32);
        // SAFETY: buf[got..] is valid for len bytes until `io` returns.
        // Only the first read of a message may be interrupted (later parts must
        // complete it, or the framing would be lost).
        let wait = if got == 0 {
            pipe::Wait::unless(nonblock)
        } else {
            pipe::Wait::Done
        };
        match pipe::io_intr(h, true, wait, |n, o| unsafe { ReadFile(h, p, len, n, o) }) {
            Ok(n) => {
                got += n as usize;
                break;
            }
            Err(ERROR_MORE_DATA) => {
                // Message mode: the buffer was filled; fetch the rest of this message.
                got = buf.len();
                let mut left = 0u32;
                // SAFETY: valid pipe handle; out-pointer is a local.
                unsafe {
                    PeekNamedPipe(
                        h,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut left,
                    )
                };
                buf.resize(got + (left as usize).max(1 << 16), 0);
            }
            Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_HANDLE_EOF) => {
                return Ok(None);
            }
            Err(ERROR_OPERATION_ABORTED) if nonblock => return Err(EAGAIN),
            Err(ERROR_OPERATION_ABORTED) => return Err(EINTR),
            Err(_) => return Err(EIO),
        }
    }
    buf.truncate(got);
    Ok(Some(buf))
}

/// One whole frame as one pipe message; with `nonblock` EAGAIN instead of waiting for room.
fn put(h: HANDLE, m: &[u8], nonblock: bool) -> R<usize> {
    if nonblock {
        pipe::write_nonblock(h, m, true)
    } else {
        pipe::write_message(h, m)
    }
}

fn frame(kind: u32, cred: Cred, from: &[u8], fds: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HDR + from.len() + fds.len() + data.len());
    // SAFETY: trivially safe.
    let win_pid = unsafe { GetCurrentProcessId() };
    for v in [
        kind,
        win_pid,
        cred[0],
        cred[1],
        cred[2],
        from.len() as u32,
        fds.len() as u32,
    ] {
        m.extend_from_slice(&v.to_le_bytes());
    }
    m.extend_from_slice(&engine_cpu::vdso::monotonic().to_le_bytes());
    m.extend_from_slice(from);
    m.extend_from_slice(fds);
    m.extend_from_slice(data);
    m
}

/// A new name for a `Link`.
fn link_name() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!(r"Local\winlinux-ul-{}-{n}", std::process::id())
}

/// Pipe name for a socket address (`addr` = sun_path bytes).
fn resolve(p: &Process, addr: &[u8], ty: u32) -> R<String> {
    if addr.first() == Some(&0) {
        // shortcut: a type mismatch on an abstract name reads as ECONNREFUSED, not EPROTOTYPE
        return Ok(typed(abstract_name(p, addr), ty));
    }
    match p.lookup(AT_FDCWD, addr, true)? {
        Target::Ov { node, .. } if node.inode.kind() == S_IFSOCK => match &node.inode.data {
            Data::Inline(n) => {
                p.may(&node.inode, crate::perm::MAY_WRITE)?;
                let n = String::from_utf8_lossy(n).into_owned();
                if !n.ends_with(&format!("-t{ty}")) {
                    return Err(EPROTOTYPE);
                }
                Ok(n)
            }
            _ => Err(ECONNREFUSED),
        },
        Target::Ov { .. } | Target::Virt { .. } => Err(ECONNREFUSED),
        Target::OvMissing { .. } => Err(ENOENT),
    }
}

/// The type suffix of every served pipe name: connect checks it (EPROTOTYPE).
fn typed(name: String, ty: u32) -> String {
    format!("{name}-t{ty}")
}

fn abstract_name(p: &Process, addr: &[u8]) -> String {
    // FNV-1a: Windows pipe names are limited to 256 characters.
    let h = addr.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
    });
    format!(
        r"\\.\pipe\winlinux-a-{}-{h:016x}",
        String::from_utf8_lossy(&p.hostname)
    )
}

/// sockaddr_un bytes -> sun_path (EINVAL for a bad family/length).
pub fn parse_addr(sa: &[u8]) -> R<Vec<u8>> {
    if sa.len() < 2 || u16::from_le_bytes([sa[0], sa[1]]) != 1 || sa.len() > 110 {
        return Err(EINVAL);
    }
    let path = &sa[2..];
    if path.first() == Some(&0) {
        return Ok(path.to_vec());
    }
    let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    Ok(path[..end].to_vec())
}

/// sun_path -> sockaddr_un bytes (pathnames get their NUL; unbound = family only).
pub fn sockaddr(path: &[u8]) -> Vec<u8> {
    let mut v = 1u16.to_le_bytes().to_vec();
    v.extend_from_slice(path);
    if !path.is_empty() && path[0] != 0 {
        v.push(0);
    }
    v
}

impl Unix {
    pub fn new(ty: u32, me: Cred) -> Unix {
        Unix {
            ty,
            st: Mutex::new(St::default()),
            rx: Mutex::new(Rx::default()),
            mode: 0o777.into(),
            passcred: AtomicBool::new(false),
            timeo: Default::default(),
            me: Mutex::new(me),
            rest: OnceLock::new(),
        }
    }

    fn connected(ty: u32, h: Handle, me: Cred) -> Unix {
        let u = Unix::new(ty, me);
        u.st.lock().unwrap().conn = Some(Arc::new(h));
        u
    }

    /// socketpair(): two connected sockets over one fresh pipe.
    pub fn pair(ty: u32, me: Cred) -> R<(Unix, Unix)> {
        static N: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            r"\\.\pipe\winlinux-p-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let s = instance(&name, true).map_err(|_| EMFILE)?;
        let c = open_client(&name).map_err(|_| EMFILE)?;
        let (a, b) = (Unix::connected(ty, s, me), Unix::connected(ty, c, me));
        let link = link_name();
        for (u, side) in [(&a, 0), (&b, 1)] {
            let mut st = u.st.lock().unwrap();
            st.peer_cred = Some(me);
            st.link = Link::open(link.clone(), side);
            drop(st);
            u.set_passcred(false);
        }
        Ok((a, b))
    }

    pub fn bind(&self, p: &Process, addr: &[u8]) -> R<()> {
        if addr.is_empty() {
            return self.autobind(p);
        }
        let mut st = self.st.lock().unwrap();
        if !st.local.is_empty() {
            return Err(EINVAL);
        }
        let name = if addr[0] == 0 {
            let name = typed(abstract_name(p, addr), self.ty);
            let (held, taken) = token(&name);
            if taken {
                return Err(EADDRINUSE);
            }
            st.token = Some(held);
            name
        } else {
            static N: AtomicU32 = AtomicU32::new(0);
            let name = typed(
                format!(
                    r"\\.\pipe\winlinux-u-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ),
                self.ty,
            );
            let (parent, file) = match p.lookup(AT_FDCWD, addr, false)? {
                Target::OvMissing { parent, name } => (parent, name),
                _ => return Err(EADDRINUSE),
            };
            let inode = Inode {
                mode: S_IFSOCK | self.mode.load(Ordering::Relaxed),
                umask: p.umask.load(Ordering::Relaxed),
                nlink: 1,
                data: Data::Inline(name.clone().into_bytes()),
                ..Default::default()
            };
            p.create(&parent, &file, inode)?;
            st.token = Some(token(&name).0);
            name
        };
        st.local = addr.to_vec();
        self.serve(&mut st, name);
        Ok(())
    }

    /// The socket has that pipe name from now on; datagrams can come.
    fn serve(&self, st: &mut St, name: String) {
        st.name = Some(name.clone());
        if self.ty == DGRAM {
            st.own = served(&name, 1);
            if let Some(l) = &st.own {
                // a sender may still have that of the last socket with an abstract name
                l.shared().bits[1].store(0, Ordering::SeqCst);
                l.passcred(self.passcred());
                l.took_all();
            }
            st.pump = Some(Pump::start(name, true, 0, None, st.own.clone()));
        }
    }

    /// bind() without a name takes a free abstract one.
    fn autobind(&self, p: &Process) -> R<()> {
        static N: AtomicU32 = AtomicU32::new(0);
        if !self.st.lock().unwrap().local.is_empty() {
            return Ok(());
        }
        for _ in 0..1000 {
            let n = std::process::id().wrapping_mul(64) + N.fetch_add(1, Ordering::Relaxed);
            match self.bind(p, format!("\0{:05x}", n & 0xf_ffff).as_bytes()) {
                Err(EADDRINUSE) => {}
                r => return r,
            }
        }
        Err(EADDRINUSE)
    }

    pub fn listen(&self, p: &Process, backlog: usize) -> R<()> {
        if self.ty == DGRAM {
            return Err(EOPNOTSUPP);
        }
        let mut st = self.st.lock().unwrap();
        let Some(name) = st.name.clone() else {
            return Err(EINVAL); // shortcut: no autobind of unbound listeners
        };
        let backlog = backlog.min(128);
        st.backlog = Some(backlog);
        let me = cred_of(p);
        st.peer_cred = Some(me);
        if st.pump.is_none() {
            // F50: the first instance exists when listen() returns; left to the pump
            // thread, a connect right after could find no instance (ENOENT -> ECONNREFUSED).
            let first = instance(&name, false).ok();
            st.pump = Some(Pump::start(name, false, backlog, first, None));
        }
        if let Some(c) = st.pump.as_ref().and_then(|p| p.conns.as_ref()) {
            c.set_cred(me);
        }
        Ok(())
    }

    /// The pump of a listening / bound datagram socket, started on first use in
    /// this process (fork children and SCM_RIGHTS receivers).
    fn pump(&self) -> Option<Arc<Pump>> {
        let mut st = self.st.lock().unwrap();
        if st.pump.is_none() {
            let name = st.name.clone()?;
            let dgram = self.ty == DGRAM;
            if !dgram && st.backlog.is_none() {
                return None;
            }
            let backlog = st.backlog.unwrap_or(0);
            st.pump = Some(Pump::start(name, dgram, backlog, None, st.own.clone()));
        }
        st.pump.clone()
    }

    pub fn connect(&self, p: &Process, addr: &[u8], nonblock: bool) -> R<()> {
        let nonblock = nonblock || self.nowait(1);
        let name = resolve(p, addr, self.ty)?;
        self.join(name, addr, cred_of(p), nonblock)
    }

    /// connect() to the socket that serves the pipe `name`.
    fn join(&self, name: String, addr: &[u8], me: Cred, nonblock: bool) -> R<()> {
        let local = {
            let st = self.st.lock().unwrap();
            if st.backlog.is_some() {
                return Err(EINVAL);
            }
            if st.conn.is_some() && self.ty != DGRAM {
                return Err(EISCONN);
            }
            st.local.clone()
        };
        let h = open_server(&name, nonblock, self.deadline(1))?;
        let mut link = None;
        if self.ty != DGRAM {
            let name = link_name();
            link = Link::open(name.clone(), 0);
            pipe::write(h.0, &frame(KIND_HELLO, me, &local, &[], name.as_bytes()))?;
        }
        if let Some(l) = &link {
            l.passcred(self.passcred());
        }
        let mut st = self.st.lock().unwrap();
        st.link = link;
        st.far = (self.ty == DGRAM).then(|| served(&name, 0)).flatten();
        st.conn = Some(Arc::new(h));
        st.cut = false;
        st.peer = addr.to_vec();
        st.server = Some(name);
        *self.me.lock().unwrap() = me;
        Ok(())
    }

    pub fn accept(&self, p: &Process, nonblock: bool) -> R<Unix> {
        if self.ty == DGRAM {
            return Err(EOPNOTSUPP);
        }
        let nonblock = nonblock || self.nowait(0);
        let pump = self.pump().ok_or(EINVAL)?;
        let shut = || self.st.lock().unwrap().shut & SHUT_RD != 0;
        if shut() {
            return Err(EINVAL);
        }
        let h = match pump.pop(nonblock, self.deadline(0), &|| p.signal_pending() || shut()) {
            Ok(Item::Conn(h)) => h,
            Ok(Item::Dgram(_)) => return Err(EINVAL),
            Err(_) if shut() => return Err(EINVAL),
            Err(e) => return Err(e),
        };
        let me = cred_of(p);
        // The listener's credentials for the client's SO_PEERCRED; a dead client is the
        // reader's problem.
        let listener = pump.conns.as_ref().and_then(Queue::cred).unwrap_or(me);
        let _ = pipe::write(h.0, &frame(KIND_HELLO, listener, &[], &[], &[]));
        let u = Unix::connected(self.ty, h, me);
        u.read_hello();
        u.st.lock().unwrap().local = self.st.lock().unwrap().local.clone();
        u.set_passcred(self.passcred());
        Ok(u)
    }

    /// Server side: the client's hello, written before its connect() returned.
    fn read_hello(&self) {
        let Some(h) = self.st.lock().unwrap().conn.clone() else {
            return;
        };
        let first = loop {
            match read_msg(h.0, false) {
                Err(EINTR) => continue,
                r => break r,
            }
        };
        match first {
            Ok(Some(m)) if m.len() >= HDR && u32_at(&m, 0) == KIND_HELLO => {
                let mut st = self.st.lock().unwrap();
                st.peer_cred = Some([u32_at(&m, 8), u32_at(&m, 12), u32_at(&m, 16)]);
                let (from, link) = client_hello(&m);
                st.peer = from;
                st.link = Link::open(link, 1);
            }
            Ok(m) => self.rx.lock().unwrap().raw = m,
            Err(_) => {}
        }
    }

    /// (receiving is over, sending is over), by our shutdown or the peer's.
    fn over(&self) -> (bool, bool) {
        let st = self.st.lock().unwrap();
        let (mine, theirs) = match &st.link {
            Some(l) => (
                l.end(false).load(Ordering::SeqCst),
                l.end(true).load(Ordering::SeqCst),
            ),
            None => {
                let far = st.far.as_ref();
                (
                    st.shut,
                    far.map_or(0, |l| l.end(true).load(Ordering::SeqCst)),
                )
            }
        };
        // only a connection passes the peer's SHUT_WR on
        let ends = self.ty != DGRAM && theirs & SHUT_WR != 0;
        (
            mine & SHUT_RD != 0 || ends,
            mine & SHUT_WR != 0 || theirs & SHUT_RD != 0,
        )
    }

    /// The peer closed with unread data: true once (`take`) or as long as not taken.
    fn reset(&self, take: bool) -> bool {
        let st = self.st.lock().unwrap();
        let Some(l) = st.link.as_ref().filter(|_| self.ty != DGRAM) else {
            return false;
        };
        let bits = if take {
            l.end(true).fetch_and(!UNREAD, Ordering::SeqCst)
        } else {
            l.end(true).load(Ordering::SeqCst)
        };
        bits & UNREAD != 0
    }

    /// When a blocking receive (0) or send (1) gives up.
    fn deadline(&self, which: usize) -> Option<Instant> {
        let us = self.timeo[which].load(Ordering::Relaxed);
        let limit = Duration::from_micros(us);
        crate::signal::socket_deadline((us != 0 && !self.nowait(which)).then_some(limit))
    }

    /// A negative SO_RCVTIMEO (0) / SO_SNDTIMEO (1): as if O_NONBLOCK.
    fn nowait(&self, which: usize) -> bool {
        self.timeo[which].load(Ordering::Relaxed) == NOWAIT
    }

    /// One whole frame to `h`; SO_SNDTIMEO bounds the wait for room.
    fn put_timed(&self, h: HANDLE, m: &[u8], nonblock: bool) -> R<usize> {
        let by = self.deadline(1).filter(|_| !nonblock);
        let Some(by) = by else {
            return put(h, m, nonblock);
        };
        loop {
            match put(h, m, true) {
                Err(EAGAIN) if Instant::now() < by => {}
                r => return r,
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            // nothing announces room in a pipe
            let look = Instant::now() + Duration::from_millis(2);
            crate::waiter::sleep_or_look(&[], Some(by), Some(look));
        }
    }

    /// Sends one message (stream data is chunked). `fds` = SCM_RIGHTS payload.
    pub fn send(
        &self,
        p: Option<&Process>,
        data: &[u8],
        fds: &[u8],
        to: Option<&[u8]>,
        nonblock: bool,
    ) -> R<usize> {
        self.send_as(p, None, data, fds, to, nonblock)
    }

    /// `send` with the credentials the caller put into SCM_CREDENTIALS.
    pub fn send_as(
        &self,
        p: Option<&Process>,
        creds: Option<Cred>,
        data: &[u8],
        fds: &[u8],
        to: Option<&[u8]>,
        nonblock: bool,
    ) -> R<usize> {
        let nonblock = nonblock || self.nowait(1);
        let me = match p {
            Some(p) => {
                let c = cred_of(p);
                *self.me.lock().unwrap() = c;
                c
            }
            None => *self.me.lock().unwrap(),
        };
        // a message carries the real ids, SO_PEERCRED the effective ones
        let cred = creds.unwrap_or_else(|| match p {
            Some(p) => {
                let c = p.cred.lock().unwrap();
                [p.pid, c.uid[0], c.gid[0]]
            }
            None => me,
        });
        let asked = creds.is_some() || self.passcred();
        let msg = |link: Option<&Arc<Link>>, from: &[u8], fds: &[u8], data: &[u8]| {
            let plain = link.is_some_and(|l| l.end(true).load(Ordering::SeqCst) & PLAIN != 0);
            let cred = if asked || !plain { cred } else { NO_CRED };
            frame(KIND_DATA, cred, from, fds, data)
        };
        let from = self.st.lock().unwrap().local.clone();
        let sndbuf = self.buffer(7) as usize;
        let longest = sndbuf.saturating_sub(32).min(PIPE_ROOM as usize - 4096);
        if self.ty != STREAM && data.len() > longest {
            return Err(EMSGSIZE);
        }
        let h = match to {
            Some(_) if self.ty == STREAM => {
                return Err(if self.st.lock().unwrap().conn.is_some() {
                    EISCONN
                } else {
                    EOPNOTSUPP
                });
            }
            Some(addr) if self.ty == DGRAM => {
                let name = resolve(p.ok_or(EDESTADDRREQ)?, addr, DGRAM)?;
                let m = |link: Option<&Arc<Link>>| msg(link, &from, fds, data);
                return self
                    .post(&name, data.len(), &m, sndbuf, nonblock)
                    .map(|_| data.len());
            }
            _ => {
                if self.over().1 {
                    return Err(EPIPE);
                }
                let st = self.st.lock().unwrap();
                match &st.conn {
                    Some(h) if !st.cut => h.clone(),
                    _ => return Err(ENOTCONN),
                }
            }
        };
        if self.ty == STREAM && data.is_empty() {
            return Ok(0); // Linux sends nothing (an empty frame would read as EOF)
        }
        let link = self.st.lock().unwrap().out().cloned();
        let link = link.as_ref();
        if self.ty != STREAM {
            let m = msg(link, &from, fds, data);
            let mut r = self.put_queued(link, h.0, sndbuf, data.len(), &m, nonblock);
            if self.ty == DGRAM && r == Err(EPIPE) && !self.over().1 {
                r = match self.reach_again(nonblock) {
                    Some(h) => self.put_queued(link, h.0, sndbuf, data.len(), &m, nonblock),
                    None => r,
                };
                // a datagram peer that is gone refuses
                if r == Err(EPIPE) && !self.over().1 {
                    self.disconnect();
                    r = Err(ECONNREFUSED);
                }
            }
            return r.map(|_| data.len());
        }
        let mut done = 0;
        let piece = (sndbuf / 2).saturating_sub(64).clamp(1, MAX_MSG);
        for (i, c) in data.chunks(piece).enumerate() {
            let f = if i == 0 { fds } else { &[] };
            match self.put_queued(
                link,
                h.0,
                sndbuf,
                c.len(),
                &msg(link, &from, f, c),
                nonblock,
            ) {
                Ok(_) => done += c.len(),
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }

    /// sendto(): the message `m` with `len` payload bytes to the datagram socket that serves
    /// `name`. The way to the last one is kept.
    fn post(
        &self,
        name: &str,
        len: usize,
        m: &dyn Fn(Option<&Arc<Link>>) -> Vec<u8>,
        sndbuf: usize,
        nonblock: bool,
    ) -> R<()> {
        let mut way = self.st.lock().unwrap().dest.clone();
        way = way.filter(|d| d.0 == name);
        loop {
            // one that we knew may have ended with a receiver that came back since
            let known = way.is_some();
            let link = match &way {
                Some(d) => d.2.clone(),
                None => served(name, 0),
            };
            if link.as_ref().is_some_and(|l| self.no_more(l)) {
                return Err(EPIPE);
            }
            let h = match way.take() {
                Some(d) => d.1,
                None => Arc::new(open_server(name, nonblock, self.deadline(1))?),
            };
            let msg = m(link.as_ref());
            match self.put_queued(link.as_ref(), h.0, sndbuf, len, &msg, nonblock) {
                Err(EPIPE) if known => {} // again; a shutdown is seen then
                Err(EPIPE) => return Err(ECONNREFUSED),
                r => {
                    self.st.lock().unwrap().dest = Some((name.to_string(), h, link));
                    return r;
                }
            }
        }
    }

    /// The way to a connected datagram peer has ended: a new one, if another process has the
    /// socket too. shortcut: one that took the abstract name since is taken for it.
    fn reach_again(&self, nonblock: bool) -> Option<Arc<Handle>> {
        let name = self.st.lock().unwrap().server.clone()?;
        let h = bound(&name).then(|| open_server(&name, nonblock, self.deadline(1)))?;
        let h = Arc::new(h.ok()?);
        let mut st = self.st.lock().unwrap();
        if let Some(l) = &st.far {
            // may count what the other process had taken, and nobody else reads that
            l.shared().queued[l.side].store(0, Ordering::SeqCst);
        }
        st.conn = Some(h.clone());
        Some(h)
    }

    /// Nothing can be sent there, by our shutdown or the peer's.
    fn no_more(&self, l: &Link) -> bool {
        (self.st.lock().unwrap().shut | l.end(false).load(Ordering::SeqCst)) & SHUT_WR != 0
            || l.end(true).load(Ordering::SeqCst) & SHUT_RD != 0
    }

    /// `put_timed` of `len` payload bytes once the send buffer has room for them.
    fn put_queued(
        &self,
        link: Option<&Arc<Link>>,
        h: HANDLE,
        sndbuf: usize,
        len: usize,
        m: &[u8],
        nonblock: bool,
    ) -> R<()> {
        let Some(l) = link else {
            return self.put_timed(h, m, nonblock).map(drop);
        };
        let by = self.deadline(1);
        // a peer that is gone takes nothing: the write says so
        while l.queued() >= sndbuf && pipe::write_quota(h).is_some() {
            if self.no_more(l) {
                return Err(EPIPE);
            }
            if nonblock || by.is_some_and(|t| Instant::now() >= t) {
                return Err(EAGAIN);
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            let room = l.want_room(sndbuf);
            if l.queued() < sndbuf {
                break;
            }
            // nothing announces the peer's close or a new SO_SNDBUF here
            let look = Instant::now() + Duration::from_millis(10);
            crate::waiter::sleep_or_look(&[room], by, Some(look));
        }
        let side = l.side;
        l.shared().queued[side].fetch_add((len + SKB) as u32, Ordering::SeqCst);
        match self.put_timed(h, m, nonblock) {
            Ok(_) => {
                l.shared().sent[side].fetch_add(1, Ordering::SeqCst);
                l.shared().bytes[side].fetch_add(len as i32, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                l.less(side, len);
                Err(e)
            }
        }
    }

    /// SO_SNDBUF (7) or SO_RCVBUF (8).
    fn buffer(&self, opt: u64) -> u32 {
        let v = self.option(opt, BUF_MAX.to_le_bytes().to_vec());
        u32::from_le_bytes(v[..4].try_into().unwrap())
    }

    /// Room in the send buffer, as Linux's poll sees it: a quarter of it or less is in use.
    fn writable(&self, l: &Link) -> bool {
        l.queued() * 4 <= self.buffer(7) as usize
    }

    /// Messages the peer has sent: a new edge for EPOLLET each.
    pub fn arrivals(&self) -> u32 {
        let st = self.st.lock().unwrap();
        if let Some(pump) = st.pump.as_ref().filter(|_| self.ty == DGRAM) {
            return pump.arrivals();
        }
        st.link
            .as_ref()
            .map_or(0, |l| l.shared().sent[l.side ^ 1].load(Ordering::SeqCst))
    }

    /// Next message from the connection or the pump; None = EOF.
    fn next(&self, p: Option<&Process>, rx: &mut Rx, nonblock: bool) -> R<Option<Msg>> {
        loop {
            let raw = if rx.raw.is_some() {
                rx.raw.take()
            } else if self.ty == DGRAM && self.st.lock().unwrap().name.is_some() {
                let pump = self.pump().ok_or(EINVAL)?;
                let intr = || crate::signal::interrupted() || self.over().0;
                match pump.pop(nonblock || self.over().0, None, &intr) {
                    Ok(Item::Dgram(m)) => Some(m),
                    Ok(Item::Conn(_)) => continue,
                    Err(EAGAIN | EINTR) if !nonblock && self.over().0 => None,
                    Err(e) => return Err(e),
                }
            } else {
                let h = self.st.lock().unwrap().conn.clone();
                match h {
                    Some(h) => {
                        // after a shutdown: what is queued, then end of file
                        let over = self.over().0;
                        match read_msg(h.0, nonblock || over) {
                            // no end of file for datagrams: nothing comes from a gone peer
                            Ok(None) if self.ty == DGRAM && !over => {
                                if nonblock {
                                    return Err(EAGAIN);
                                }
                                if crate::signal::interrupted() {
                                    return Err(EINTR);
                                }
                                let look = Instant::now() + Duration::from_millis(50);
                                crate::waiter::sleep_or_look(&[], None, Some(look));
                                continue;
                            }
                            Err(EAGAIN) if over && (self.ty != DGRAM || !nonblock) => None,
                            // our own shutdown cancelled the read
                            Err(EINTR) if self.over().0 => None,
                            Ok(None) if self.reset(true) => return Err(ECONNRESET),
                            r => r?,
                        }
                    }
                    None if self.st.lock().unwrap().backlog.is_some() => return Err(EINVAL),
                    None => return Err(ENOTCONN),
                }
            };
            let Some(m) = raw else { return Ok(None) };
            if m.len() < HDR {
                continue;
            }
            let cred = [u32_at(&m, 8), u32_at(&m, 12), u32_at(&m, 16)];
            let (flen, dlen) = (u32_at(&m, 20) as usize, u32_at(&m, 24) as usize);
            match u32_at(&m, 0) {
                KIND_HELLO => {
                    self.st.lock().unwrap().peer_cred = Some(cred);
                    continue;
                }
                KIND_EOF => return Ok(None),
                KIND_WAKE => continue,
                _ => {}
            }
            if HDR + flen + dlen > m.len() {
                continue;
            }
            let from = m[HDR..HDR + flen].to_vec();
            let blob = &m[HDR + flen..HDR + flen + dlen];
            let fds = match (blob.is_empty(), p) {
                (true, _) => Vec::new(),
                (false, Some(p)) => take_fds(p, u32_at(&m, 4), blob),
                // read() takes the bytes only: the files are closed, as Linux does
                (false, None) => {
                    if close_fds(&m) {
                        crate::futex_shared::recheck();
                    }
                    Vec::new()
                }
            };
            let data = m[HDR + flen + dlen..].to_vec();
            {
                let st = self.st.lock().unwrap();
                let named = self.ty == DGRAM && st.name.is_some();
                if let Some(l) = if named { &st.own } else { &st.link } {
                    l.took(data.len());
                }
            }
            return Ok(Some(Msg {
                data,
                off: 0,
                fds,
                from,
                cred,
            }));
        }
    }

    /// recv: fills `buf`; returns (bytes, full message length, fds, sender addr, cred).
    pub fn recv(&self, p: Option<&Process>, buf: &mut [u8], flags: u32, nonblock: bool) -> R<Recv> {
        let nonblock = nonblock || flags & MSG_DONTWAIT != 0 || self.nowait(0);
        let by = self.deadline(0).filter(|_| !nonblock);
        let mut rx = self.rx.lock().unwrap();
        let mut out = Recv::default();
        if let Some(rest) = self.rest.get() {
            self.recv_shared(rest, p, &mut rx, buf, flags, nonblock, by, &mut out)?;
        } else {
            // shortcut: who waits here since before another thread forked sees only the pipe. It
            // is first in line there; the child can get the message behind it before our rest is
            // in its place
            let r = self.gather(p, &mut rx, buf, flags, nonblock, by, &mut out);
            drop(rx);
            self.share_rest();
            r?;
        }
        if self.ty == STREAM {
            out.full = out.n; // a stream has no message that could be truncated
        }
        Ok(out)
    }

    /// `recv` of a connection that was handed on: takes what is there under the lock of `rest`,
    /// and waits without it.
    #[allow(clippy::too_many_arguments)]
    fn recv_shared(
        &self,
        rest: &Rest,
        p: Option<&Process>,
        rx: &mut Rx,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        by: Option<Instant>,
        out: &mut Recv,
    ) -> R<()> {
        loop {
            let r = rest.locked(|k| {
                if self.take_rest(k, rx, buf, flags, out) {
                    return Ok(false);
                }
                let r = self.gather(p, rx, buf, flags, true, None, out);
                self.put_rest(k, rx);
                r
            });
            match r {
                Ok(true) if flags & MSG_WAITALL != 0 && !nonblock => {}
                Ok(_) => return Ok(()),
                Err(_) if out.n > 0 => return Ok(()),
                // a datagram socket after our own shutdown
                Err(EAGAIN) if !nonblock && self.over().0 => return Ok(()),
                Err(EAGAIN) if !nonblock => {}
                Err(e) => return Err(e),
            }
            match self.wait_input(rx, by, Some(rest)) {
                Err(_) if out.n > 0 => return Ok(()),
                r => r?,
            }
        }
    }

    /// Reads from what a holder of the socket left of a message; true: that is all for now.
    fn take_rest(
        &self,
        k: &mut Kept,
        rx: &mut Rx,
        buf: &mut [u8],
        flags: u32,
        out: &mut Recv,
    ) -> bool {
        // a message that only we have came first
        if k.is_empty() || rx.pending.is_some() {
            return false;
        }
        let (cred, left) = (k.cred(), k.left());
        if self.ty != STREAM {
            let mut data = vec![0; left];
            k.copy(&mut data);
            k.skip(left);
            rx.pending = Some(Msg {
                data,
                off: 0,
                fds: Vec::new(),
                from: k.from(),
                cred,
            });
            return false;
        }
        if out.n > 0 && self.passcred() && cred != out.cred {
            return true;
        }
        let n = left.min(buf.len() - out.n);
        k.copy(&mut buf[out.n..out.n + n]);
        out.n += n;
        (out.from, out.cred) = (k.from(), cred);
        if flags & MSG_PEEK != 0 {
            return true;
        }
        k.skip(n);
        out.n == buf.len()
    }

    /// Puts what we have left of a message where the other holders find it.
    /// shortcut: one with descriptors that was looked at (MSG_PEEK) stays with us.
    fn put_rest(&self, k: &mut Kept, rx: &mut Rx) {
        if let Some(m) = rx.pending.take_if(|m| m.fds.is_empty())
            && !k.put(&m.data[m.off..], &m.from, m.cred)
        {
            rx.pending = Some(m);
        }
    }

    /// Once there is a place for it. A reader has the lock of `rx`: it does this when it is done.
    fn share_rest(&self) {
        if let Some(rest) = self.rest.get()
            && let Ok(mut rx) = self.rx.try_lock()
            && rx.pending.is_some()
        {
            rest.locked(|k| self.put_rest(k, &mut rx));
        }
    }

    /// Another process or description is about to get this connection too: from now on what is
    /// left of a message is everybody's.
    fn hand_on(&self) -> [u64; 2] {
        if self.rest.get().is_none()
            && self.st.lock().unwrap().conn.is_some()
            && let Some(r) = Rest::new()
        {
            let _ = self.rest.set(r);
        }
        self.share_rest();
        self.rest.get().map_or([0; 2], Rest::handles)
    }

    /// Fills `buf` from `out.n` on; true: it would go on if there was more.
    #[allow(clippy::too_many_arguments)]
    fn gather(
        &self,
        p: Option<&Process>,
        rx: &mut Rx,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        by: Option<Instant>,
        out: &mut Recv,
    ) -> R<bool> {
        let waitall = flags & MSG_WAITALL != 0 && !nonblock;
        loop {
            if by.is_some()
                && (out.n == 0 || waitall)
                && let Err(e) = self.wait_input(rx, by, None)
            {
                return if out.n > 0 { Ok(false) } else { Err(e) };
            }
            if rx.eof {
                return if self.reset(true) {
                    Err(ECONNRESET)
                } else {
                    Ok(false)
                };
            }
            let mut m = match rx.pending.take() {
                Some(m) => m,
                // after the first bytes only WAITALL waits for more
                None => match self.next(p, rx, nonblock || (out.n > 0 && !waitall)) {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        if self.ty == STREAM {
                            rx.eof = true;
                        }
                        return Ok(false);
                    }
                    Err(EAGAIN | EINTR) if out.n > 0 => return Ok(true),
                    Err(e) => return Err(e),
                },
            };
            // bytes of different senders are not put together
            if out.n > 0 && self.passcred() && m.cred != out.cred {
                rx.pending = Some(m);
                break;
            }
            let avail = &m.data[m.off..];
            let n = avail.len().min(buf.len() - out.n);
            buf[out.n..out.n + n].copy_from_slice(&avail[..n]);
            out.full = avail.len();
            out.from = m.from.clone();
            out.cred = m.cred;
            if flags & MSG_PEEK != 0 {
                out.fds.extend(m.fds.iter().cloned());
                out.n += n;
                rx.pending = Some(m);
                if self.ty == STREAM {
                    out.full = out.n;
                }
                return Ok(false);
            }
            out.fds.append(&mut m.fds);
            out.n += n;
            if self.ty == STREAM && m.off + n < m.data.len() {
                m.off += n;
                rx.pending = Some(m);
            }
            // A stream read takes what is there, up to and including passed files.
            if !(self.ty == STREAM && out.n < buf.len() && out.fds.is_empty()) {
                break;
            }
        }
        Ok(false)
    }

    /// Waits until there is something to read, also in `rest`, or `by` (SO_RCVTIMEO) has passed:
    /// EAGAIN.
    fn wait_input(&self, rx: &mut Rx, by: Option<Instant>, rest: Option<&Rest>) -> R<()> {
        loop {
            if rx.pending.is_some() || rx.raw.is_some() || rx.eof || self.over().0 {
                return Ok(());
            }
            let mut set = WaitSet::default();
            let pump = self.st.lock().unwrap().name.is_some() && self.ty == DGRAM;
            if let Some(pump) = pump.then(|| self.pump()).flatten() {
                set.on(&pump.w);
                if pump.ready() {
                    return Ok(());
                }
            } else {
                let Some(h) = self.st.lock().unwrap().conn.clone() else {
                    return Ok(()); // `next` says what is wrong
                };
                self.drain_hello(rx, h.0);
                match pipe::available(h.0) {
                    None if self.ty == DGRAM => set.within(Duration::from_millis(50)),
                    Some(0) if rx.raw.is_none() => set.pipe(h.0),
                    _ => return Ok(()),
                }
            }
            // after the look into the pipe: whoever took a message from there has the lock until
            // its rest is in place
            if let Some(rest) = rest {
                if !rest.is_empty() {
                    return Ok(());
                }
                set.within(LOOK); // nothing announces a rest that is left from now on
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            if by.is_some_and(|t| Instant::now() >= t) {
                return Err(EAGAIN);
            }
            set.wait(by);
        }
    }

    pub fn shutdown(&self, how: u64) -> R<()> {
        let bits = match how {
            0 => SHUT_RD,
            1 => SHUT_WR,
            2 => SHUT_RD | SHUT_WR,
            _ => return Err(EINVAL),
        };
        let (conn, new) = {
            let mut st = self.st.lock().unwrap();
            let new = bits & !st.shut;
            st.shut |= bits;
            if let Some(l) = &st.link {
                l.end(false).fetch_or(bits, Ordering::SeqCst);
            }
            // a listener refuses from now on; blocked accept() and recv() look again
            if bits & SHUT_RD != 0
                && let Some(pump) = &st.pump
            {
                if let Some(l) = &st.own {
                    l.end(false).fetch_or(SHUT_RD, Ordering::SeqCst);
                }
                pump.stop();
            }
            (st.conn.clone(), new)
        };
        let Some(conn) = conn else { return Ok(()) };
        if self.ty != DGRAM && new != 0 {
            let kind = if new & SHUT_WR != 0 {
                KIND_EOF
            } else {
                KIND_WAKE
            };
            let me = *self.me.lock().unwrap();
            // no room = the peer has data to read and then finds our bits
            let _ = put(conn.0, &frame(kind, me, &[], &[], &[]), true);
        }
        if bits & SHUT_RD != 0 {
            // wakes a recv() of ours that waits in the pipe
            // shortcut: one that is between `over` and ReadFile misses it.
            // SAFETY: cancels I/O on a handle we hold.
            unsafe { CancelIoEx(conn.0, std::ptr::null()) };
        }
        Ok(())
    }

    /// Consumes leading hello messages so they do not count as readable data. Only a reader
    /// (the lock of `rx`) may do that. Another process with this socket can still be faster:
    /// then we get the message behind the hello, and keep it for `next`.
    fn drain_hello(&self, rx: &mut Rx, h: HANDLE) {
        match self.rest.get() {
            Some(rest) => rest.locked(|_| self.drain(rx, h)),
            None => self.drain(rx, h),
        }
    }

    fn drain(&self, rx: &mut Rx, h: HANDLE) {
        while rx.raw.is_none() && control_first(h) {
            match read_msg(h, true) {
                Ok(Some(m)) if m.len() >= HDR && u32_at(&m, 0) == KIND_HELLO => {
                    self.st.lock().unwrap().peer_cred =
                        Some([u32_at(&m, 8), u32_at(&m, 12), u32_at(&m, 16)]);
                }
                Ok(Some(m)) if m.len() >= HDR && u32_at(&m, 0) == KIND_WAKE => {}
                Ok(m) => {
                    rx.raw = m;
                    return;
                }
                Err(_) => return,
            }
        }
    }

    /// Registers with what announces input: the queue of a bound or listening socket.
    pub fn watch(&self, set: &mut WaitSet) {
        if let Some(pump) = self.pump() {
            set.on(&pump.w);
            if let Some(ev) = pump.conns.as_ref().map(|c| c.ev.0) {
                set.object(pump, ev);
            }
        }
    }

    /// Waits for input or a hangup on the connection, if there is one.
    pub fn arm(&self, input: bool, output: bool, set: &mut WaitSet) {
        let (conn, link) = {
            let st = self.st.lock().unwrap();
            (st.conn.clone(), st.out().cloned())
        };
        if output && let Some(l) = link {
            if self.writable(&l) {
                // the peer read since we were asked: nothing else will say so
                set.within(Duration::ZERO);
            } else {
                let room = l.want_room(self.buffer(7) as usize);
                set.object(l, room);
                // the event wakes one of those who wait
                set.within(Duration::from_millis(10));
            }
        }
        if let Some(rest) = self.rest.get() {
            // see `wait_input`
            let now = input && !rest.is_empty();
            set.within(if now { Duration::ZERO } else { LOOK });
        }
        if let Some(h) = conn {
            // unread data would end a wait for the hangup alone at once, every time
            if self.ty == DGRAM && pipe::available(h.0).is_none() {
                set.within(Duration::from_millis(50)); // a broken pipe ends every wait
            } else if !input && pipe::available(h.0).is_some_and(|n| n > 0) {
                set.within(Duration::from_millis(10));
            } else {
                set.pipe(h.0);
            }
        }
        if self.rx.try_lock().is_err() {
            // another thread reads now and may leave part of a message for us
            set.within(Duration::from_millis(5));
        }
    }

    /// poll/epoll readiness (POLLIN 1, POLLOUT 4, POLLERR 8, POLLHUP 0x10, POLLRDHUP 0x2000).
    pub fn poll(&self, events: u32) -> u32 {
        // A reader blocked in recv holds `rx`; never wait for it here.
        let rx_ready = match self.rx.try_lock() {
            Ok(rx) => rx.pending.is_some() || rx.raw.is_some() || rx.eof,
            Err(_) => false,
        };
        let (conn, bound_dgram, listening) = {
            let st = self.st.lock().unwrap();
            (
                st.conn.clone(),
                self.ty == DGRAM && st.name.is_some(),
                st.backlog.is_some(),
            )
        };
        let (mut rcv, mut snd) = self.over();
        // shortcut: datagram sockets that are not connected are always writable
        let full = self.unsent() * 4 > self.buffer(7) as u64;
        let mut r = if full { 0 } else { events & 4 };
        if rx_ready {
            r |= events & 1;
        }
        if bound_dgram || listening {
            if let Some(pump) = self.pump()
                && pump.ready()
            {
                r |= events & 1;
            }
            if listening {
                r &= !4;
            }
        } else if let Some(h) = &conn {
            if control_first(h.0)
                && let Ok(mut rx) = self.rx.try_lock()
            {
                self.drain_hello(&mut rx, h.0);
                if rx.raw.is_some() {
                    r |= events & 1;
                }
            }
            match pipe::available(h.0) {
                Some(0) => {}
                Some(_) if control_first(h.0) => {} // a reader is about to take it
                Some(_) => r |= events & 1,
                // a datagram socket stays as it is when its peer goes
                None if self.ty == DGRAM => {}
                None => (rcv, snd) = (true, true),
            }
        } else if self.ty != DGRAM {
            r |= 0x10; // never connected
        }
        // after the look into the pipe, see `wait_input`
        if events & 1 & !r != 0 && self.rest.get().is_some_and(|rest| !rest.is_empty()) {
            r |= 1;
        }
        if rcv {
            r |= events & (1 | 0x2000);
        }
        if rcv && snd {
            r |= 0x10;
        }
        if self.reset(false) && conn.is_some_and(|h| pipe::available(h.0).is_none()) {
            r |= 8;
        }
        r
    }

    /// TIOCOUTQ: what the peer has not taken yet; nothing once it is gone.
    pub fn unsent(&self) -> u64 {
        let st = self.st.lock().unwrap();
        match (&st.conn, st.out()) {
            (Some(h), Some(l)) if pipe::write_quota(h.0).is_some() => l.queued() as u64,
            _ => 0,
        }
    }

    /// FIONREAD: of datagrams the first, else all.
    pub fn available(&self) -> u64 {
        // what a reader has left of a message
        let mut left = self.rx.try_lock().map_or(0, |rx| {
            let raw = rx.raw.as_ref().map_or(0, |m| payload(m));
            raw + rx.pending.as_ref().map_or(0, |m| m.data.len() - m.off)
        });
        left += self.rest.get().map_or(0, |r| r.locked(|k| k.left()));
        if self.ty == DGRAM && left > 0 {
            return left as u64;
        }
        if self.ty == DGRAM && self.st.lock().unwrap().name.is_some() {
            return self.pump().map_or(0, |p| p.first_len()) as u64;
        }
        let (conn, link) = {
            let st = self.st.lock().unwrap();
            (st.conn.clone(), st.link.clone())
        };
        let Some(h) = conn else { return left as u64 };
        let more = match link {
            Some(l) if self.ty != DGRAM => {
                l.shared().bytes[l.side ^ 1].load(Ordering::SeqCst).max(0) as usize
            }
            _ => first_payload(h.0),
        };
        (left + more) as u64
    }

    pub fn name(&self, peer: bool) -> Vec<u8> {
        let st = self.st.lock().unwrap();
        sockaddr(if peer { &st.peer } else { &st.local })
    }

    pub fn is_connected(&self) -> bool {
        let st = self.st.lock().unwrap();
        st.conn.is_some() && !st.cut
    }

    /// For /proc/net/unix: does it listen, is it connected, and its name.
    pub(crate) fn listed(&self) -> (bool, bool, Vec<u8>) {
        let st = self.st.lock().unwrap();
        let up = st.conn.is_some() && !st.cut;
        (st.backlog.is_some(), up, st.local.clone())
    }

    /// A datagram socket loses its peer; what that one has sent can still be read.
    pub fn disconnect(&self) {
        self.st.lock().unwrap().cut = true;
    }

    pub fn getopt(&self, level: u64, opt: u64) -> R<Vec<u8>> {
        if level != 1 {
            return Err(EOPNOTSUPP);
        }
        let int = |v: i32| Ok(v.to_le_bytes().to_vec());
        match opt {
            3 => int(self.ty as i32),                                    // SO_TYPE
            16 => int(self.passcred() as i32),                           // SO_PASSCRED
            30 => int(self.st.lock().unwrap().backlog.is_some() as i32), // SO_ACCEPTCONN
            4 => int(if self.reset(true) { ECONNRESET } else { 0 }),     // SO_ERROR
            38 => int(0),                                                // SO_PROTOCOL
            39 => int(1),                                                // SO_DOMAIN
            13 => Ok(self.option(13, vec![0; 8])),                       // SO_LINGER
            7 | 8 => Ok(self.option(opt, BUF_MAX.to_le_bytes().to_vec())),
            18 | 19 => Ok(self.option(opt, 1i32.to_le_bytes().to_vec())), // SO_*LOWAT
            20 | 21 => {
                let us = self.timeo[opt as usize - 20].load(Ordering::Relaxed);
                let us = if us == NOWAIT { 0 } else { us };
                Ok([us / 1_000_000, us % 1_000_000]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect())
            }
            17 => {
                // SO_PEERCRED: struct ucred {pid, uid, gid}
                let conn = self.st.lock().unwrap().conn.clone();
                if let Some(h) = conn {
                    // a reader that holds the lock may be about to store the credentials
                    for _ in 0..50 {
                        if self.st.lock().unwrap().peer_cred.is_some() {
                            break;
                        }
                        if let Ok(mut rx) = self.rx.try_lock() {
                            self.drain_hello(&mut rx, h.0);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                let (mut c, server) = {
                    let st = self.st.lock().unwrap();
                    (st.peer_cred, st.server.clone())
                };
                // not accepted yet: the listener's are in its queue
                if let (None, Some(name)) = (c, server) {
                    c = Queue::open(&name).and_then(|q| q.cred());
                }
                let c = c.unwrap_or([0, u32::MAX, u32::MAX]);
                Ok(c.iter().flat_map(|v| v.to_le_bytes()).collect())
            }
            1 | 2 | 5 | 6 | 9 | 10 | 11 | 12 | 15 | 29 | 34..=36 => {
                Ok(self.option(opt, vec![0; 4]))
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    /// The inode number, kept among the options, which fork and SCM_RIGHTS copy.
    pub(crate) fn ino(&self) -> u64 {
        let mut st = self.st.lock().unwrap();
        let v = st.opts.entry(u32::MAX);
        let v = v.or_insert_with(|| crate::sockopt::new_ino().to_le_bytes().to_vec());
        u64::from_le_bytes(v[..].try_into().unwrap())
    }

    fn option(&self, opt: u64, unset: Vec<u8>) -> Vec<u8> {
        let st = self.st.lock().unwrap();
        st.opts.get(&(opt as u32)).cloned().unwrap_or(unset)
    }

    pub fn setopt(&self, level: u64, opt: u64, val: &[u8]) -> R<()> {
        if level != 1 {
            return Err(EOPNOTSUPP);
        }
        let int = || {
            let v = val.get(..4).ok_or(EINVAL)?;
            Ok::<i32, i32>(i32::from_le_bytes(v.try_into().unwrap()))
        };
        let keep = |v: Vec<u8>| {
            self.st.lock().unwrap().opts.insert(opt as u32, v);
            Ok(())
        };
        match opt {
            16 => {
                self.set_passcred(int()? != 0);
                Ok(())
            }
            // SO_*BUFFORCE need CAP_NET_ADMIN. shortcut: also refused to --privileged.
            32 | 33 => Err(EPERM),
            // Linux doubles what is asked for, within its limits
            7 | 8 => {
                let least = if opt == 7 { 4608 } else { 2304 };
                keep(
                    ((int()? as u32).min(BUF_MAX) * 2)
                        .max(least)
                        .to_le_bytes()
                        .to_vec(),
                )
            }
            13 => {
                // struct linger; only remembered: nothing is unsent in a pipe's buffer
                let v: &[u8; 8] = val.get(..8).ok_or(EINVAL)?.try_into().unwrap();
                let on = (v[..4] != [0; 4]) as i32;
                let old = self.option(13, vec![0; 8]);
                let secs = if on != 0 { &v[4..] } else { &old[4..] };
                keep([&on.to_le_bytes()[..], secs].concat())
            }
            18 => keep(
                match int()? {
                    0 => 1,
                    v if v < 0 => i32::MAX,
                    v => v,
                }
                .to_le_bytes()
                .to_vec(),
            ),
            20 | 21 => {
                let us = crate::sockopt::timeout(val)?;
                self.timeo[opt as usize - 20].store(us, Ordering::Relaxed);
                Ok(())
            }
            1 | 2 | 5 | 6 | 9 | 10 | 11 | 15 | 29 | 34..=36 => {
                keep(((int()? != 0) as i32).to_le_bytes().to_vec())
            }
            12 => keep(int()?.to_le_bytes().to_vec()),
            _ => Err(ENOPROTOOPT),
        }
    }

    fn set_passcred(&self, on: bool) {
        self.passcred.store(on, Ordering::Relaxed);
        let st = self.st.lock().unwrap();
        for l in [&st.link, &st.own].into_iter().flatten() {
            l.passcred(on);
        }
    }

    pub fn passcred(&self) -> bool {
        self.passcred.load(Ordering::Relaxed)
    }

    /// For fork / SCM_RIGHTS (see `fork::encode_file`). The pump is per process and does not
    /// travel.
    pub fn to_bytes(&self, put_h: &dyn Fn(u64) -> u64) -> Vec<u8> {
        self.ino(); // the copy must have the same
        let rest = self.hand_on();
        let st = self.st.lock().unwrap();
        let mut o = Vec::new();
        let mut put = |b: &[u8]| {
            o.extend_from_slice(&(b.len() as u32).to_le_bytes());
            o.extend_from_slice(b);
        };
        put(&self.ty.to_le_bytes());
        put(&st.local);
        put(&st.peer);
        put(st.name.as_deref().unwrap_or("").as_bytes());
        put(&st.backlog.map_or(0u64, |b| b as u64 + 1).to_le_bytes());
        put(&st.conn.as_ref().map_or(0, |h| put_h(h.raw())).to_le_bytes());
        let side = st.link.as_ref().map_or(0, |l| l.side);
        put(&[st.shut as u8, self.passcred() as u8, side as u8]);
        put(st.link.as_ref().map_or(&[][..], |l| l.name.as_bytes()));
        let pc = st.peer_cred.map_or(Vec::new(), |c| {
            c.iter().flat_map(|v| v.to_le_bytes()).collect()
        });
        put(&pc);
        let timeo: Vec<u8> = self
            .timeo
            .iter()
            .flat_map(|t| t.load(Ordering::Relaxed).to_le_bytes())
            .collect();
        put(&timeo);
        let mut opts = Vec::new();
        for (name, v) in &st.opts {
            opts.extend_from_slice(&name.to_le_bytes());
            opts.push(v.len() as u8);
            opts.extend_from_slice(v);
        }
        put(&opts);
        put(&st
            .token
            .as_ref()
            .map_or(0, |h| put_h(h.raw()))
            .to_le_bytes());
        // keeps the queue, and so the word that somebody listens, until the other one serves it
        let queue = st.pump.as_ref().and_then(|p| p.conns.as_ref());
        put(&queue.map_or(0, |q| put_h(q._map.raw())).to_le_bytes());
        put(st.server.as_deref().unwrap_or("").as_bytes());
        // as the queue: until the other one has opened it by its name
        put(&st
            .own
            .as_ref()
            .map_or(0, |l| put_h(l._map.raw()))
            .to_le_bytes());
        for h in rest {
            put(&if h != 0 { put_h(h) } else { 0 }.to_le_bytes());
        }
        o
    }

    pub fn from_bytes(b: &[u8], p: &Process, get_h: &dyn Fn(u64) -> u64) -> Option<Unix> {
        let mut parts = Vec::new();
        let mut i = 0;
        while i + 4 <= b.len() {
            let n = u32_at(b, i) as usize;
            parts.push(b.get(i + 4..i + 4 + n)?);
            i += 4 + n;
        }
        let [
            ty,
            local,
            peer,
            name,
            backlog,
            conn,
            fl,
            link,
            pc,
            timeo,
            mut opts,
            token,
            queue,
            server,
            own,
            section,
            mutex,
        ] = parts[..]
        else {
            return None;
        };
        let u = Unix::new(u32::from_le_bytes(ty.try_into().ok()?), cred_of(p));
        let [section, mutex] =
            [section, mutex].map(|b| match b.try_into().map(u64::from_le_bytes) {
                Ok(h @ 1..) => get_h(h) as HANDLE,
                _ => std::ptr::null_mut(),
            });
        if let Some(r) = Rest::attach(section, mutex) {
            let _ = u.rest.set(r);
        }
        {
            let mut st = u.st.lock().unwrap();
            st.local = local.to_vec();
            st.peer = peer.to_vec();
            st.name = (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned());
            st.backlog = match u64::from_le_bytes(backlog.try_into().ok()?) {
                0 => None,
                n => Some(n as usize - 1),
            };
            let h = u64::from_le_bytes(conn.try_into().ok()?);
            if h != 0 {
                match get_h(h) {
                    0 => return None,
                    h => st.conn = Some(Arc::new(Handle(h as _))),
                }
            }
            let h = u64::from_le_bytes(token.try_into().ok()?);
            if h != 0 {
                st.token = Some(Handle(get_h(h) as _)).filter(|h| !h.0.is_null());
            }
            st.shut = *fl.first()? as u32;
            if !link.is_empty() {
                let name = String::from_utf8_lossy(link).into_owned();
                st.link = Link::open(name, *fl.get(2)? as usize & 1);
            }
            u.passcred.store(fl.get(1) == Some(&1), Ordering::Relaxed);
            let own = u64::from_le_bytes(own.try_into().ok()?);
            let _own = (own != 0).then(|| Handle(get_h(own) as _));
            st.server = (!server.is_empty()).then(|| String::from_utf8_lossy(server).into_owned());
            if u.ty == DGRAM {
                st.own = st.name.as_ref().and_then(|n| served(n, 1));
                st.far = st.server.as_ref().and_then(|n| served(n, 0));
            }
            if pc.len() == 12 {
                st.peer_cred = Some([u32_at(pc, 0), u32_at(pc, 4), u32_at(pc, 8)]);
            }
            for (t, v) in u.timeo.iter().zip(timeo.as_chunks::<8>().0) {
                t.store(u64::from_le_bytes(*v), Ordering::Relaxed);
            }
            while opts.len() >= 5 {
                let end = 5 + opts[4] as usize;
                let v = opts.get(5..end)?.to_vec();
                st.opts.insert(u32_at(opts, 0), v);
                opts = &opts[end..];
            }
        }
        // a listener accepts in every process that holds it, also once the others closed it
        let queue = u64::from_le_bytes(queue.try_into().ok()?);
        let _queue = (queue != 0).then(|| Handle(get_h(queue) as _));
        if u.ty != DGRAM {
            u.pump();
        }
        Some(u)
    }
}

#[derive(Default)]
pub struct Recv {
    pub n: usize,
    /// Length of the (first) message, for MSG_TRUNC.
    pub full: usize,
    pub fds: Vec<Arc<OpenFile>>,
    pub from: Vec<u8>,
    pub cred: Cred,
}

/// SCM_RIGHTS send side: duplicates each handle into ourselves (the receiver
/// takes it with DUPLICATE_CLOSE_SOURCE).
pub fn give_fds(files: &[Arc<OpenFile>]) -> Vec<u8> {
    // the duplicates by value ahead of the files: whoever drops them unread closes them
    let dups = std::cell::RefCell::new(Vec::new());
    let blob = crate::fork::files_to_bytes(files, &|h| {
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: duplicating one of our own handles within our process.
        unsafe {
            let me = GetCurrentProcess();
            DuplicateHandle(me, h as HANDLE, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS);
        }
        dups.borrow_mut().push(out as u64);
        out as u64
    });
    let dups = dups.into_inner();
    let mut all = (dups.len() as u32).to_le_bytes().to_vec();
    all.extend(dups.iter().flat_map(|h| h.to_le_bytes()));
    all.extend(blob);
    all
}

/// The duplicates of a `give_fds` blob, and the files after them.
fn split_fds(blob: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32_at(blob.get(..4)?, 0) as usize;
    blob.get(4..)?.split_at_checked(n.checked_mul(8)?)
}

/// Closes the files of a message that nobody will receive, in the sender (`win_pid`);
/// true if it had any.
fn close_fds(msg: &[u8]) -> bool {
    if msg.len() < HDR || u32_at(msg, 0) != KIND_DATA {
        return false;
    }
    let (flen, dlen) = (u32_at(msg, 20) as usize, u32_at(msg, 24) as usize);
    let Some((dups, _)) = msg.get(HDR + flen..HDR + flen + dlen).and_then(split_fds) else {
        return false;
    };
    let Some(src) = peer::open(u32_at(msg, 4), peer::HANDLES) else {
        return false;
    };
    for h in dups.as_chunks::<8>().0 {
        // SAFETY: closes the duplicate that the sender made for this message.
        unsafe {
            DuplicateHandle(
                src.0,
                u64::from_le_bytes(*h) as HANDLE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
    }
    !dups.is_empty()
}

/// No other handle, in any process, refers to the pipe end or socket; false if Windows does
/// not say.
pub(crate) fn last_handle(h: HANDLE) -> bool {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryObject(h: HANDLE, class: u32, info: *mut u32, len: u32, got: *mut u32) -> i32;
    }
    // PUBLIC_OBJECT_BASIC_INFORMATION: attributes, access, handle count, ...
    let mut info = [0u32; 14];
    // SAFETY: the buffer has the size of that structure.
    let st = unsafe { NtQueryObject(h, 0, info.as_mut_ptr(), 56, std::ptr::null_mut()) };
    st >= 0 && info[2] == 1
}

/// SCM_RIGHTS receive side: pulls the handles out of the sender (Windows pid `win_pid`).
pub(crate) fn take_fds(p: &Process, win_pid: u32, blob: &[u8]) -> Vec<Arc<OpenFile>> {
    let src = peer::open(win_pid, peer::HANDLES);
    let Some((_, blob)) = split_fds(blob) else {
        return Vec::new();
    };
    let files = crate::fork::files_from_bytes(blob, p, &|v| {
        let Some(src) = &src else {
            return 0; // shortcut: the sender exited before we received; its fds are lost
        };
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process handle; failure leaves `out` null.
        unsafe {
            DuplicateHandle(
                src.0,
                v as HANDLE,
                GetCurrentProcess(),
                &mut out,
                0,
                0, // never inheritable: a concurrent fork spawn (D91 spare) would keep it open
                DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
            )
        };
        out as u64
    });
    files.into_iter().flatten().collect()
}

/// Ancillary data of a sendmsg: the files of SCM_RIGHTS and what SCM_CREDENTIALS claims.
pub fn cmsg_parse(p: &Process, ctl: &[u8]) -> R<(Vec<Arc<OpenFile>>, Option<Cred>)> {
    let (mut files, mut creds) = (Vec::new(), None);
    let mut i = 0;
    while i + 16 <= ctl.len() {
        let len = u64::from_le_bytes(ctl[i..i + 8].try_into().unwrap()) as usize;
        if len < 16 || i + len > ctl.len() {
            return Err(EINVAL);
        }
        let (level, ty) = (u32_at(ctl, i + 8) as i32, u32_at(ctl, i + 12) as i32);
        if level == 1 && ty == SCM_RIGHTS {
            for c in ctl[i + 16..i + len].as_chunks::<4>().0 {
                files.push(p.fd(u32::from_le_bytes(*c) as u64)?);
            }
        } else if level == 1 && ty == SCM_CREDENTIALS {
            if len != 28 {
                return Err(EINVAL);
            }
            let c = [16, 20, 24].map(|at| u32_at(ctl, i + at));
            check_creds(p, c)?;
            creds = Some(c);
        }
        i += (len + 7) & !7;
    }
    Ok((files, creds))
}

/// Only what is ours may be claimed, without the capability to claim more.
fn check_creds(p: &Process, [pid, uid, gid]: Cred) -> R<()> {
    use crate::perm::{CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN};
    let c = p.cred.lock().unwrap().clone();
    if pid != p.pid {
        if !c.cap(CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        if crate::proctab::get(pid).is_none() {
            return Err(ESRCH);
        }
    }
    if !c.uid[..3].contains(&uid) && !c.cap(CAP_SETUID)
        || !c.gid[..3].contains(&gid) && !c.cap(CAP_SETGID)
    {
        return Err(EPERM);
    }
    Ok(())
}

/// Appends a control message to `out`, `cap` bytes at most. As Linux's put_cmsg: what does not
/// fit is cut off, header and all if need be; false then.
pub(crate) fn put_cmsg(cap: usize, level: i32, ty: i32, data: &[u8], out: &mut Vec<u8>) -> bool {
    let room = cap - out.len();
    let len = (16 + data.len()).min(room);
    if len < 16 {
        return false;
    }
    let end = out.len() + ((len + 7) & !7).min(room);
    out.extend_from_slice(&(len as u64).to_le_bytes());
    out.extend_from_slice(&level.to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&data[..len - 16]);
    out.resize(end, 0);
    len == 16 + data.len()
}

/// Builds recvmsg ancillary data into `cap` bytes; returns (bytes, msg_flags).
/// Received files are installed in the fd table.
pub fn cmsg_build(
    p: &Process,
    r: &Recv,
    passcred: bool,
    cap: usize,
    flags: u32,
) -> R<(Vec<u8>, u32)> {
    let mut out = Vec::new();
    let mut mflags = 0;
    let push = |ty: i32, data: &[u8], out: &mut Vec<u8>| put_cmsg(cap, 1, ty, data, out);
    if passcred {
        let c: Vec<u8> = r.cred.iter().flat_map(|v| v.to_le_bytes()).collect();
        if !push(SCM_CREDENTIALS, &c, &mut out) {
            mflags |= MSG_CTRUNC;
        }
    }
    if !r.fds.is_empty() {
        let room = cap.saturating_sub(out.len() + 16) / 4;
        let take = r.fds.len().min(room);
        if take < r.fds.len() {
            mflags |= MSG_CTRUNC; // the rest are closed, like Linux
        }
        if take > 0 {
            let mut t = p.fds.lock().unwrap();
            let mut data = Vec::new();
            for f in &r.fds[..take] {
                let fd = t.insert(f.clone(), flags & MSG_CMSG_CLOEXEC != 0)?;
                data.extend_from_slice(&fd.to_le_bytes());
            }
            drop(t);
            push(SCM_RIGHTS, &data, &mut out);
        }
    }
    if r.full > r.n {
        mflags |= MSG_TRUNC;
    }
    Ok((out, mflags))
}

/// socket(AF_UNIX, ...)
pub fn socket(p: &Process, ty: u32) -> R<Arc<OpenFile>> {
    let base = match ty & 0xf {
        RAW => DGRAM, // as Linux
        t @ (STREAM | DGRAM | SEQPACKET) => t,
        _ => return Err(EINVAL),
    };
    let u = Unix::new(base, cred_of(p));
    Ok(OpenFile::new(FileKind::Unix(u), O_RDWR | (ty & O_NONBLOCK)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dup(h: u64) -> HANDLE {
        let mut out = std::ptr::null_mut();
        // SAFETY: duplicates our own handle into ourselves.
        unsafe {
            let me = GetCurrentProcess();
            DuplicateHandle(me, h as HANDLE, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS)
        };
        out
    }

    /// The same connection as a fork child has it.
    fn copy(u: &Unix) -> Unix {
        let [section, mutex] = u.hand_on().map(dup);
        let h = u.st.lock().unwrap().conn.as_ref().unwrap().raw();
        let c = Unix::connected(u.ty, Handle(dup(h)), [1; 3]);
        let _ = c.rest.set(Rest::attach(section, mutex).unwrap());
        c.st.lock().unwrap().link = u.st.lock().unwrap().link.clone();
        c
    }

    fn get(u: &Unix, room: usize, flags: u32) -> R<String> {
        let mut b = vec![0; room];
        let n = u.recv(None, &mut b, flags | MSG_DONTWAIT, false)?.n;
        Ok(String::from_utf8_lossy(&b[..n]).into_owned())
    }

    fn say(u: &Unix, s: &str) {
        u.send(None, s.as_bytes(), &[], None, true).unwrap();
    }

    fn is(s: &str) -> R<String> {
        Ok(s.to_string())
    }

    /// A datagram socket that is bound, as bind() leaves it.
    fn named(name: &str) -> Unix {
        let u = Unix::new(DGRAM, [1; 3]);
        let mut st = u.st.lock().unwrap();
        st.token = Some(token(&pipe_name(name)).0);
        u.serve(&mut st, pipe_name(name));
        drop(st);
        u
    }

    fn pipe_name(name: &str) -> String {
        format!(r"\\.\pipe\winlinux-test-{}-{name}", std::process::id())
    }

    fn joined(name: &str) -> Unix {
        let u = Unix::new(DGRAM, [1; 3]);
        u.join(pipe_name(name), b"\0x", [1; 3], true).unwrap();
        u
    }

    fn try_say(u: &Unix, s: &[u8]) -> R<usize> {
        u.send(None, s, &[], None, true)
    }

    fn post(u: &Unix, name: &str, s: &[u8]) -> R<()> {
        post_as(u, name, s, false)
    }

    /// One that does not block gives up on a receiver whose thread gets no CPU for 20 ms.
    fn post_as(u: &Unix, name: &str, s: &[u8], nonblock: bool) -> R<()> {
        let m = |_: Option<&Arc<Link>>| frame(KIND_DATA, [1; 3], &[], &[], s);
        u.post(&pipe_name(name), s.len(), &m, BUF_MAX as usize, nonblock)
    }

    #[test]
    fn a_client_that_never_read_resets_its_server() {
        for (unread, shut) in [(true, false), (false, false), (false, true), (true, true)] {
            let (a, b) = Unix::pair(STREAM, [1; 3]).unwrap();
            // what accept() sends first
            let h = a.st.lock().unwrap().conn.clone().unwrap();
            pipe::write(h.0, &frame(KIND_HELLO, [1; 3], &[], &[], &[])).unwrap();
            if unread {
                say(&a, "unread");
            }
            if shut {
                a.shutdown(1).unwrap();
            }
            drop(b);
            let want = if unread { Err(ECONNRESET) } else { is("") };
            assert_eq!((get(&a, 9, 0), get(&a, 9, 0)), (want, is("")));
        }
    }

    #[test]
    fn a_hello_names_the_client() {
        for from in [&b""[..], b"\0client"] {
            let m = frame(KIND_HELLO, [1; 3], from, &[], b"link");
            assert_eq!(client_hello(&m), (from.to_vec(), "link".to_string()));
        }
    }

    #[test]
    fn a_full_datagram_socket_stops_its_senders() {
        let (b, a) = (named("full"), joined("full"));
        let part = vec![1; BUF_MAX as usize / 4];
        let fill = || (0..100).take_while(|_| try_say(&a, &part).is_ok()).count();
        assert_eq!(fill(), 4);
        assert_eq!((try_say(&a, &part), a.poll(4)), (Err(EAGAIN), 0));
        a.setopt(1, 7, &(BUF_MAX * 2).to_le_bytes()).unwrap();
        assert_eq!(fill(), 4);
        // small ones count too, from whoever they come
        let c = Unix::new(DGRAM, [1; 3]);
        assert_eq!(post_as(&c, "full", b"small", true), Err(EAGAIN));
        assert_eq!(b.available(), part.len() as u64);
        for _ in 0..8 {
            assert_eq!(get(&b, part.len(), 0).unwrap().len(), part.len());
        }
        assert_eq!((get(&b, 9, 0), a.poll(4)), (Err(EAGAIN), 4));
        assert_eq!((a.unsent(), b.available()), (0, 0));
        assert_eq!((try_say(&a, b"x"), get(&b, 9, 0)), (Ok(1), is("x")));
        // what a dead process had taken does not count for ever
        a.st.lock().unwrap().far.as_ref().unwrap().shared().queued[0]
            .store(1 << 30, Ordering::SeqCst);
        assert_eq!(try_say(&a, b"x"), Err(EAGAIN));
        assert_eq!(get(&b, 9, 0), Err(EAGAIN));
        assert_eq!((try_say(&a, b"y"), get(&b, 9, 0)), (Ok(1), is("y")));
        // a sender that waits for room hears of the close
        while try_say(&a, &part).is_ok() {}
        assert!(a.unsent() >= 2 * BUF_MAX as u64, "{}", a.unsent());
        let t = std::thread::spawn(move || a.send(None, b"last", &[], None, false));
        std::thread::sleep(Duration::from_millis(50));
        drop(b);
        assert_eq!(t.join().unwrap(), Err(ECONNREFUSED));
    }

    #[test]
    fn senders_know_when_a_datagram_socket_ends() {
        let c = Unix::new(DGRAM, [1; 3]);
        for _ in 0..50 {
            let (b, a) = (named("end"), joined("end"));
            assert_eq!((try_say(&a, b"1"), post(&c, "end", b"2")), (Ok(1), Ok(())));
            drop(b);
            assert_eq!(a.unsent(), 0);
            assert_eq!(try_say(&a, b"3"), Err(ECONNREFUSED));
            assert_eq!(try_say(&a, b"4"), Err(ENOTCONN));
        }
        assert_eq!(post(&c, "end", b"5"), Err(ECONNREFUSED));
        // shut down for reading: what is there can still be read
        let (b, a) = (named("end"), joined("end"));
        assert_eq!((post(&c, "end", b"6"), try_say(&a, b"7")), (Ok(()), Ok(1)));
        b.shutdown(0).unwrap();
        assert_eq!(
            (post(&c, "end", b"8"), try_say(&a, b"9")),
            (Err(EPIPE), Err(EPIPE))
        );
        let left = [get(&b, 9, 0).unwrap(), get(&b, 9, 0).unwrap()];
        assert_eq!(left, ["6", "7"]);
        drop(b);
        assert_eq!(post(&c, "end", b"0"), Err(ECONNREFUSED));
    }

    #[test]
    fn a_sender_goes_on_with_the_other_holder() {
        for _ in 0..20 {
            let (b, a, c) = (named("two"), joined("two"), Unix::new(DGRAM, [1; 3]));
            assert_eq!((try_say(&a, b"1"), post(&c, "two", b"2")), (Ok(1), Ok(())));
            assert!(get(&b, 9, 0).is_ok() && get(&b, 9, 0).is_ok());
            // a forked child has the name and starts to serve it when it looks for input
            let child = Unix::new(DGRAM, [1; 3]);
            {
                let mut st = child.st.lock().unwrap();
                st.name = Some(pipe_name("two"));
                st.token = Some(token(&pipe_name("two")).0);
                st.own = served(&pipe_name("two"), 1);
            }
            assert_eq!(child.poll(1), 0);
            drop(b);
            assert_eq!((try_say(&a, b"3"), post(&c, "two", b"4")), (Ok(1), Ok(())));
            let both = [get(&child, 9, 0).unwrap(), get(&child, 9, 0).unwrap()];
            assert_eq!(both, ["3", "4"]);
        }
    }

    #[test]
    fn a_close_right_after_bind_takes_what_was_sent() {
        let left = (0..200).filter(|_| {
            let (b, a) = (named("soon"), joined("soon"));
            say(&a, "x");
            drop(b);
            let far = a.st.lock().unwrap().far.clone();
            far.unwrap().queued() != 0
        });
        assert_eq!(left.count(), 0, "messages that close() did not see");
    }

    #[test]
    fn two_senders_get_through_before_a_thread_runs() {
        let late = (0..200).filter(|_| {
            let (_b, _a) = (named("two-now"), joined("two-now"));
            open_client(&pipe_name("two-now")).is_err()
        });
        assert_eq!(late.count(), 0, "second senders that found no instance");
    }

    #[test]
    fn datagrams_are_read_in_the_order_they_were_sent() {
        let c = Unix::new(DGRAM, [1; 3]);
        let wrong = (0..200).filter(|_| {
            let (b, a) = (named("turns"), joined("turns"));
            say(&a, "1");
            post(&c, "turns", b"2").unwrap();
            say(&a, "3");
            post(&c, "turns", b"4").unwrap();
            [(); 4].map(|_| get(&b, 9, 0).unwrap()) != ["1", "2", "3", "4"]
        });
        assert_eq!(wrong.count(), 0, "rounds with two that changed places");
    }

    #[test]
    fn each_datagram_is_an_edge() {
        let (b, a) = (named("edge"), joined("edge"));
        for i in 0..50 {
            assert_eq!((b.arrivals(), b.poll(1)), (i, (i > 0) as u32));
            say(&a, "x");
            assert_eq!(b.arrivals(), i + 1);
        }
    }

    /// EPOLLET: a message that comes after epoll has read the counter and before it waits.
    #[test]
    fn an_edge_between_look_and_wait_is_seen() {
        let file = |name| OpenFile::new(FileKind::Unix(named(name)), 0);
        let (b, other) = (file("look"), file("look2"));
        let a = joined("look");
        let [FileKind::Unix(u), FileKind::Unix(o)] = [&b.kind, &other.kind] else {
            unreachable!()
        };
        let ep = crate::events::Epoll::default();
        // epoll asks them in this order once it has reported `other` as the last, and stands
        // still there while we have its queue
        ep.insert(1, &b, 1 | 1 << 31, 1);
        ep.insert(2, &other, 1 | 1 << 31, 2);
        say(&a, "1");
        say(&joined("look2"), "1");
        assert_eq!(ep.collect(9, None), [(1, 1), (1, 2)]);
        let held = o.pump().unwrap();
        let q = held.q.lock().unwrap();
        std::thread::scope(|s| {
            let t = s.spawn(|| {
                let mut set = WaitSet::default();
                let first = ep.collect(9, Some(&mut set));
                let start = Instant::now();
                if first.is_empty() {
                    set.wait(Some(start + Duration::from_secs(1)));
                }
                (first, start.elapsed() < Duration::from_millis(500))
            });
            std::thread::sleep(Duration::from_millis(50));
            say(&a, "2");
            while u.arrivals() < 2 {
                std::thread::yield_now();
            }
            drop(q);
            assert_eq!(
                t.join().unwrap(),
                (vec![], true),
                "it waits as if none had come"
            );
        });
        assert_eq!(ep.collect(9, None), [(1, 1)]);
    }

    #[test]
    fn a_rest_is_read_once_by_whoever_holds_the_socket() {
        let (a, b) = Unix::pair(STREAM, [1; 3]).unwrap();
        say(&a, "one two three");
        assert_eq!(get(&b, 4, 0), is("one "));
        assert!(b.rest.get().is_none(), "not handed on yet");
        let c = copy(&b);
        // it left the process that had it
        assert!(b.rx.lock().unwrap().pending.is_none());
        assert_eq!((b.available(), c.available()), (9, 9));
        assert_eq!((b.poll(1), c.poll(1)), (1, 1));
        assert_eq!(get(&c, 2, MSG_PEEK), is("tw"));
        assert_eq!(get(&c, 4, 0), is("two "));
        assert_eq!(get(&b, 2, 0), is("th"));
        say(&a, " four");
        // up to the end of what is there, over the end of a message
        assert_eq!(get(&c, 5, 0), is("ree f"));
        assert_eq!(get(&b, 9, 0), is("our"));
        assert_eq!((b.poll(1), c.poll(1)), (0, 0));
        assert_eq!((get(&b, 9, 0), get(&c, 9, 0)), (Err(EAGAIN), Err(EAGAIN)));
        // once more to another one, while the first has a rest again; longer than a page
        let long = "x".repeat(100_000);
        say(&a, &long);
        assert_eq!(get(&c, 1, 0), is("x"));
        let d = copy(&c);
        drop(c);
        assert_eq!(get(&d, 99_998, 0).unwrap().len(), 99_998);
        drop(d);
        assert_eq!(get(&b, 9, 0), is("x"));
    }

    #[test]
    fn a_peeked_message_is_there_for_the_others() {
        for ty in [STREAM, SEQPACKET, DGRAM] {
            let (a, b) = Unix::pair(ty, [1; 3]).unwrap();
            say(&a, "first");
            say(&a, "second");
            assert_eq!(get(&b, 3, MSG_PEEK), is("fir"));
            let c = copy(&b);
            assert_eq!(get(&c, 3, MSG_PEEK), is("fir"));
            assert_eq!(get(&b, 5, MSG_PEEK), is("first"));
            assert_eq!(get(&b, 5, 0), is("first"), "type {ty}");
            assert_eq!(get(&c, 9, 0), is("second"), "type {ty}");
            assert_eq!(get(&b, 9, 0), Err(EAGAIN));
        }
        // an empty datagram is one too; what does not fit is lost with its message
        let (a, b) = Unix::pair(DGRAM, [1; 3]).unwrap();
        for s in ["", "cut off", "end"] {
            say(&a, s);
        }
        let c = copy(&b);
        assert_eq!(get(&b, 9, MSG_PEEK), is(""));
        assert_eq!((c.poll(1), get(&c, 9, 0)), (1, is("")));
        assert_eq!(
            (get(&c, 3, MSG_PEEK), get(&b, 3, 0)),
            (is("cut"), is("cut"))
        );
        assert_eq!(get(&c, 9, 0), is("end"));
    }

    #[test]
    fn fionread_counts_no_headers() {
        for (ty, want) in [
            (STREAM, [15, 13, 10]),
            (SEQPACKET, [15, 12, 7]),
            (DGRAM, [3, 5, 7]),
        ] {
            let (a, b) = Unix::pair(ty, [1; 3]).unwrap();
            let c = copy(&b);
            for s in ["one", "seven", "longest"] {
                say(&a, s);
            }
            let mut seen = [b.available(), 0, 0];
            for (i, room) in [2, 3].into_iter().enumerate() {
                get(&b, if ty == STREAM { room } else { 9 }, 0).unwrap();
                seen[i + 1] = c.available(); // the same for who has the socket too
            }
            assert_eq!(seen, want, "{ty}");
        }
    }

    #[test]
    fn who_waits_gets_the_rest() {
        let (a, b) = Unix::pair(STREAM, [1; 3]).unwrap();
        let c = copy(&b);
        let wait = |u: Unix, room: usize, flags: u32| {
            std::thread::spawn(move || {
                let mut b = vec![0; room];
                let n = u.recv(None, &mut b, flags, false).unwrap().n;
                b.truncate(n);
                (String::from_utf8(b).unwrap(), u)
            })
        };
        let two = [wait(b, 3, 0), wait(c, 3, 0)];
        std::thread::sleep(Duration::from_millis(50));
        say(&a, "abcdef");
        let [(x, b), (y, c)] = two.map(|t| t.join().unwrap());
        assert!([&x[..], &y].contains(&"abc") && [&x[..], &y].contains(&"def"));
        // MSG_WAITALL goes on over messages, whoever began the first
        say(&a, "123");
        assert_eq!(get(&b, 1, 0), is("1"));
        let all = wait(c, 5, MSG_WAITALL);
        std::thread::sleep(Duration::from_millis(50));
        say(&a, "4567");
        assert_eq!(all.join().unwrap().0, "23456");
        assert_eq!(get(&b, 9, 0), is("7"));
    }

    #[test]
    fn a_signal_ends_a_read() {
        for i in 0..5 {
            for timeout in [0i64, 5] {
                // the last: a connected datagram socket whose peer is gone
                let (a, b) = match i {
                    0 => (Unix::new(DGRAM, [1; 3]), named("read")),
                    i => Unix::pair([STREAM, DGRAM, SEQPACKET, DGRAM][i - 1], [1; 3]).unwrap(),
                };
                let a = (i != 4).then_some(a);
                let tv: Vec<u8> = [timeout, 0].iter().flat_map(|v| v.to_le_bytes()).collect();
                b.setopt(1, 20, &tv).unwrap();
                let (tell, told) = std::sync::mpsc::channel();
                let t = std::thread::spawn(move || {
                    tell.send(crate::signal::thread_sig()).unwrap();
                    let start = Instant::now();
                    let r = b.recv(None, &mut [0; 9], 0, false).map(|r| r.n);
                    (r, start.elapsed() < Duration::from_secs(4))
                });
                let sig = told.recv().unwrap();
                std::thread::sleep(Duration::from_millis(20));
                sig.pending.fetch_or(1 << 14, Ordering::SeqCst);
                sig.wake.set();
                assert_eq!(t.join().unwrap(), (Err(EINTR), true), "{i}, {timeout}");
                drop(a);
            }
        }
    }

    #[test]
    fn credentials_go_along_if_somebody_wants_them_then() {
        let me = [1; 3];
        let whose = |u: &Unix| u.recv(None, &mut [0; 9], MSG_DONTWAIT, false).unwrap().cred;
        for i in 0..4 {
            let (a, b) = match i {
                0 => {
                    let b = named("cred");
                    (joined("cred"), b)
                }
                i => Unix::pair([STREAM, DGRAM, SEQPACKET][i - 1], me).unwrap(),
            };
            say(&a, "before");
            b.set_passcred(true);
            say(&a, "with");
            b.set_passcred(false);
            say(&a, "out");
            b.set_passcred(true);
            assert_eq!([(); 3].map(|_| whose(&b)), [NO_CRED, me, NO_CRED], "{i}");
            b.set_passcred(false);
            a.set_passcred(true);
            say(&a, "mine");
            b.set_passcred(true);
            assert_eq!(whose(&b), me, "{i}");
        }
    }

    /// Credentials go with the rest, and a reader that waited before the socket was handed on
    /// leaves its rest to the others too.
    #[test]
    fn a_rest_keeps_its_sender() {
        let (a, b) = Unix::pair(STREAM, [1; 3]).unwrap();
        let me = [7, 8, 9];
        a.send_as(None, Some(me), b"sent", &[], None, true).unwrap();
        a.send_as(None, Some([1; 3]), b"other", &[], None, true)
            .unwrap();
        let c = copy(&b);
        b.set_passcred(true);
        c.set_passcred(true);
        assert_eq!(get(&b, 2, 0), is("se"));
        let mut buf = [0; 9];
        let r = c.recv(None, &mut buf, MSG_DONTWAIT, false).unwrap();
        assert_eq!((r.n, r.cred), (2, me)); // not put together with the next sender's
        assert_eq!(get(&b, 9, 0), is("other"));

        let (a, b) = Unix::pair(STREAM, [1; 3]).unwrap();
        let u = Arc::new(b);
        let t = std::thread::spawn({
            let u = u.clone();
            move || u.recv(None, &mut [0; 2], 0, false).unwrap().n
        });
        std::thread::sleep(Duration::from_millis(50));
        let c = copy(&u);
        say(&a, "abcd");
        assert_eq!(t.join().unwrap(), 2);
        assert_eq!(get(&c, 9, 0), is("cd"));
    }
}
