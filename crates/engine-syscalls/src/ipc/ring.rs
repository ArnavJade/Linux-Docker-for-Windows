//! Guest pipes and FIFOs: a byte ring in a section, with a mutex and two events. Every open
//! end in every process holds handles to them, so the last one to go takes the pipe with it.
//! - `ev[RD]` wakes readers, `ev[WR]` writers. Who finds nothing to do resets the event under
//!   the mutex, looks no further and sleeps on it; who changes that sets it. An event may be
//!   set for no reason, never the other way round.
//! - "Is there a reader (writer) left?" = does a named event exist that every reading
//!   (writing) end holds open (as in pty.rs), so Windows does the counting: through fork,
//!   SCM_RIGHTS and TerminateProcess. A last end that is closed also sets `gone`; the name is
//!   only looked up again after a process ended (`futex_shared::deaths`).
//! - A new pipe is empty until it is used: programs open them by the thousand (LTP pipe06).
//! - A FIFO is the same under a name that every opener derives from the inode.
use crate::futex_shared as shared;
use crate::guest::{slice_mut, write_val};
use crate::pipe::Handle;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::{LOOK, WaitSet};
use crate::{Flow, Process};
use engine_abi::errno::*;
use engine_abi::flags::{O_CLOEXEC, O_DIRECT, O_NONBLOCK, O_RDONLY, O_WRONLY};
use engine_cpu::cpu::copy_guest;
use engine_vfs::named::{CreateEventW, CreateFileMappingW, CreateMutexW, OpenEventW};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

pub const RD: usize = 0;
pub const WR: usize = 1;
/// Writes up to this size are never split; a pipe with less room is full.
const PIPE_BUF: usize = 4096;
const DEFAULT_CAP: usize = 64 << 10;
pub const MAX_CAP: usize = 1 << 20;
/// The data starts here in the section.
const DATA: usize = 4096;

/// Start of the section. Changed only under the mutex.
#[repr(C)]
struct Hdr {
    cap: AtomicU32,
    /// The unread bytes are `data[start..start + len]`, modulo `cap`.
    start: AtomicU32,
    len: AtomicU32,
    /// The last reading (writing) end was closed.
    gone: [AtomicU32; 2],
    /// How many reading (writing) ends a FIFO has had.
    opens: [AtomicU32; 2],
    /// Writes so far, and reads that made room in a full pipe: the edges of EPOLLET.
    writes: AtomicU32,
    rooms: AtomicU32,
    /// An EPOLLET waiter wants `ev[RD]` for a write on top of unread data too.
    want_write: AtomicU32,
}

struct Obj {
    sec: Handle,
    mtx: Handle,
    ev: [Handle; 2],
    view: OnceLock<usize>,
}

/// What the ends of one pipe share within a process.
struct Core {
    name: String,
    /// The volume a FIFO is on; None = it belongs to this container.
    vol: Option<Arc<engine_vfs::sandbox::Attributes>>,
    obj: OnceLock<Obj>,
    st: Mutex<St>,
    /// `deaths()` and the time (ms) when the names were last looked up.
    seen: [AtomicU64; 2],
}

#[derive(Default)]
struct St {
    open: [bool; 2],
    token: [Option<Handle>; 2],
}

/// One open file description: a reading end, a writing one, or both (a FIFO with O_RDWR).
pub struct Pipe {
    core: Arc<Core>,
    side: [bool; 2],
    /// A FIFO opened with O_NONBLOCK before any writer: how many writers it had had. It does
    /// not hang up until one came.
    early: Option<u32>,
}

type R<T> = Result<T, i32>;

struct Lock<'a>(&'a Obj);
impl Drop for Lock<'_> {
    fn drop(&mut self) {
        // SAFETY: releases the mutex that `lock` acquired on this thread.
        unsafe { ReleaseMutex(self.0.mtx.0) };
    }
}

fn set(e: &Handle) {
    // SAFETY: our own event handle.
    unsafe { SetEvent(e.0) };
}

/// Copies between the ring and a buffer that may be guest memory.
fn copy(dst: *mut u8, src: *const u8, n: usize) -> R<()> {
    // SAFETY: one side lies in our view, the other in the caller's buffer, which may be
    // guest memory that another thread unmaps: the copy then fails.
    unsafe { copy_guest(dst, src, n) }
        .then_some(())
        .ok_or(EFAULT)
}

impl Obj {
    fn hdr(&self) -> R<&Hdr> {
        let v = *self.view.get_or_init(|| {
            // SAFETY: maps the whole section; unmapped in `drop`.
            let v = unsafe { MapViewOfFile(self.sec.0, FILE_MAP_ALL_ACCESS, 0, 0, DATA + MAX_CAP) };
            v.Value as usize
        });
        if v == 0 {
            return Err(ENOMEM);
        }
        // SAFETY: the view lives as long as `self` and starts with a Hdr, all atomics.
        Ok(unsafe { &*(v as *const Hdr) })
    }

    fn commit(&self, len: usize) -> R<()> {
        let v = self.hdr()? as *const Hdr;
        // SAFETY: commits pages of our own view (again is fine).
        let p = unsafe { VirtualAlloc(v.cast(), len, MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() { Err(ENOMEM) } else { Ok(()) }
    }

    fn lock(&self) -> Lock<'_> {
        // SAFETY: our own handle. An abandoned mutex is fine too: the counters are changed
        // last, one by one.
        unsafe { WaitForSingleObject(self.mtx.0, INFINITE) };
        Lock(self)
    }

    fn reset(&self, side: usize) {
        // SAFETY: our own event handle.
        unsafe { ResetEvent(self.ev[side].0) };
    }

    /// The two pieces of the ring that hold `n` bytes from `at` on.
    fn pieces(&self, at: usize, n: usize, cap: usize) -> [(*mut u8, usize); 2] {
        let base = self.view.get().map_or(0, |v| v + DATA);
        let at = at % cap;
        let first = n.min(cap - at);
        [((base + at) as _, first), (base as _, n - first)]
    }
}

impl Drop for Obj {
    fn drop(&mut self) {
        if let Some(&v) = self.view.get() {
            // SAFETY: our own view; nobody uses it any more.
            unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: v as _ }) };
        }
    }
}

impl Core {
    fn new(
        name: String,
        vol: Option<Arc<engine_vfs::sandbox::Attributes>>,
        open: [bool; 2],
    ) -> Core {
        let token = Default::default();
        Core {
            name,
            vol,
            obj: OnceLock::new(),
            st: Mutex::new(St { open, token }),
            seen: [u64::MAX.into(), 0.into()],
        }
    }

    fn wide(&self, what: &str) -> Vec<u16> {
        engine_vfs::sandbox::wide(format!("Local\\winlinux-pipe{what}-{}", self.name))
    }

    fn attrs(&self) -> *const SECURITY_ATTRIBUTES {
        let vol = self.vol.as_ref();
        vol.map_or_else(engine_vfs::sandbox::private, |v| v.as_ptr())
    }

    /// The event whose existence says that there is a reader (writer).
    fn token(&self, side: usize) -> R<Handle> {
        let n = self.wide(["-r", "-w"][side]);
        // SAFETY: NUL-terminated name, static or owned attributes.
        let h = unsafe { CreateEventW(self.attrs(), 1, 0, n.as_ptr()) };
        if h.is_null() {
            Err(ENOMEM)
        } else {
            Ok(Handle(h))
        }
    }

    /// Only under the lock: the handle opened here must not deceive another look.
    fn exists(&self, side: usize) -> bool {
        let n = self.wide(["-r", "-w"][side]);
        // SAFETY: open and close of a named event.
        unsafe {
            let h = OpenEventW(EVENT_MODIFY_STATE, 0, n.as_ptr());
            if h.is_null() {
                // a pipe that another container sent us: there, but not for us
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            CloseHandle(h);
        }
        true
    }

    /// The kernel objects, created on first use.
    fn obj(&self) -> R<&Obj> {
        if let Some(o) = self.obj.get() {
            return Ok(o);
        }
        let mut st = self.st.lock().unwrap();
        if self.obj.get().is_none() {
            let sa = self.attrs();
            let ev = |what| self.wide(what);
            let own = |h: HANDLE| {
                if h.is_null() {
                    Err(ENOMEM)
                } else {
                    Ok(Handle(h))
                }
            };
            // SAFETY: plain creation of (or access to) named objects. The section is only
            // reserved; `commit` adds the pages.
            let o = unsafe {
                Obj {
                    mtx: own(CreateMutexW(sa, 0, ev("-m").as_ptr()))?,
                    ev: [
                        own(CreateEventW(sa, 1, 0, ev("-d").as_ptr()))?,
                        own(CreateEventW(sa, 1, 0, ev("-s").as_ptr()))?,
                    ],
                    sec: own(CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        sa,
                        PAGE_READWRITE | SEC_RESERVE,
                        0,
                        (DATA + MAX_CAP) as u32,
                        ev("").as_ptr(),
                    ))?,
                    view: OnceLock::new(),
                }
            };
            {
                let _g = o.lock();
                o.commit(DATA)?;
                let h = o.hdr()?;
                if h.cap.load(SeqCst) == 0 {
                    o.commit(DATA + DEFAULT_CAP)?;
                    h.cap.store(DEFAULT_CAP as u32, SeqCst);
                }
                for s in [RD, WR] {
                    if st.open[s] {
                        st.token[s] = Some(self.token(s)?);
                    } else if !self.exists(s) {
                        h.gone[s].store(1, SeqCst);
                    }
                }
            }
            let _ = self.obj.set(o);
        }
        drop(st);
        self.obj.get().ok_or(ENOMEM)
    }

    /// No reader (writer) is left. Call it under the lock.
    fn gone(&self, h: &Hdr, side: usize) -> bool {
        if h.gone[side].load(SeqCst) != 0 {
            return true;
        }
        if self.st.lock().unwrap().open[side] {
            return false;
        }
        let (deaths, now) = (
            shared::deaths() as u64,
            crate::timer::mono().as_millis() as u64,
        );
        let last = self.seen[1].load(SeqCst);
        if self.seen[0].load(SeqCst) == deaths && now < last + LOOK.as_millis() as u64 {
            return false;
        }
        let gone = !self.exists(side);
        h.gone[side].store(gone as u32, SeqCst);
        self.seen[0].store(deaths, SeqCst);
        self.seen[1].store(now, SeqCst);
        gone
    }

    fn close(&self, side: usize) {
        let mut st = self.st.lock().unwrap();
        st.open[side] = false;
        let token = st.token[side].take();
        drop(st);
        let (Some(t), Some(o)) = (token, self.obj.get()) else {
            return;
        };
        drop(t);
        let g = o.lock();
        if !self.exists(side) {
            if let Ok(h) = o.hdr() {
                h.gone[side].store(1, SeqCst);
            }
            drop(g);
            set(&o.ev[1 - side]);
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.close();
    }
}

/// pipe(2): the reading and the writing end.
pub fn pipe() -> [Pipe; 2] {
    let mut id = [0; 8];
    crate::vfs::getrandom(&mut id);
    // the number is also the inode's
    let name = (u64::from_le_bytes(id) >> 16).to_string();
    let core = Arc::new(Core::new(name, None, [true; 2]));
    [[true, false], [false, true]].map(|side| Pipe {
        core: core.clone(),
        side,
        early: None,
    })
}

/// open(2) of FIFO `ino`, which is on the volume in directory `vol` or in container `host`.
pub fn open(host: &[u8], vol: Option<&Path>, ino: u64, side: [bool; 2], nb: bool) -> R<Pipe> {
    let (id, vol) = match vol {
        Some(d) => {
            let (id, a) = engine_vfs::sandbox::of_volume(d).map_err(|_| EIO)?;
            (id, Some(Arc::new(a)))
        }
        None => (String::from_utf8_lossy(host).into_owned(), None),
    };
    let core = Core::new(format!("{id}-{ino:x}"), vol, [false; 2]);
    let mut p = Pipe {
        core: Arc::new(core),
        side: [false; 2], // nothing to close if this fails
        early: None,
    };
    let core = p.core.clone();
    let (o, h) = (core.obj()?, core.obj()?.hdr()?);
    let had;
    {
        let _g = o.lock();
        if nb && side == [false, true] && core.gone(h, RD) {
            return Err(ENXIO);
        }
        for s in [RD, WR].into_iter().filter(|&s| side[s]) {
            let t = core.token(s)?;
            let mut st = core.st.lock().unwrap();
            (st.token[s], st.open[s]) = (Some(t), true);
            p.side[s] = true;
            h.gone[s].store(0, SeqCst);
            h.opens[s].fetch_add(1, SeqCst);
            // who waits in its open(), or for this end to come back
            set(&o.ev[1 - s]);
        }
        let peer = if side[RD] { WR } else { RD };
        if side == [true; 2] || !core.gone(h, peer) {
            return Ok(p);
        }
        had = (peer, h.opens[peer].load(SeqCst));
    }
    if nb {
        p.early = Some(had.1);
        return Ok(p);
    }
    let mine = 1 - had.0;
    loop {
        let death = shared::death_event();
        {
            let _g = o.lock();
            if h.opens[had.0].load(SeqCst) != had.1 {
                return Ok(p);
            }
            o.reset(mine);
        }
        nap(&o.ev[mine], death)?;
    }
}

/// Sleeps until `ev` is set, a process ended (`death`) or it is time to look again.
fn nap(ev: &Handle, death: Option<HANDLE>) -> R<()> {
    if crate::signal::interrupted() {
        return Err(EINTR);
    }
    let hs = [Some(ev.0), death].map(|h| h.unwrap_or(std::ptr::null_mut()));
    crate::waiter::sleep_or_look(
        &hs[..1 + death.is_some() as usize],
        None,
        Some(Instant::now() + LOOK),
    );
    Ok(())
}

impl Pipe {
    fn close(&self) {
        for s in [RD, WR] {
            if self.side[s] {
                self.core.close(s);
            }
        }
    }

    /// Number and name in /proc; None for a FIFO.
    pub fn id(&self) -> Option<u64> {
        self.core.name.parse().ok()
    }

    pub fn same(&self, o: &Pipe) -> bool {
        self.core.name == o.core.name
    }

    pub fn read(&self, buf: &mut [u8], nb: bool) -> R<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let o = self.core.obj()?;
        let h = o.hdr()?;
        loop {
            let death = (!nb).then(shared::death_event).flatten();
            {
                let g = o.lock();
                let (cap, len) = (h.cap.load(SeqCst) as usize, h.len.load(SeqCst) as usize);
                if len > 0 {
                    let (n, at) = (len.min(buf.len()), h.start.load(SeqCst) as usize);
                    let mut to = buf.as_mut_ptr();
                    for (p, k) in o.pieces(at, n, cap) {
                        copy(to, p, k)?;
                        to = to.wrapping_add(k);
                    }
                    h.start.store(((at + n) % cap) as u32, SeqCst);
                    h.len.store((len - n) as u32, SeqCst);
                    drop(g);
                    let full = |len| cap - len < PIPE_BUF;
                    if full(len) && !full(len - n) {
                        h.rooms.fetch_add(1, SeqCst);
                        set(&o.ev[WR]);
                    }
                    return Ok(n);
                }
                if self.core.gone(h, WR) {
                    return Ok(0);
                }
                if nb {
                    return Err(EAGAIN);
                }
                o.reset(RD);
            }
            nap(&o.ev[RD], death)?;
        }
    }

    pub fn write(&self, buf: &[u8], nb: bool) -> R<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let o = self.core.obj()?;
        let h = o.hdr()?;
        let mut done = 0;
        let some = |done: usize, e: i32| if done > 0 { Ok(done) } else { Err(e) };
        loop {
            let death = (!nb).then(shared::death_event).flatten();
            {
                let g = o.lock();
                if self.core.gone(h, RD) {
                    if done > 0 {
                        crate::signal::raise_thread(13); // as with the EPIPE of the next write
                    }
                    return some(done, EPIPE);
                }
                let (cap, len) = (h.cap.load(SeqCst) as usize, h.len.load(SeqCst) as usize);
                let left = &buf[done..];
                let n = left.len().min(cap - len);
                if n >= left.len().min(PIPE_BUF) {
                    let at = h.start.load(SeqCst) as usize + len;
                    let mut from = left.as_ptr();
                    for (p, k) in o.pieces(at, n, cap) {
                        copy(p, from, k).or_else(|e| some(done, e).map(drop))?;
                        from = from.wrapping_add(k);
                    }
                    h.len.store((len + n) as u32, SeqCst);
                    h.writes.fetch_add(1, SeqCst);
                    let asked = h.want_write.swap(0, SeqCst) != 0;
                    drop(g);
                    if len == 0 || asked {
                        set(&o.ev[RD]);
                    }
                    done += n;
                    if done == buf.len() {
                        return Ok(done);
                    }
                    continue;
                }
                if nb {
                    return some(done, EAGAIN);
                }
                o.reset(WR);
            }
            if let Err(e) = nap(&o.ev[WR], death) {
                return some(done, e);
            }
        }
    }

    /// Copies what a read would return and leaves it there (tee); None = nothing yet.
    pub fn peek(&self, buf: &mut [u8]) -> R<Option<usize>> {
        let o = self.core.obj()?;
        let h = o.hdr()?;
        let _g = o.lock();
        let n = buf.len().min(h.len.load(SeqCst) as usize);
        if n == 0 && !self.core.gone(h, WR) {
            return Ok(None);
        }
        let cap = h.cap.load(SeqCst) as usize;
        let mut to = buf.as_mut_ptr();
        for (p, k) in o.pieces(h.start.load(SeqCst) as usize, n, cap) {
            copy(to, p, k)?;
            to = to.wrapping_add(k);
        }
        Ok(Some(n))
    }

    /// [writes, reads that made room]
    pub fn edges(&self) -> [u32; 2] {
        let h = self.core.obj.get().and_then(|o| o.hdr().ok());
        h.map_or([0; 2], |h| [h.writes.load(SeqCst), h.rooms.load(SeqCst)])
    }

    /// Wake up on a write after the `seen`th one, although unread data is there.
    /// shortcut: a level-triggered waiter that is about to sleep can lose the event to
    /// the reset; it looks again after `LOOK`.
    pub fn arm_writes(&self, seen: u32, wait: &mut WaitSet) {
        let h = self.core.obj().and_then(|o| Ok((o, o.hdr()?)));
        let Ok((o, h)) = h else { return };
        let _g = o.lock();
        if h.writes.load(SeqCst) != seen {
            return wait.within(Duration::ZERO);
        }
        h.want_write.store(1, SeqCst);
        o.reset(RD);
        wait.object(self.core.clone(), o.ev[RD].0);
    }

    /// Bytes in the pipe.
    pub fn len(&self) -> usize {
        let h = self.core.obj.get().and_then(|o| o.hdr().ok());
        h.map_or(0, |h| h.len.load(SeqCst) as usize)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        let h = self.core.obj.get().and_then(|o| o.hdr().ok());
        h.map_or(DEFAULT_CAP, |h| h.cap.load(SeqCst) as usize)
    }

    /// F_SETPIPE_SZ. `any`: the caller may exceed fs.pipe-max-size.
    /// shortcut: 1 MiB is the limit for root too, until a program needs more.
    pub fn resize(&self, size: u32, any: bool) -> R<usize> {
        if size > 1 << 31 {
            return Err(EINVAL);
        }
        let new = (size as usize).max(PIPE_BUF).next_power_of_two();
        if new > MAX_CAP {
            return Err(if any { ENOMEM } else { EPERM });
        }
        let o = self.core.obj()?;
        let h = o.hdr()?;
        let _g = o.lock();
        let (cap, len) = (h.cap.load(SeqCst) as usize, h.len.load(SeqCst) as usize);
        if new < len {
            return Err(EBUSY);
        }
        o.commit(DATA + new)?;
        let mut old = Vec::with_capacity(len);
        for (p, k) in o.pieces(h.start.load(SeqCst) as usize, len, cap) {
            // SAFETY: inside our view, which only changes under the lock.
            old.extend_from_slice(unsafe { std::slice::from_raw_parts(p, k) });
        }
        // empty while the bytes move: who dies here loses them, but the ring stays sound
        h.len.store(0, SeqCst);
        h.start.store(0, SeqCst);
        h.cap.store(new as u32, SeqCst);
        copy(o.pieces(0, len, new)[0].0, old.as_ptr(), len)?;
        h.len.store(len as u32, SeqCst);
        set(&o.ev[WR]);
        Ok(new)
    }

    /// poll(2): EPOLLIN 1, EPOLLOUT 4, EPOLLERR 8, EPOLLHUP 0x10.
    pub fn poll(&self, events: u32) -> u32 {
        let Ok(o) = self.core.obj() else { return 8 };
        let Ok(h) = o.hdr() else { return 8 };
        let _g = o.lock();
        self.state(h) & (events | 0x18)
    }

    fn state(&self, h: &Hdr) -> u32 {
        let (cap, len) = (h.cap.load(SeqCst), h.len.load(SeqCst));
        let mut r = 0;
        if self.side[RD] {
            r |= (len > 0) as u32;
            let came = self.early != Some(h.opens[WR].load(SeqCst));
            r |= ((came && self.core.gone(h, WR)) as u32) << 4;
        }
        if self.side[WR] {
            r |= ((cap - len >= PIPE_BUF as u32) as u32) << 2;
            r |= (self.core.gone(h, RD) as u32) << 3;
        }
        r
    }

    /// Wake up when one of `want` comes up, which was not there a moment ago.
    pub fn arm(&self, want: u32, wait: &mut WaitSet) {
        let h = self.core.obj().and_then(|o| Ok((o, o.hdr()?)));
        let Ok((o, h)) = h else { return };
        let death = shared::death_event();
        let _g = o.lock();
        // who waits for room also learns that the reader is gone
        if self.state(h) & (want | (want & 4) << 1) != 0 {
            return wait.within(Duration::ZERO);
        }
        for (s, bit) in [(RD, 1), (WR, 4)] {
            if self.side[s] && want & bit != 0 {
                o.reset(s);
                wait.object(self.core.clone(), o.ev[s].0);
            }
        }
        let only_end = want & 5 == 0;
        // shortcut: a wait for nothing but the other end's close looks every 200 ms; until a
        // program shows it (the events also say "data" and "room", which would not let it sleep).
        wait.within(if only_end { LOOK * 2 / 5 } else { LOOK });
        if let Some(d) = death {
            wait.deaths(d);
        }
    }

    /// For another process; `put` duplicates a handle there (0 = failed).
    pub fn encode(&self, put: &dyn Fn(u64) -> u64) -> Vec<u8> {
        let mut v = [0u64; 8];
        v[0] = self.side[RD] as u64 | (self.side[WR] as u64) << 1;
        v[1] = self.early.map_or(u64::MAX, u64::from);
        if let Ok(o) = self.core.obj() {
            for (i, h) in [&o.sec, &o.mtx, &o.ev[0], &o.ev[1]].into_iter().enumerate() {
                v[2 + i] = put(h.raw());
            }
            let st = self.core.st.lock().unwrap();
            for s in [RD, WR] {
                if let (true, Some(t)) = (self.side[s], &st.token[s]) {
                    v[6 + s] = put(t.raw());
                }
            }
        }
        let mut b: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
        b.extend(self.core.name.as_bytes());
        b
    }

    pub fn decode(b: &[u8], get: &dyn Fn(u64) -> u64) -> Option<Pipe> {
        let word = |i: usize| {
            Some(u64::from_le_bytes(
                b.get(i * 8..i * 8 + 8)?.try_into().ok()?,
            ))
        };
        let name = String::from_utf8(b.get(64..)?.to_vec()).ok()?;
        let side = [word(0)? & 1 != 0, word(0)? & 2 != 0];
        let mut hs = Vec::new();
        for i in 2..8 {
            let h = word(i)?;
            let h = if h == 0 { 0 } else { get(h) };
            hs.push((h != 0).then(|| Handle(h as _)));
        }
        let token = [hs.remove(4), hs.remove(4)];
        let mut hs = hs.into_iter().flatten();
        let obj = Obj {
            sec: hs.next()?,
            mtx: hs.next()?,
            ev: [hs.next()?, hs.next()?],
            view: OnceLock::new(),
        };
        if [RD, WR].iter().any(|&s| side[s] && token[s].is_none()) {
            return None;
        }
        // its names are not needed for creating anything here, only for `exists`
        let mut core = Core::new(name, None, side);
        core.st.get_mut().unwrap().token = token;
        let _ = core.obj.set(obj);
        let early = u32::try_from(word(1)?).ok();
        Some(Pipe {
            core: Arc::new(core),
            side,
            early,
        })
    }
}

/// pipe (22), pipe2 (293)
pub(crate) fn sys_pipe(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let flags = if nr == 293 { a[1] as u32 } else { 0 };
    if flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT) != 0 {
        return Err(EINVAL);
    }
    slice_mut(m, a[0], 8)?; // EFAULT before there are fds
    let [r, w] = crate::ring::pipe();
    let fl = flags & O_NONBLOCK;
    let cloexec = flags & O_CLOEXEC != 0;
    let (fr, fw) = {
        let mut t = p.fds.lock().unwrap();
        let fr = t.insert(OpenFile::new(FileKind::Pipe(r), O_RDONLY | fl), cloexec)?;
        let fw = t
            .insert(OpenFile::new(FileKind::Pipe(w), O_WRONLY | fl), cloexec)
            .inspect_err(|_| _ = t.close(fr))?;
        (fr, fw)
    };
    write_val(m, a[0], &[fr, fw])?;
    ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_wraps_resizes_and_hangs_up() {
        let [r, w] = pipe();
        let mut b = vec![0u8; 100_000];
        assert_eq!(r.read(&mut b, true), Err(EAGAIN));
        assert_eq!(w.write(&[1; 65000], true), Ok(65000));
        assert_eq!(w.write(&[2; 1000], true), Err(EAGAIN)); // <= PIPE_BUF: atomic
        assert_eq!((w.poll(4), r.poll(1)), (0, 1));
        assert_eq!(r.read(&mut b[..64000], true), Ok(64000));
        assert_eq!(w.write(&[3; 100_000], true), Ok(64536)); // wraps
        assert_eq!(w.resize(4096, false), Err(EBUSY));
        assert_eq!(w.resize(65537, false), Ok(131072));
        assert_eq!((r.len(), r.capacity()), (65536, 131072));
        assert_eq!(r.read(&mut b, true), Ok(65536));
        assert!(b[..1000].iter().all(|&x| x == 1) && b[1000..65536].iter().all(|&x| x == 3));
        assert_eq!(w.resize(0, false), Ok(4096));
        assert_eq!(w.write(&[4; 5000], true), Ok(4096));
        drop(w);
        assert_eq!(r.poll(1), 0x11);
        assert_eq!(r.read(&mut b, false), Ok(4096));
        assert_eq!(r.read(&mut b, false), Ok(0));
        let [r, w] = pipe();
        drop(r);
        assert_eq!((w.write(b"x", false), w.poll(4)), (Err(EPIPE), 0xc));
    }
}
