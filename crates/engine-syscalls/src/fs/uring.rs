//! io_uring (card P3): what iggy and TigerBeetle use. An entry is carried out in io_uring_enter
//! by the engine's own system call of the same name, without waiting; what is not ready waits in
//! one helper thread per ring, which has an epoll instance of its own for it. The rings are a
//! section, which the guest maps by the descriptor and we have a view of. Whatever is not here
//! (SQPOLL, registered files and buffers, links, multishot but POLL_ADD) is EINVAL.
//! shortcuts: file operations end before io_uring_enter returns; MSG_WAITALL gives what is
//! there; no SIGPIPE; after a fork both sides may use the rings, but not at the same time, and
//! neither wakes the other; execve does not cancel (the descriptor is close-on-exec).
use crate::events::{EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLOUT, Epoll, readiness};
use crate::guest::{copy, read_val, write, write_val};
use crate::sys::{ok, restore_mask, swap_mask};
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::{WaitSet, Waiters};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::O_RDWR;
use engine_cpu::ThreadCtx;
use engine_cpu::mem::{At, page_up};
use engine_cpu::section::{Object, new_id};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Memory::*;

const NOP: u8 = 0;
const READV: u8 = 1;
const WRITEV: u8 = 2;
const FSYNC: u8 = 3;
const POLL_ADD: u8 = 6;
const SENDMSG: u8 = 9;
const RECVMSG: u8 = 10;
const TIMEOUT: u8 = 11;
const ACCEPT: u8 = 13;
const CANCEL: u8 = 14;
const CONNECT: u8 = 16;
const OPENAT: u8 = 18;
const CLOSE: u8 = 19;
const STATX: u8 = 21;
const READ: u8 = 22;
const WRITE: u8 = 23;
const SEND: u8 = 26;
const RECV: u8 = 27;
const RENAMEAT: u8 = 35;
const UNLINKAT: u8 = 36;
const MKDIRAT: u8 = 37;
const LINKAT: u8 = 39;
/// The operations that Linux 6.6 knows.
const LAST: u8 = 49;

// setup flags
const CQSIZE: u32 = 8;
const CLAMP: u32 = 0x10;
const SUBMIT_ALL: u32 = 0x80;
const COOP: u32 = 0x100;
const TASKRUN_FLAG: u32 = 0x200;
const SINGLE_ISSUER: u32 = 0x1000;
const DEFER: u32 = 0x2000;
const NO_SQARRAY: u32 = 0x10000;
const KNOWN: u32 =
    CQSIZE | CLAMP | SUBMIT_ALL | COOP | TASKRUN_FLAG | SINGLE_ISSUER | DEFER | NO_SQARRAY;
/// SINGLE_MMAP, NODROP, SUBMIT_STABLE, RW_CUR_POS, CUR_PERSONALITY, FAST_POLL, POLL_32BITS, EXT_ARG
const FEATURES: u32 = 0x17f;

const MORE: u32 = 2; // IORING_CQE_F_MORE
const MSG_DONTWAIT: u32 = 0x40;

// where things are in the section, as in Linux's struct io_rings
const SQ_HEAD: u32 = 0;
const SQ_TAIL: u32 = 64;
const CQ_HEAD: u32 = 128;
const CQ_TAIL: u32 = 192;
const SQ_MASK: u32 = 256;
const CQ_MASK: u32 = 260;
const SQ_ENTRIES: u32 = 264;
const CQ_ENTRIES: u32 = 268;
const SQ_DROPPED: u32 = 272;
const SQ_FLAGS: u32 = 276;
const CQ_FLAGS: u32 = 280;
const CQ_OVERFLOW: u32 = 284;
const CQES: u32 = 320;
/// In SQ_FLAGS: completions are kept back for want of room.
const KEPT: u32 = 2;

/// struct io_uring_sqe
#[repr(C)]
#[derive(Clone, Copy)]
struct Sqe {
    op: u8,
    flags: u8,
    prio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    op_flags: u32,
    data: u64,
    /// buf_index, personality, file_index
    extra: u64,
    rest: [u64; 2],
}

/// What waits for its file to become ready.
struct Request {
    e: Sqe,
    file: Arc<OpenFile>,
}

struct Timeout {
    data: u64,
    at: Option<Instant>,
    /// Ends after so many completions; 0 = only by the time.
    left: u64,
}

#[derive(Default)]
struct State {
    pending: BTreeMap<i32, Request>,
    last: i32,
    timeouts: Vec<Timeout>,
    /// Completions without room in the ring.
    kept: VecDeque<[u64; 2]>,
    helper: bool,
}

struct Ring {
    mem: Arc<Object>,
    /// Our view of `mem`.
    view: usize,
    sq: u32,
    cq: u32,
    flags: u32,
    /// The thread that made it.
    owner: u32,
    /// Held while entries are taken from the queue.
    submit: Mutex<()>,
    st: Mutex<State>,
    /// Woken by each completion.
    waiters: Arc<Waiters>,
    /// The files of `State::pending`, by the same numbers.
    poll: Epoll,
    dead: AtomicBool,
}

/// The ring of a descriptor. The last close cancels what is under way.
pub struct Uring(Arc<Ring>);

/// The descriptor that stands for the file of the request being carried out: the program may
/// have closed or reused its own number since.
pub const HELD: i32 = i32::MIN;

thread_local! {
    static FILE: RefCell<Option<Arc<OpenFile>>> = const { RefCell::new(None) };
    static AT_ONCE: Cell<bool> = const { Cell::new(false) };
}

/// The file behind `HELD`.
pub fn held() -> Option<Arc<OpenFile>> {
    FILE.with_borrow(|f| f.clone())
}

/// This thread carries out a request, and must not wait for its file.
pub fn at_once() -> bool {
    AT_ONCE.get()
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: our own view, which nobody uses any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as _,
            })
        };
    }
}

impl Drop for Uring {
    fn drop(&mut self) {
        self.0.dead.store(true, SeqCst);
        self.0.poll.wake.set();
        // The program may free the buffers now: a request that the helper is carrying out ends
        // first. Not for ever, as this thread may hold the table of descriptors, and an accept
        // there wants it.
        for _ in 0..100 {
            if let Ok(mut st) = self.0.st.try_lock() {
                let old = std::mem::take(&mut st.pending);
                st.timeouts.clear();
                drop(st);
                drop(old);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Uring {
    pub fn readable(&self) -> bool {
        self.0.ready() > 0
    }
    /// Changes with each completion.
    pub fn tail(&self) -> u32 {
        self.0.at(CQ_TAIL).load(SeqCst)
    }

    pub fn map(&self, p: &Process, at: At, len: u64, prot: u32, off: u64) -> R<u64> {
        let (_, sqes, size) = layout(self.0.sq, self.0.cq);
        let (from, room) = match off {
            0 | 0x800_0000 => (0, sqes),
            0x1000_0000 => (sqes, size - sqes),
            _ => return Err(ENOMEM),
        };
        if page_up(len) > room {
            return Err(EINVAL);
        }
        let name = "anon_inode:[io_uring]";
        p.mem.map_shared(at, len, prot, &self.0.mem, from, name)
    }

    /// For a forked child: the numbers, and last the section's handle.
    pub fn snapshot(&self) -> [u64; 5] {
        let r = &self.0;
        let n = [r.sq, r.cq, r.flags, r.owner].map(|n| n as u64);
        [n[0], n[1], n[2], n[3], r.mem.handle as u64]
    }
    pub fn restore(s: [u64; 5]) -> R<Arc<OpenFile>> {
        let n = |i: usize| s[i] as u32;
        file(Ring::new(s[4] as usize, n(0), n(1), n(2), n(3))?)
    }
}

/// Where the array of indices, the entries and the end are. The entries are mapped by
/// themselves: a multiple of 64 KiB is a place in a section that every view may start at.
fn layout(sq: u32, cq: u32) -> (u64, u64, u64) {
    let array = CQES as u64 + cq as u64 * 16;
    let sqes = (array + sq as u64 * 4).next_multiple_of(0x1_0000);
    (array, sqes, sqes + page_up(sq as u64 * 64))
}

fn file(r: Ring) -> R<Arc<OpenFile>> {
    let waiters = r.waiters.clone();
    let mut f = OpenFile::new(FileKind::Uring(Uring(Arc::new(r))), O_RDWR);
    Arc::get_mut(&mut f).ok_or(EINVAL)?.waiters = waiters; // poll() of the descriptor
    Ok(f)
}

impl Ring {
    /// `handle`: a section of the size of `layout`, ours from now on.
    fn new(handle: usize, sq: u32, cq: u32, flags: u32, owner: u32) -> R<Ring> {
        let mem = Arc::new(Object {
            handle,
            ino: 0,
            id: new_id(),
            size: layout(sq, cq).2,
            write: true,
            exec: false,
            image: false,
        });
        // SAFETY: a view of a section of ours, at an address that Windows chooses.
        let view = unsafe { MapViewOfFile(handle as _, FILE_MAP_ALL_ACCESS, 0, 0, 0) };
        if view.Value.is_null() {
            return Err(ENOMEM);
        }
        Ok(Ring {
            mem,
            view: view.Value as usize,
            sq,
            cq,
            flags,
            owner,
            submit: Default::default(),
            st: Default::default(),
            waiters: Default::default(),
            poll: Default::default(),
            dead: Default::default(),
        })
    }

    fn at(&self, off: u32) -> &AtomicU32 {
        // SAFETY: a word inside our view, which lives as long as `self`.
        unsafe { &*((self.view + off as usize) as *const AtomicU32) }
    }

    /// Completions that the program has not taken. Both ends are the program's to change.
    fn ready(&self) -> u32 {
        let (tail, head) = (self.at(CQ_TAIL).load(SeqCst), self.at(CQ_HEAD).load(SeqCst));
        tail.wrapping_sub(head).min(self.cq)
    }

    fn put(&self, c: [u64; 2]) -> bool {
        if self.ready() >= self.cq {
            return false;
        }
        let tail = self.at(CQ_TAIL).load(Relaxed);
        let at = self.view + CQES as usize + (tail & (self.cq - 1)) as usize * 16;
        // SAFETY: a slot inside our view (the index is masked), aligned to 16.
        unsafe { (at as *mut [u64; 2]).write_volatile(c) };
        self.at(CQ_TAIL).store(tail.wrapping_add(1), SeqCst);
        true
    }

    /// A completion, and those of the timeouts that waited for it.
    fn post(&self, st: &mut State, data: u64, res: i32, flags: u32) {
        self.post_one(st, data, res, flags);
        let counted = |t: &mut Timeout| {
            t.left = t.left.saturating_sub(1);
            t.left == 0
        };
        for t in st
            .timeouts
            .extract_if(.., |t| t.left > 0 && counted(t))
            .collect::<Vec<_>>()
        {
            self.post_one(st, t.data, 0, 0);
        }
        self.waiters.notify();
    }

    fn post_one(&self, st: &mut State, data: u64, res: i32, flags: u32) {
        let c = [data, res as u32 as u64 | (flags as u64) << 32];
        if !st.kept.is_empty() || !self.put(c) {
            st.kept.push_back(c);
            self.at(SQ_FLAGS).fetch_or(KEPT, SeqCst);
        }
    }

    /// Puts what was kept back into the ring, as far as there is room now.
    fn flush(&self) {
        let mut st = self.st.lock().unwrap();
        while let Some(&c) = st.kept.front()
            && self.put(c)
        {
            st.kept.pop_front();
            if st.kept.is_empty() {
                self.at(SQ_FLAGS).fetch_and(!KEPT, SeqCst);
            }
        }
    }

    /// The next entry, None = there is no valid one.
    fn take(&self) -> Option<Sqe> {
        let head = self.at(SQ_HEAD).load(Relaxed);
        let (array, sqes, _) = layout(self.sq, self.cq);
        let mut i = head & (self.sq - 1);
        if self.flags & NO_SQARRAY == 0 {
            i = self.at(array as u32 + i * 4).load(Relaxed);
        }
        self.at(SQ_HEAD).store(head.wrapping_add(1), Release);
        if i >= self.sq {
            self.at(SQ_DROPPED).fetch_add(1, Relaxed);
            return None;
        }
        let at = self.view + sqes as usize + i as usize * 64;
        // SAFETY: an entry inside our view (`i` was checked), plain numbers.
        Some(unsafe { (at as *const Sqe).read_volatile() })
    }

    /// Carries out up to `n` entries; how many were taken. As on Linux a bad one ends the batch
    /// (it is counted, and has a completion) unless the ring has SUBMIT_ALL.
    fn submit(self: &Arc<Self>, p: &Arc<Process>, ctx: &mut ThreadCtx, n: u32) -> u32 {
        let _one = self.submit.lock().unwrap();
        let (tail, head) = (
            self.at(SQ_TAIL).load(Acquire),
            self.at(SQ_HEAD).load(Relaxed),
        );
        let n = n.min(tail.wrapping_sub(head)).min(self.sq);
        for i in 0..n {
            let Some(e) = self.take() else { return i };
            let r = self.start(p, ctx, &e);
            if let Some(res) = r.unwrap_or_else(|e| Some(-e)) {
                self.post(&mut self.st.lock().unwrap(), e.data, res, 0);
            }
            if r.is_err() && self.flags & SUBMIT_ALL == 0 {
                return i + 1;
            }
        }
        n
    }

    /// Err = the entry is wrong, Some = its result, None = it waits.
    fn start(self: &Arc<Self>, p: &Arc<Process>, ctx: &mut ThreadCtx, e: &Sqe) -> R<Option<i32>> {
        // IOSQE_ASYNC is only a hint; no FIXED_FILE, DRAIN, LINK, BUFFER_SELECT, CQE_SKIP
        let prio = match e.op {
            READ | WRITE | READV | WRITEV => !0,  // an I/O priority
            SEND | RECV | SENDMSG | RECVMSG => 1, // POLL_FIRST, a hint
            _ => 0,                               // ACCEPT: multishot
        };
        if e.flags & !0x10 != 0 || e.extra != 0 || e.prio & !prio != 0 {
            return Err(EINVAL);
        }
        let (dir, len, how) = (e.fd as i64 as u64, e.len as u64, e.op_flags as u64);
        let newdir = e.len as i32 as i64 as u64;
        let (nr, a) = match e.op {
            NOP => return Ok(Some(0)),
            FSYNC if how <= 1 => (74 + how, [dir, 0, 0, 0, 0, 0]),
            OPENAT => (257, [dir, e.addr, how, len, 0, 0]),
            CLOSE => (3, [dir, 0, 0, 0, 0, 0]),
            STATX => (332, [dir, e.addr, how, len, e.off, 0]),
            MKDIRAT => (258, [dir, e.addr, len, 0, 0, 0]),
            UNLINKAT => (263, [dir, e.addr, how, 0, 0, 0]),
            RENAMEAT => (316, [dir, e.addr, newdir, e.off, how, 0]),
            LINKAT => (265, [dir, e.addr, newdir, e.off, how, 0]),
            TIMEOUT => return self.timeout(p, e).map(|_| None),
            CANCEL if how & !7 == 0 => return Ok(Some(self.cancel(p, e))),
            POLL_ADD if len > 1 => return Err(EINVAL), // only IORING_POLL_ADD_MULTI
            ACCEPT if len != 0 => return Err(EINVAL),
            READ | WRITE | READV | WRITEV | SEND | RECV | SENDMSG | RECVMSG | ACCEPT | CONNECT
            | POLL_ADD => return Ok(self.on_file(p, e)),
            _ => return Err(EINVAL),
        };
        let r = crate::sys::call(p, ctx, nr, a);
        Ok(Some(number(&r)))
    }

    fn on_file(self: &Arc<Self>, p: &Arc<Process>, e: &Sqe) -> Option<i32> {
        let file = match p.fd(e.fd as u32 as u64) {
            // shortcut: a ring that waits for itself would never go away
            Ok(f) if matches!(f.kind, FileKind::Uring(_)) => return Some(-EINVAL),
            Ok(f) if !f.is_path() => f,
            _ => return Some(-EBADF),
        };
        let r = Request { e: *e, file };
        let mut want = r.wants();
        if e.op != POLL_ADD {
            let done = r.attempt(p);
            if done.is_some() {
                return done;
            }
        } else if e.len != 0 {
            want |= EPOLLET; // each time something new comes
        } else if let ready @ 1.. = readiness(&r.file, want) & want {
            return Some(ready as i32);
        }
        let mut st = self.st.lock().unwrap();
        let mut id = st.last;
        while {
            id = id.wrapping_add(1) & i32::MAX;
            st.pending.contains_key(&id)
        } {}
        st.last = id;
        self.poll.insert(id, &r.file, want, id as u64);
        st.pending.insert(id, r);
        self.help(p, &mut st);
        None
    }

    fn timeout(self: &Arc<Self>, p: &Arc<Process>, e: &Sqe) -> R<()> {
        // IORING_TIMEOUT_ABS; shortcut: no other clocks, no multishot
        if e.len != 1 || e.op_flags & !1 != 0 {
            return Err(EINVAL);
        }
        let mut d = duration(p, e.addr)?;
        if e.op_flags & 1 != 0 {
            d = d.saturating_sub(crate::sys::clock_time(p, 1)?);
        }
        let mut st = self.st.lock().unwrap();
        st.timeouts.push(Timeout {
            data: e.data,
            at: Instant::now().checked_add(d),
            left: e.off,
        });
        self.help(p, &mut st);
        self.poll.wake.set(); // the helper may have to wait less long
        Ok(())
    }

    /// Its result: with ALL or ANY the number of what was cancelled.
    fn cancel(&self, p: &Process, e: &Sqe) -> i32 {
        let [all, by_fd, any] = [1, 2, 4].map(|b| e.op_flags & b != 0);
        let file = match by_fd.then(|| p.fd(e.fd as u32 as u64)).transpose() {
            Ok(f) => f,
            Err(e) => return -e,
        };
        let mut st = self.st.lock().unwrap();
        let hit = |r: &Request| match &file {
            _ if any => true,
            Some(f) => Arc::ptr_eq(f, &r.file),
            None => r.e.data == e.addr,
        };
        let most = if all || any { usize::MAX } else { 1 };
        let ids = st.pending.iter().filter(|(_, r)| hit(r)).map(|(&id, _)| id);
        let ids: Vec<i32> = ids.take(most).collect();
        let mut gone: Vec<u64> = ids
            .iter()
            .filter_map(|id| self.remove(&mut st, *id))
            .collect();
        while gone.len() < most
            && file.is_none()
            && let Some(i) = st.timeouts.iter().position(|t| any || t.data == e.addr)
        {
            gone.push(st.timeouts.remove(i).data);
        }
        for &data in &gone {
            self.post(&mut st, data, -ECANCELED, 0);
        }
        match gone.len() {
            n if all || any => n as i32,
            0 => -ENOENT,
            _ => 0,
        }
    }

    fn remove(&self, st: &mut State, id: i32) -> Option<u64> {
        self.poll.interest.lock().unwrap().remove(&id);
        st.pending.remove(&id).map(|r| r.e.data)
    }

    /// Something waits: there must be a thread for it.
    fn help(self: &Arc<Self>, p: &Arc<Process>, st: &mut State) {
        if !std::mem::replace(&mut st.helper, true) {
            let (ring, p) = (self.clone(), Arc::downgrade(p));
            std::thread::spawn(move || ring.serve(p));
        }
    }

    /// The helper thread.
    fn serve(&self, p: Weak<Process>) {
        loop {
            let mut set = WaitSet::default();
            let ready = self.poll.collect(64, Some(&mut set));
            let mut moved = false;
            let Some(p) = p.upgrade() else { return };
            let mut st = self.st.lock().unwrap();
            if self.dead.load(SeqCst) {
                return;
            }
            for &(events, id) in &ready {
                moved |= self.advance(&p, &mut st, id as i32, events);
            }
            let now = Instant::now();
            let late = |t: &mut Timeout| t.at.is_some_and(|t| t <= now);
            for t in st.timeouts.extract_if(.., late).collect::<Vec<_>>() {
                self.post_one(&mut st, t.data, -ETIME, 0);
                self.waiters.notify();
            }
            let next = st.timeouts.iter().filter_map(|t| t.at).min();
            drop(st);
            drop(p);
            if ready.is_empty() {
                set.wait(next);
            } else if !moved {
                std::thread::sleep(Duration::from_millis(1)); // ready for others only
            }
        }
    }

    /// The file of request `id` is ready. False = it goes on waiting.
    fn advance(&self, p: &Arc<Process>, st: &mut State, id: i32, events: u32) -> bool {
        let Some(r) = st.pending.get(&id) else {
            return true; // cancelled meanwhile
        };
        let data = r.e.data;
        if r.e.op == POLL_ADD && r.e.len != 0 {
            self.post(st, data, (events & r.wants()) as i32, MORE);
            return true;
        }
        let res = match r.e.op {
            POLL_ADD => Some((events & r.wants()) as i32),
            _ => r.attempt(p),
        };
        let Some(res) = res else { return false };
        self.remove(st, id);
        self.post(st, data, res, 0);
        true
    }
}

impl Request {
    /// What must come up in the file before it is worth trying.
    fn wants(&self) -> u32 {
        match self.e.op {
            POLL_ADD => self.e.op_flags & 0xffff | EPOLLERR | EPOLLHUP,
            WRITE | WRITEV | SEND | SENDMSG | CONNECT => EPOLLOUT | EPOLLERR | EPOLLHUP,
            _ => EPOLLIN | EPOLLERR | EPOLLHUP,
        }
    }

    /// Its result, None = it would have to wait.
    fn attempt(&self, p: &Arc<Process>) -> Option<i32> {
        let (e, how) = (&self.e, self.e.op_flags as u64);
        let (fd, len) = (HELD as u32 as u64, e.len as u64);
        // a position means nothing to a pipe or socket; -1 is the file's own
        let placed = self.file.seekable() && e.off != u64::MAX;
        let (nr, a) = match e.op {
            READ | WRITE if how & !0xf != 0 => return Some(-EOPNOTSUPP), // no RWF_APPEND
            READ if placed => (17, [fd, e.addr, len, e.off, 0, 0]),
            READ => (0, [fd, e.addr, len, 0, 0, 0]),
            WRITE if placed => (18, [fd, e.addr, len, e.off, 0, 0]),
            WRITE => (1, [fd, e.addr, len, 0, 0, 0]),
            READV | WRITEV => {
                let off = if placed { e.off } else { u64::MAX };
                let nr = if e.op == READV { 327 } else { 328 };
                (nr, [fd, e.addr, len, off, 0, how])
            }
            SEND => (44, [fd, e.addr, len, how, 0, 0]),
            RECV => (45, [fd, e.addr, len, how, 0, 0]),
            SENDMSG => (46, [fd, e.addr, how, 0, 0, 0]),
            RECVMSG => (47, [fd, e.addr, how, 0, 0, 0]),
            ACCEPT => (288, [fd, e.addr, e.off, how, 0, 0]),
            _ => (42, [fd, e.addr, e.off, 0, 0, 0]), // CONNECT
        };
        FILE.set(Some(self.file.clone()));
        AT_ONCE.set(true);
        crate::signal::begin_call(); // no deadline of the operation before
        let r = match nr {
            0 | 1 | 17 | 18 => crate::files::rw(p, nr, a),
            327 | 328 => crate::files::vectored(p, nr, a),
            _ => crate::net::call(p, nr, a),
        };
        crate::sys::edges(p, nr, &a, &r);
        AT_ONCE.set(false);
        FILE.set(None);
        // RWF_DSYNC, RWF_SYNC
        if e.op == WRITE
            && how & 6 != 0
            && r.is_ok()
            && let Err(e) = crate::files::fsync(&self.file, how & 4 == 0)
        {
            return Some(-e);
        }
        let message = matches!(e.op, SEND | RECV | SENDMSG | RECVMSG);
        match r {
            Err(EAGAIN) if !message || e.op_flags & MSG_DONTWAIT == 0 => None,
            Err(EINPROGRESS | EALREADY) if e.op == CONNECT => None,
            r => Some(number(&r)),
        }
    }
}

fn number(r: &R<Flow>) -> i32 {
    match r {
        Ok(Flow::Ret(n)) => *n as i32,
        Ok(_) => 0,
        Err(e) => -e,
    }
}

/// struct __kernel_timespec
fn duration(p: &Process, addr: u64) -> R<Duration> {
    let [s, n]: [i64; 2] = read_val(&p.mem, addr)?;
    if s < 0 || !(0..1_000_000_000).contains(&n) {
        return Err(EINVAL);
    }
    Ok(Duration::new(s as u64, n as u32))
}

fn setup(p: &Process, entries: u32, at: u64) -> R<Flow> {
    // struct io_uring_params: sq_entries, cq_entries, flags, .., features at 5, resv 7 to 9,
    // sq_off at 10, cq_off at 20
    let mut q: [u32; 30] = read_val(&p.mem, at)?;
    let flags = q[2];
    if q[7..10] != [0; 3]
        || flags & !KNOWN != 0
        || flags & TASKRUN_FLAG != 0 && flags & (COOP | DEFER) == 0
        || flags & DEFER != 0 && flags & SINGLE_ISSUER == 0
        || entries == 0
    {
        return Err(EINVAL);
    }
    let size = |n: u32, max: u32| match n {
        0 => Err(EINVAL),
        n if n > max && flags & CLAMP == 0 => Err(EINVAL),
        n => Ok(n.min(max).next_power_of_two()),
    };
    let sq = size(entries, 32768)?;
    let cq = if flags & CQSIZE != 0 {
        size(q[1], 65536)?
    } else {
        sq * 2
    };
    if cq < sq {
        return Err(EINVAL);
    }
    let (array, _, bytes) = layout(sq, cq);
    let handle = crate::shm::anon_section(bytes)?;
    let r = Ring::new(handle, sq, cq, flags, crate::current_tid())?;
    for (at, v) in [
        (SQ_MASK, sq - 1),
        (CQ_MASK, cq - 1),
        (SQ_ENTRIES, sq),
        (CQ_ENTRIES, cq),
    ] {
        r.at(at).store(v, Relaxed);
    }
    let array = if flags & NO_SQARRAY != 0 {
        0
    } else {
        array as u32
    };
    (q[0], q[1], q[5]) = (sq, cq, FEATURES);
    let sq_off = [
        SQ_HEAD, SQ_TAIL, SQ_MASK, SQ_ENTRIES, SQ_FLAGS, SQ_DROPPED, array, 0, 0, 0,
    ];
    let cq_off = [
        CQ_HEAD,
        CQ_TAIL,
        CQ_MASK,
        CQ_ENTRIES,
        CQ_OVERFLOW,
        CQES,
        CQ_FLAGS,
        0,
        0,
        0,
    ];
    q[10..20].copy_from_slice(&sq_off);
    q[20..].copy_from_slice(&cq_off);
    write_val(&p.mem, at, &q)?;
    let f = file(r)?;
    ok(p.fds.lock().unwrap().insert(f, true)?)
}

fn enter(p: &Arc<Process>, ctx: &mut ThreadCtx, a: [u64; 6]) -> R<Flow> {
    const GETEVENTS: u32 = 1;
    const EXT_ARG: u32 = 8;
    let (submit, min, flags) = (a[1] as u32, a[2] as u32, a[3] as u32);
    // SQ_WAKEUP 2 and SQ_WAIT 4 are for SQPOLL
    if flags & !0xf != 0 {
        return Err(EINVAL);
    }
    let f = p.fd(a[0])?;
    let FileKind::Uring(Uring(ring)) = &f.kind else {
        return Err(EOPNOTSUPP);
    };
    let mine = ring.flags & SINGLE_ISSUER == 0 || ring.owner == crate::current_tid();
    if !mine && (submit > 0 || ring.flags & DEFER != 0 && flags & GETEVENTS != 0) {
        return Err(EEXIST);
    }
    let mut n = 0;
    if submit > 0 {
        n = ring.submit(p, ctx, submit);
        crate::signal::begin_call(); // the wait has a deadline of its own
    }
    if n != submit || flags & GETEVENTS == 0 {
        return ok(n);
    }
    let r = (|| {
        let (mut set, mut size, mut limit) = (a[4], a[5], None);
        if flags & EXT_ARG != 0 {
            // struct io_uring_getevents_arg: sigmask, its size, timeout
            if a[5] != 24 {
                return Err(EINVAL);
            }
            let arg: [u64; 3] = read_val(&p.mem, a[4])?;
            (set, size) = (arg[0], arg[1] as u32 as u64);
            limit = (arg[2] != 0).then(|| duration(p, arg[2])).transpose()?;
        }
        let old = swap_mask(p, set, size)?;
        let r = wait(p, ring, min, limit);
        restore_mask(old, &r);
        r
    })();
    if n > 0 { ok(n) } else { r }
}

/// Until there are `min` completions.
fn wait(p: &Process, ring: &Ring, min: u32, limit: Option<Duration>) -> R<Flow> {
    let deadline = crate::signal::deadline(limit);
    let _reg = ring.waiters.join();
    loop {
        ring.flush();
        if ring.ready() >= min.min(ring.cq) {
            return Ok(Flow::Ret(0));
        }
        if p.signal_pending() {
            return Err(EINTR);
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(ETIME);
        }
        crate::waiter::sleep(&[], deadline);
    }
}

/// io_uring_register: only IORING_REGISTER_PROBE.
fn register(p: &Process, a: [u64; 6]) -> R<Flow> {
    let (op, at, nr) = (a[1] as u32, a[2], a[3] as u32);
    if op >= 26 {
        return Err(EINVAL); // unknown to 6.6
    }
    if !matches!(p.fd(a[0])?.kind, FileKind::Uring(_)) {
        return Err(EOPNOTSUPP);
    }
    if op != 8 || nr > 256 {
        return Err(EINVAL);
    }
    // struct io_uring_probe: last_op, ops_len, .., from 16 on 8 bytes for each operation
    let mut b = copy(&p.mem, at, 16 + nr as usize * 8)?;
    if b.iter().any(|&b| b != 0) {
        return Err(EINVAL);
    }
    (b[0], b[1]) = (LAST - 1, nr.min(LAST as u32) as u8);
    for (i, e) in b[16..].chunks_mut(8).take(LAST as usize).enumerate() {
        let known = matches!(
            i as u8,
            NOP | READV
                | WRITEV
                | FSYNC
                | POLL_ADD
                | SENDMSG
                | RECVMSG
                | TIMEOUT
                | ACCEPT
                | CANCEL
                | CONNECT
                | OPENAT
                | CLOSE
                | STATX
                | READ
                | WRITE
                | SEND
                | RECV
                | RENAMEAT
                | UNLINKAT
                | MKDIRAT
                | LINKAT
        );
        (e[0], e[2]) = (i as u8, known as u8); // IO_URING_OP_SUPPORTED
    }
    write(&p.mem, at, &b)?;
    ok(0)
}

/// io_uring_setup 425, io_uring_enter 426, io_uring_register 427.
pub fn call(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> R<Flow> {
    match nr {
        425 => setup(p, a[0] as u32, a[1]),
        426 => enter(p, ctx, a),
        _ => register(p, a),
    }
}
