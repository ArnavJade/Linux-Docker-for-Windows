//! inotify. Every mutation of the container filesystem happens in some winlinux
//! process of the container, so each one publishes event records (watched-inode key,
//! mask, cookie, name) into a named shared-memory ring `Local\winlinux-inotify-<cid>`.
//! An inotify fd keeps its watches (wd -> st_ino key, mask) and a read position in the
//! ring; on read/poll it scans the new records, keeps those matching a watch and
//! queues them as `struct inotify_event`s. Keys are st_ino (stable across copy-up).
//! A directory watch sees its children through records keyed by the parent's inode
//! carrying the child name; self events (ATTRIB, MODIFY, DELETE_SELF ...) are keyed by
//! the object's own inode.
//! shortcuts: mmap accesses and stores, fallocate and host-side
//! changes (bind mounts) generate nothing; DELETE_SELF fires at unlink even while the
//! file is still open; IN_CLOSE_* follows the last close inside one process (a file
//! description shared with a forked child closes once per process, and exit without
//! close sends none); a watch on a path that is renamed keeps following the inode;
//! the event ring holds 2048 records (readers that fall behind get IN_Q_OVERFLOW);
//! readers poll (2 ms) instead of waiting on an event; fork copies the watches and
//! starts the child's queue empty.
use crate::signal::SigInfo;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile, Target};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{AT_FDCWD, O_CLOEXEC, O_NONBLOCK, O_RDONLY};
use engine_vfs::named::CreateFileMappingW;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;

pub const IN_ACCESS: u32 = 0x1;
pub const IN_MODIFY: u32 = 0x2;
pub const IN_ATTRIB: u32 = 0x4;
pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_CLOSE_NOWRITE: u32 = 0x10;
pub const IN_OPEN: u32 = 0x20;
pub const IN_MOVED_FROM: u32 = 0x40;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_DELETE: u32 = 0x200;
pub const IN_DELETE_SELF: u32 = 0x400;
pub const IN_MOVE_SELF: u32 = 0x800;
pub const IN_Q_OVERFLOW: u32 = 0x4000;
pub const IN_IGNORED: u32 = 0x8000;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// In a record only: the name it is about no longer is the file (IN_EXCL_UNLINK).
const UNLINKED: u32 = 0x0080_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
const ALL_EVENTS: u32 = 0xfff;
/// Events that a watch on the object itself also sees (besides its parent's).
const SELF_OK: u32 =
    IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE | IN_OPEN;
const MAX_QUEUED: usize = 16384;

// ---- shared ring ----

const NSLOT: usize = 2048;
const KEYS: usize = 512;
const HDR: usize = 64 + 4 * KEYS;
const SLOT: usize = 288; // seq u64, key u64, mask u32, cookie u32, len u32, pad u32, name[256]
const NAME: usize = 256;

#[repr(C)]
struct Hdr {
    head: AtomicU64,
    /// Watches alive container-wide (emitters skip all work at 0). Exit without
    /// close leaks a count: only costs speed.
    nwatch: AtomicU32,
    cookie: AtomicU32,
    /// Every mask any watch has asked for: reads and opens nobody wants cost one load
    /// and do not fill the ring.
    wanted: AtomicU32,
    /// Watches per hash of the watched inode: nothing is published about the others.
    keys: [AtomicU32; KEYS],
}

struct Ring(*mut u8);
// SAFETY: the view lives for the whole process; all access goes through atomics or
// volatile slot reads validated by the slot's sequence number.
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

struct Rec {
    key: u64,
    mask: u32,
    cookie: u32,
    name: Vec<u8>,
}

enum Got {
    Rec(Rec),
    Lapped,
    NotYet,
}

impl Ring {
    fn hdr(&self) -> &Hdr {
        // SAFETY: the view starts with a Hdr (zero-filled section = valid atomics).
        unsafe { &*(self.0 as *const Hdr) }
    }
    fn slot(&self, i: u64) -> *mut u8 {
        // SAFETY: index is reduced modulo NSLOT, inside the mapped view.
        unsafe { self.0.add(HDR + (i as usize % NSLOT) * SLOT) }
    }
    fn seq(s: *mut u8) -> &'static AtomicU64 {
        // SAFETY: slot offset 0 is an 8-aligned u64 inside the permanent view.
        unsafe { &*(s as *const AtomicU64) }
    }
    fn key(&self, key: u64) -> &AtomicU32 {
        &self.hdr().keys[(key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 55) as usize % KEYS]
    }
    fn watched(&self, key: u64) -> bool {
        self.key(key).load(Relaxed) > 0
    }
    fn push(&self, key: u64, mask: u32, cookie: u32, name: &[u8]) {
        if !self.watched(key) {
            return;
        }
        let i = self.hdr().head.fetch_add(1, AcqRel);
        let s = self.slot(i);
        let n = name.len().min(NAME - 1);
        Self::seq(s).store(0, Release); // invalidate while rewriting
        // SAFETY: fields lie inside the slot; readers validate `seq` around their copy.
        unsafe {
            (s.add(8) as *mut u64).write_volatile(key);
            (s.add(16) as *mut u32).write_volatile(mask);
            (s.add(20) as *mut u32).write_volatile(cookie);
            (s.add(24) as *mut u32).write_volatile(n as u32);
            std::ptr::copy_nonoverlapping(name.as_ptr(), s.add(32), n);
        }
        Self::seq(s).store(i + 1, Release);
    }
    fn get(&self, i: u64) -> Got {
        let s = self.slot(i);
        let q = Self::seq(s).load(Acquire);
        if q != i + 1 {
            return if q > i + 1 { Got::Lapped } else { Got::NotYet };
        }
        // SAFETY: as in `push`; the copy is discarded when `seq` changed meanwhile.
        let r = unsafe {
            let n = ((s.add(24) as *const u32).read_volatile() as usize).min(NAME - 1);
            let mut name = vec![0u8; n];
            std::ptr::copy_nonoverlapping(s.add(32), name.as_mut_ptr(), n);
            Rec {
                key: (s.add(8) as *const u64).read_volatile(),
                mask: (s.add(16) as *const u32).read_volatile(),
                cookie: (s.add(20) as *const u32).read_volatile(),
                name,
            }
        };
        if Self::seq(s).load(Acquire) == i + 1 {
            Got::Rec(r)
        } else {
            Got::Lapped
        }
    }
}

static HOST: OnceLock<String> = OnceLock::new();
static RING: OnceLock<Option<Ring>> = OnceLock::new();
static PROC: OnceLock<Weak<Process>> = OnceLock::new();

/// The container's name; empty before `set_host`.
pub fn host() -> &'static [u8] {
    HOST.get().map_or(b"", |h| h.as_bytes())
}

pub fn set_host(h: &[u8]) {
    let _ = HOST.set(String::from_utf8_lossy(h).into_owned());
}

/// This process, once it runs; for a thread of a task (task.rs) that one.
pub(crate) fn process() -> Option<Arc<Process>> {
    crate::task::mine().or_else(|| PROC.get()?.upgrade())
}

/// Called when a process starts running: from now on its mutations publish events.
pub fn bind(p: &Arc<Process>) {
    set_host(&p.hostname);
    let _ = PROC.set(Arc::downgrade(p));
}

fn ring() -> Option<&'static Ring> {
    let host = HOST.get()?;
    RING.get_or_init(|| {
        let name: Vec<u16> = format!("Local\\winlinux-inotify-{host}")
            .encode_utf16()
            .chain([0])
            .collect();
        let size = HDR + NSLOT * SLOT;
        // SAFETY: named pagefile section (zero-filled on creation) mapped for the life
        // of the process; the handle is intentionally never closed.
        unsafe {
            let h = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                name.as_ptr(),
            );
            if h.is_null() {
                return None;
            }
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size);
            (!v.Value.is_null()).then_some(Ring(v.Value as *mut u8))
        }
    })
    .as_ref()
}

// ---- emitters (called at every mutation point) ----

/// The ring, when some watch exists and this process is running guest code.
fn active() -> Option<&'static Ring> {
    PROC.get()?;
    ring().filter(|r| r.hdr().nwatch.load(Relaxed) > 0)
}

fn key_of(comps: &[Vec<u8>]) -> Option<(u64, bool)> {
    let p = PROC.get()?.upgrade()?;
    let n = p.vfs.ov.walk(comps).ok()?;
    Some((n.st_ino(), n.inode.is_dir()))
}

/// Event `mask` for the object `name` in directory `parent` (a record for the
/// directory's watches) and, for the self-applicable bits, for `self_key` (0 = none).
pub fn emit(mask: u32, parent: &[Vec<u8>], name: &[u8], self_key: u64, cookie: u32) {
    let Some(r) = active() else { return };
    if let Some((k, _)) = key_of(parent) {
        r.push(k, mask, cookie, name);
    }
    if self_key != 0 && mask & SELF_OK != 0 {
        r.push(self_key, mask, cookie, b"");
    }
}

pub fn emit_self(mask: u32, key: u64) {
    if let Some(r) = active() {
        r.push(key, mask, 0, b"");
    }
}

/// ACCESS or MODIFY of an open file, the events a hot loop makes: no path walk unless a
/// watch is on the file or its directory. `parent` caches the directory's inode.
pub fn io_event(mask: u32, comps: &[Vec<u8>], self_key: u64, parent: &OnceLock<u64>) {
    let wanted = |r: &&Ring| r.hdr().wanted.load(Relaxed) & mask != 0;
    let Some(r) = active().filter(wanted) else {
        return;
    };
    let dir = &comps[..comps.len().saturating_sub(1)];
    let parent = *parent.get_or_init(|| key_of(dir).map_or(0, |k| k.0));
    if r.watched(self_key) || r.watched(parent) {
        event_at(mask, comps, self_key, false);
    }
}

/// `mask` for an existing object at `comps` (MODIFY, ATTRIB, OPEN, CLOSE_*).
pub fn event_at(mask: u32, comps: &[Vec<u8>], self_key: u64, dir: bool) {
    let Some((name, parent)) = comps.split_last() else {
        return emit_self(mask | if dir { IN_ISDIR } else { 0 }, self_key);
    };
    if active().is_some_and(|r| r.hdr().wanted.load(Relaxed) & mask != 0) {
        let gone = key_of(comps).is_none_or(|(k, _)| k != self_key);
        emit(
            mask | if dir { IN_ISDIR } else { 0 } | if gone { UNLINKED } else { 0 },
            parent,
            name,
            self_key,
            0,
        );
    }
}

/// chmod/chown/utimes finished on `comps`.
pub fn attrib(comps: &[Vec<u8>]) {
    if active().is_some()
        && let Some((k, d)) = key_of(comps)
    {
        event_at(IN_ATTRIB, comps, k, d);
    }
}

/// `mask` for the object at `comps`, whatever it is (ACCESS, MODIFY by utimes).
pub fn changed(mask: u32, comps: &[Vec<u8>]) {
    if active().is_some()
        && let Some((k, d)) = key_of(comps)
    {
        event_at(mask, comps, k, d);
    }
}

/// `mask` for the object alone, not for its directory.
pub fn changed_self(mask: u32, comps: &[Vec<u8>]) {
    if active().is_some()
        && let Some((k, _)) = key_of(comps)
    {
        emit_self(mask, k);
    }
}

/// A new name `name` appeared in `parent`.
pub fn created(parent: &[Vec<u8>], name: &[u8], dir: bool) {
    emit(
        IN_CREATE | if dir { IN_ISDIR } else { 0 },
        parent,
        name,
        0,
        0,
    );
}

/// What an unlink/rename is about to affect: (st_ino, is_dir, nlink).
#[derive(Clone)]
pub struct Probe(u64, bool, u32, engine_vfs::Node);

pub fn probe(parent: &[Vec<u8>], name: &[u8]) -> Option<Probe> {
    active()?;
    let p = PROC.get()?.upgrade()?;
    let n = p.vfs.ov.lookup(&p.vfs.ov.walk(parent).ok()?, name).ok()??;
    Some(Probe(n.st_ino(), n.inode.is_dir(), n.inode.nlink, n))
}

/// Unlinked but open: the last close sends IN_DELETE_SELF (OpenFile's drop).
fn still_open(p: &Probe) -> bool {
    let now = process().and_then(|me| me.vfs.ov.refresh(&[], &p.3));
    !p.1 && now.is_some_and(|n| n.inode.nlink == 0)
}

/// One watch on `key` more or less, container-wide.
fn account(key: u64, on: bool) {
    let Some(r) = ring() else { return };
    for n in [&r.hdr().nwatch, r.key(key)] {
        if on {
            n.fetch_add(1, Relaxed);
        } else {
            let _ = n.try_update(Relaxed, Relaxed, |n| n.checked_sub(1));
        }
    }
}

/// The object's own events: a file says that its link count changed; what lost its last
/// name and is not open goes.
fn gone(p: &Probe) {
    if !p.1 {
        emit_self(IN_ATTRIB, p.0);
    }
    if (p.1 || p.2 <= 1) && !still_open(p) {
        emit_self(IN_DELETE_SELF, p.0);
    }
}

pub fn removed(parent: &[Vec<u8>], name: &[u8], pre: Option<Probe>) {
    let Some(p) = &pre else { return };
    gone(p); // Linux drops the name before it tells the parent
    emit(
        IN_DELETE | if p.1 { IN_ISDIR } else { 0 },
        parent,
        name,
        0,
        0,
    );
}

pub fn renamed(
    sp: &[Vec<u8>],
    sn: &[u8],
    dp: &[Vec<u8>],
    dn: &[u8],
    src: Option<Probe>,
    dst: Option<Probe>,
) {
    let (Some(s), Some(r)) = (src, active()) else {
        return;
    };
    if (sp, sn) == (dp, dn) || dst.as_ref().is_some_and(|d| d.0 == s.0) {
        return;
    }
    let d = if s.1 { IN_ISDIR } else { 0 };
    let cookie = r.hdr().cookie.fetch_add(1, Relaxed).wrapping_add(1);
    emit(IN_MOVED_FROM | d, sp, sn, 0, cookie);
    emit(IN_MOVED_TO | d, dp, dn, 0, cookie);
    emit_self(IN_MOVE_SELF, s.0);
    if let Some(v) = dst {
        gone(&v);
    }
}

// ---- dnotify: fcntl(F_NOTIFY) on a directory, told by a signal ----

const DN_MULTISHOT: u32 = 0x8000_0000;

struct Dnotify {
    file: Weak<OpenFile>,
    fd: i32,
    dn: u32,
    /// Has one watch, on the directory.
    watch: Inotify,
}

static DNOTIFY: Mutex<Vec<Dnotify>> = Mutex::new(Vec::new());

/// Sets what `f` (descriptor `fd`) is told of; no events: nothing any more.
/// shortcut: a thread looks every 10 ms, and a forked child is not told.
pub fn dnotify(p: &Process, f: &Arc<OpenFile>, fd: i32, dn: u32) -> Result<(), i32> {
    let key = match &f.kind {
        FileKind::Dir { node, .. } => node.as_ref().map(|n| n.st_ino()),
        _ => return Err(ENOTDIR),
    };
    // (DN_* bit, the inotify events it stands for)
    let mask = [
        (1, IN_ACCESS),
        (2, IN_MODIFY),
        (4, IN_CREATE | IN_MOVED_TO),
        (8, IN_DELETE | IN_MOVED_FROM),
        (0x10, IN_MOVED_FROM | IN_MOVED_TO),
        (0x20, IN_ATTRIB),
    ]
    .iter()
    .filter(|(bit, _)| dn & bit != 0)
    .fold(0, |m, (_, events)| m | events);
    let mut all = DNOTIFY.lock().unwrap();
    all.retain(|d| !std::ptr::eq(d.file.as_ptr(), Arc::as_ptr(f)));
    // shortcut: a directory of /proc or /sys is accepted and says nothing
    let (false, Some(key)) = (mask == 0, key) else {
        return Ok(());
    };
    let watch = Inotify::new();
    watch.add(key, mask)?;
    if f.sigio.id.load(SeqCst) == 0 {
        f.sigio.own(p, 1, p.pid)?;
    }
    if all.is_empty() {
        std::thread::spawn(tell_dnotify);
    }
    all.push(Dnotify {
        file: Arc::downgrade(f),
        fd,
        dn,
        watch,
    });
    Ok(())
}

/// Sends the signals, as long as anything is watched.
fn tell_dnotify() {
    loop {
        std::thread::sleep(Duration::from_millis(10));
        let mut told = Vec::new();
        let mut all = DNOTIFY.lock().unwrap();
        all.retain(|d| {
            let Some(f) = d.file.upgrade() else {
                return false;
            };
            let mut s = d.watch.0.lock().unwrap();
            s.pump();
            let happened = s.q.drain(..).any(|e| e.mask != IN_IGNORED);
            if happened {
                told.push((f, d.fd));
            }
            !happened || d.dn & DN_MULTISHOT != 0
        });
        let done = all.is_empty();
        drop(all);
        if let Some(p) = process() {
            for (f, fd) in told {
                let info = match f.sigio.sig.load(SeqCst) {
                    0 => SigInfo {
                        code: crate::timer::SI_KERNEL,
                        ..SigInfo::user(29, 0)
                    },
                    // POLL_MSG; si_band = POLLIN | POLLRDNORM lies where si_pid does
                    sig => SigInfo {
                        code: 3,
                        status: fd,
                        ..SigInfo::user(sig, 0x41)
                    },
                };
                crate::sigsend::tell_owner(&p, &f, info);
            }
        }
        if done {
            return;
        }
    }
}

// ---- the fd ----

struct Watch {
    key: u64,
    mask: u32,
}

struct Ev {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Vec<u8>,
}

impl Ev {
    fn size(&self) -> usize {
        // kernel: the name (with NUL) is padded to sizeof(struct inotify_event) = 16
        16 + if self.name.is_empty() {
            0
        } else {
            (self.name.len() + 1 + 15) & !15
        }
    }
}

struct St {
    watches: BTreeMap<i32, Watch>,
    next: i32,
    pos: u64,
    q: VecDeque<Ev>,
    stuck: Option<Instant>,
}

pub struct Inotify(Mutex<St>);

impl St {
    fn queue(&mut self, e: Ev) {
        if self.q.len() >= MAX_QUEUED {
            if self.q.back().is_none_or(|b| b.mask != IN_Q_OVERFLOW) {
                self.q.push_back(Ev {
                    wd: -1,
                    mask: IN_Q_OVERFLOW,
                    cookie: 0,
                    name: vec![],
                });
            }
            return;
        }
        // like Linux: an event identical to the unread last one is merged
        let same = |b: &Ev| (b.wd, b.mask, b.cookie, &b.name) == (e.wd, e.mask, e.cookie, &e.name);
        if !self.q.back().is_some_and(same) {
            self.q.push_back(e);
        }
    }

    fn deliver(&mut self, r: Rec) {
        let hit: Vec<(i32, u32)> = self
            .watches
            .iter()
            .filter(|(_, w)| w.key == r.key)
            .map(|(&wd, w)| (wd, w.mask))
            .collect();
        for (wd, wm) in hit {
            if r.mask & UNLINKED != 0 && wm & IN_EXCL_UNLINK != 0 {
                continue;
            }
            if r.mask & wm & ALL_EVENTS != 0 {
                self.queue(Ev {
                    wd,
                    mask: r.mask & (ALL_EVENTS | IN_ISDIR),
                    cookie: r.cookie,
                    name: r.name.clone(),
                });
            }
            if wm & IN_ONESHOT != 0 && r.mask & wm & ALL_EVENTS != 0 || r.mask & IN_DELETE_SELF != 0
            {
                self.drop_watch(wd);
            }
        }
    }

    fn drop_watch(&mut self, wd: i32) {
        if let Some(w) = self.watches.remove(&wd) {
            account(w.key, false);
            self.queue(Ev {
                wd,
                mask: IN_IGNORED,
                cookie: 0,
                name: vec![],
            });
        }
    }

    /// Records were lost. The rest goes too: an overflow is the last event of a queue.
    fn lapped(&mut self, head: u64) {
        (self.pos, self.stuck) = (head, None);
        self.queue(Ev {
            wd: -1,
            mask: IN_Q_OVERFLOW,
            cookie: 0,
            name: vec![],
        });
    }

    /// Moves the ring records published since the last call into the queue.
    fn pump(&mut self) {
        let Some(r) = ring() else { return };
        let head = r.hdr().head.load(Acquire);
        if head - self.pos > NSLOT as u64 {
            return self.lapped(head);
        }
        while self.pos < head {
            match r.get(self.pos) {
                Got::Rec(rec) => self.deliver(rec),
                Got::Lapped => return self.lapped(r.hdr().head.load(Acquire)),
                Got::NotYet => {
                    // a writer between claiming and publishing; skip it if it died there
                    let t = *self.stuck.get_or_insert_with(Instant::now);
                    if t.elapsed() < Duration::from_millis(500) {
                        return;
                    }
                }
            }
            self.stuck = None;
            self.pos += 1;
        }
    }
}

impl Default for Inotify {
    fn default() -> Self {
        Self::new()
    }
}

impl Inotify {
    pub fn new() -> Inotify {
        let pos = ring().map_or(0, |r| r.hdr().head.load(Acquire));
        Inotify(Mutex::new(St {
            watches: BTreeMap::new(),
            next: 1,
            pos,
            q: VecDeque::new(),
            stuck: None,
        }))
    }

    /// The watch lines of /proc/self/fdinfo.
    pub fn fdinfo(&self) -> String {
        let s = self.0.lock().unwrap();
        let line = |(wd, w): (&i32, &Watch)| {
            let mask = w.mask & (ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT);
            format!(
                "inotify wd:{wd} ino:{:x} sdev:2a mask:{mask:x} ignored_mask:0 \
                 fhandle-bytes:8 fhandle-type:1 f_handle:{:016x}\n",
                w.key, w.key
            )
        };
        s.watches.iter().map(line).collect()
    }

    /// Fork snapshot: (wd, key, mask) triples and the next wd.
    pub fn snapshot(&self) -> (i32, Vec<(i32, u64, u32)>) {
        let s = self.0.lock().unwrap();
        (
            s.next,
            s.watches
                .iter()
                .map(|(&wd, w)| (wd, w.key, w.mask))
                .collect(),
        )
    }

    pub fn restore(next: i32, ws: Vec<(i32, u64, u32)>) -> Inotify {
        let i = Inotify::new();
        let mut s = i.0.lock().unwrap();
        s.next = next;
        for (wd, key, mask) in ws {
            s.watches.insert(wd, Watch { key, mask });
            account(key, true);
        }
        drop(s);
        i
    }

    pub fn add(&self, key: u64, mask: u32) -> Result<i32, i32> {
        let mut s = self.0.lock().unwrap();
        s.pump(); // older events must not reach a watch added now
        if let Some(r) = ring() {
            r.hdr().wanted.fetch_or(mask & ALL_EVENTS, Relaxed);
        }
        if let Some((&wd, w)) = s.watches.iter_mut().find(|(_, w)| w.key == key) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            w.mask = if mask & IN_MASK_ADD != 0 {
                w.mask | mask
            } else {
                mask
            };
            return Ok(wd);
        }
        let wd = s.next;
        s.next += 1;
        s.watches.insert(wd, Watch { key, mask });
        account(key, true);
        Ok(wd)
    }

    pub fn rm(&self, wd: i32) -> Result<(), i32> {
        let mut s = self.0.lock().unwrap();
        s.pump();
        if !s.watches.contains_key(&wd) {
            return Err(EINVAL);
        }
        s.drop_watch(wd);
        Ok(())
    }

    pub fn ready(&self) -> bool {
        let mut s = self.0.lock().unwrap();
        s.pump();
        !s.q.is_empty()
    }

    /// FIONREAD.
    pub fn pending(&self) -> usize {
        let mut s = self.0.lock().unwrap();
        s.pump();
        s.q.iter().map(Ev::size).sum()
    }

    pub fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, i32> {
        loop {
            {
                let mut s = self.0.lock().unwrap();
                s.pump();
                if let Some(f) = s.q.front() {
                    if f.size() > buf.len() {
                        return Err(EINVAL);
                    }
                    let mut n = 0;
                    while let Some(e) = s.q.front() {
                        let sz = e.size();
                        if n + sz > buf.len() {
                            break;
                        }
                        let b = &mut buf[n..n + sz];
                        b.fill(0);
                        b[0..4].copy_from_slice(&e.wd.to_le_bytes());
                        b[4..8].copy_from_slice(&e.mask.to_le_bytes());
                        b[8..12].copy_from_slice(&e.cookie.to_le_bytes());
                        b[12..16].copy_from_slice(&((sz - 16) as u32).to_le_bytes());
                        b[16..16 + e.name.len()].copy_from_slice(&e.name);
                        n += sz;
                        s.q.pop_front();
                    }
                    return Ok(n);
                }
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            crate::waiter::sleep_or_look(
                &[],
                None,
                Some(Instant::now() + Duration::from_millis(2)),
            );
        }
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        if let Ok(s) = self.0.get_mut() {
            s.watches.values().for_each(|w| account(w.key, false));
        }
    }
}

/// inotify_init (253), inotify_init1 (294)
pub(crate) fn sys_inotify_init(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let fl = if nr == 294 { a[0] as u32 } else { 0 };
    if fl & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let k = FileKind::Inotify(crate::inotify::Inotify::new());
    let f = OpenFile::new(k, O_RDONLY | (fl & O_NONBLOCK));
    ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
}

pub(crate) fn sys_inotify_add_watch(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    use crate::inotify::*;
    let f = p.fd(a[0])?;
    let FileKind::Inotify(i) = &f.kind else {
        return Err(EINVAL);
    };
    let mask = a[2] as u32;
    let path = p.path_arg(a[1])?;
    if mask & 0xfff == 0 || mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        return Err(EINVAL);
    }
    let key = match p.lookup(AT_FDCWD, &path, mask & IN_DONT_FOLLOW == 0)? {
        Target::Ov { node, .. } => {
            if mask & IN_ONLYDIR != 0 && !node.inode.is_dir() {
                return Err(ENOTDIR);
            }
            p.may(&node.inode, crate::perm::MAY_READ)?;
            node.st_ino()
        }
        Target::OvMissing { .. } => return Err(ENOENT),
        // shortcut: /proc and /sys accept watches that never fire
        Target::Virt { .. } => u64::MAX,
    };
    ok(i.add(key, mask)? as usize)
}

pub(crate) fn sys_inotify_rm_watch(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let f = p.fd(a[0])?;
    let FileKind::Inotify(i) = &f.kind else {
        return Err(EINVAL);
    };
    i.rm(a[1] as i32)?;
    ok(0)
}
