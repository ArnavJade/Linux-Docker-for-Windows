//! Advisory file locks shared by every process of a container (ISSUES C2).
//! Three owners, as on Linux (fs/locks.c):
//! * POSIX record locks (fcntl F_SETLK/F_SETLKW/F_GETLK): owned by the process;
//!   released when the process closes ANY fd of the file, or exits; not
//!   inherited by fork; survive exec.
//! * OFD locks (F_OFD_*): owned by the open file description; shared with fork
//!   children and SCM_RIGHTS receivers; released when the last fd of the
//!   description is closed in every process. Same lock space as POSIX locks.
//! * flock(2): owned by the description like OFD, whole-file, separate space.
//!
//! All state lives in one named section `Local\winlinux-locks-<cid>` guarded by
//! a named mutex (abandoned-safe). Owners that died are detected lazily by
//! liveness checks (dead pid, or no live process holding the description) and
//! their locks dropped. A blocked F_SETLKW/flock thread registers a waiter row
//! and sleeps on its own named auto-reset event; any change on the same file
//! sets the events of its waiters. POSIX waits detect deadlock (EDEADLK).
//! The file key is st_ino (stable for upper and lower files).
use crate::R;
use crate::vfs::{FileKind, OpenFile};
use engine_abi::errno::*;
use engine_vfs::named::{CreateEventW, CreateFileMappingW, CreateMutexW, OpenEventW};
use std::cell::Cell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

const NLOCK: usize = 1024;
const NHOLD: usize = 2048;
const NWAIT: usize = 256;

const FREE: u8 = 0;
const POSIX: u8 = 1;
const OFD: u8 = 2;
const FLOCK: u8 = 3;
/// Exclusive end meaning "to infinity" (l_len == 0).
pub const EOF: u64 = u64::MAX;

#[repr(C)]
#[derive(Clone, Copy)]
struct Lock {
    key: u64,
    owner: u64,
    start: u64,
    end: u64,
    pid: u32,
    kind: u8,
    wr: u8,
    _p: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Holder {
    desc: u64,
    winpid: u32,
    _p: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Waiter {
    key: u64,
    owner: u64,
    start: u64,
    end: u64,
    winpid: u32,
    tid: u32,
    kind: u8,
    wr: u8,
    _p: [u8; 6],
}

#[repr(C)]
struct Tables {
    locks: [Lock; NLOCK],
    holders: [Holder; NHOLD],
    waiters: [Waiter; NWAIT],
}

struct Shared {
    t: usize, // *mut Tables (view)
    mutex: usize,
    cid: String,
}

static SH: OnceLock<Option<Shared>> = OnceLock::new();
/// Keys on which this process holds POSIX locks (close() fast path).
static POSIX_KEYS: Mutex<Option<HashSet<u64>>> = Mutex::new(None);
static NEXT_DESC: AtomicU32 = AtomicU32::new(1);
/// Our Linux pid (differs from the Windows pid for init), reported by F_GETLK.
static LINUX_PID: AtomicU32 = AtomicU32::new(0);

fn me() -> u32 {
    std::process::id()
}

/// Opens (or creates) the container's lock table. Called once per process.
pub fn init(hostname: &[u8], pid: u32) {
    LINUX_PID.store(pid, Ordering::Relaxed);
    SH.get_or_init(|| {
        let cid = String::from_utf8_lossy(hostname).into_owned();
        let w = |s: String| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
        let size = size_of::<Tables>();
        // SAFETY: named pagefile section (zero-filled on creation) mapped for the
        // life of the process, and a named mutex; all access is under the mutex.
        unsafe {
            let h = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                w(format!("Local\\winlinux-locks-{cid}")).as_ptr(),
            );
            if h.is_null() {
                return None;
            }
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size);
            let m = CreateMutexW(
                std::ptr::null(),
                0,
                w(format!("Local\\winlinux-locks-m-{cid}")).as_ptr(),
            );
            if v.Value.is_null() || m.is_null() {
                return None;
            }
            Some(Shared {
                t: v.Value as usize,
                mutex: m as usize,
                cid,
            })
        }
    });
}

/// The tables, locked across processes until drop.
struct G {
    t: &'static mut Tables,
    m: usize,
}

impl Drop for G {
    fn drop(&mut self) {
        // SAFETY: releasing the mutex `tables` acquired on this thread.
        unsafe { ReleaseMutex(self.m as _) };
    }
}

fn tables() -> Option<G> {
    let s = SH.get()?.as_ref()?;
    // SAFETY: WAIT_ABANDONED also grants ownership (a holder died mid-update;
    // rows are plain values, so the worst case is a stale row, purged lazily).
    // While we own the mutex no other thread or process touches the view.
    unsafe {
        WaitForSingleObject(s.mutex as _, INFINITE);
        Some(G {
            t: &mut *(s.t as *mut Tables),
            m: s.mutex,
        })
    }
}

fn alive(winpid: u32) -> bool {
    winpid == me() || crate::proctab::alive(winpid)
}

fn overlap(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
    a0 < b1 && b0 < a1
}

impl G {
    fn desc_live(&mut self, desc: u64) -> bool {
        let mut live = false;
        for h in self.t.holders.iter_mut().filter(|h| h.desc == desc) {
            if alive(h.winpid) {
                live = true;
            } else {
                h.desc = 0;
            }
        }
        live
    }

    fn owner_live(&mut self, l: Lock) -> bool {
        match l.kind {
            POSIX => alive(l.owner as u32),
            _ => self.desc_live(l.owner),
        }
    }

    /// The live lock of another owner that conflicts with the request and starts first
    /// (what F_GETLK reports); dead owners' locks met on the way are freed (returns
    /// whether any were).
    fn conflict(&mut self, req: &Waiter) -> (Option<Lock>, bool) {
        let mut freed = false;
        let mut first: Option<Lock> = None;
        for i in 0..NLOCK {
            let l = self.t.locks[i];
            if l.kind == FREE
                || l.key != req.key
                || (l.kind == FLOCK) != (req.kind == FLOCK)
                || l.owner == req.owner
                || !overlap(l.start, l.end, req.start, req.end)
                || (l.wr == 0 && req.wr == 0)
            {
                continue;
            }
            if !self.owner_live(l) {
                self.t.locks[i].kind = FREE;
                freed = true;
                continue;
            }
            if first.is_none_or(|f| l.start < f.start) {
                first = Some(l);
            }
        }
        (first, freed)
    }

    /// Would `me` waiting on `blocker` close a cycle of POSIX waiters?
    fn deadlock(&mut self, me: u64, mut blocker: u64) -> bool {
        for _ in 0..16 {
            if blocker == me {
                return true;
            }
            let Some(w) = self
                .t
                .waiters
                .iter()
                .find(|w| w.kind == POSIX && w.owner == blocker)
                .copied()
            else {
                return false;
            };
            match self.conflict(&w).0 {
                Some(l) => blocker = l.owner,
                None => return false,
            }
        }
        false
    }

    fn add(&mut self, l: Lock) -> R<()> {
        let slot = self
            .t
            .locks
            .iter_mut()
            .find(|s| s.kind == FREE)
            .ok_or(ENOLCK)?;
        *slot = l;
        Ok(())
    }

    /// Sets (or with `unlock` removes) the owner's lock on [start, end):
    /// existing locks of the owner are split around the range first, and those of the
    /// same type that overlap or touch it become one with it (fs/locks.c).
    fn apply(&mut self, req: &Waiter, pid: u32, unlock: bool) -> R<()> {
        let mut keep = Vec::new();
        let (mut start, mut end) = (req.start, req.end);
        if !unlock && req.kind != FLOCK {
            for l in self.t.locks.iter_mut() {
                if l.kind != FREE
                    && l.key == req.key
                    && l.owner == req.owner
                    && l.wr == req.wr
                    && l.start <= req.end
                    && l.end >= req.start
                {
                    (start, end) = (start.min(l.start), end.max(l.end));
                    l.kind = FREE;
                }
            }
        }
        for l in self.t.locks.iter_mut() {
            if l.kind == FREE || l.key != req.key || l.owner != req.owner {
                continue;
            }
            if req.kind == FLOCK || overlap(l.start, l.end, req.start, req.end) {
                let old = *l;
                l.kind = FREE;
                if req.kind != FLOCK {
                    if old.start < req.start {
                        keep.push(Lock {
                            end: req.start,
                            ..old
                        });
                    }
                    if old.end > req.end {
                        keep.push(Lock {
                            start: req.end,
                            ..old
                        });
                    }
                }
            }
        }
        if !unlock {
            keep.push(Lock {
                key: req.key,
                owner: req.owner,
                start,
                end,
                pid,
                kind: req.kind,
                wr: req.wr,
                _p: [0; 2],
            });
        }
        for l in keep {
            self.add(l)?;
        }
        if req.kind == POSIX {
            let still = self
                .t
                .locks
                .iter()
                .any(|l| l.kind == POSIX && l.key == req.key && l.owner == req.owner);
            let mut s = POSIX_KEYS.lock().unwrap();
            let s = s.get_or_insert_with(HashSet::new);
            if still {
                s.insert(req.key);
            } else {
                s.remove(&req.key);
            }
        }
        Ok(())
    }

    /// Sets the event of every thread waiting on `key`.
    fn wake(&self, key: u64) {
        let Some(s) = SH.get().and_then(|s| s.as_ref()) else {
            return;
        };
        for w in self
            .t
            .waiters
            .iter()
            .filter(|w| w.winpid != 0 && w.key == key)
        {
            let name = event_name(&s.cid, w.winpid, w.tid);
            // SAFETY: open by name, set, close; a vanished waiter just fails to open.
            unsafe {
                let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
                if !h.is_null() {
                    SetEvent(h);
                    CloseHandle(h);
                }
            }
        }
    }

    fn remove_waiter(&mut self, tid: u32) {
        let me = me();
        for w in self.t.waiters.iter_mut() {
            if w.winpid == me && w.tid == tid {
                w.winpid = 0;
            }
        }
    }
}

fn event_name(cid: &str, winpid: u32, tid: u32) -> Vec<u16> {
    format!("Local\\winlinux-lkw-{cid}-{winpid}-{tid}")
        .encode_utf16()
        .chain([0])
        .collect()
}

thread_local! {
    /// This thread's auto-reset wake event (created on first wait).
    static EVENT: Cell<usize> = const { Cell::new(0) };
}

fn my_event() -> usize {
    EVENT.with(|e| {
        if e.get() == 0 {
            let Some(s) = SH.get().and_then(|s| s.as_ref()) else {
                return 0;
            };
            // SAFETY: GetCurrentThreadId has no preconditions.
            let tid = unsafe { GetCurrentThreadId() };
            let name = event_name(&s.cid, me(), tid);
            // SAFETY: named auto-reset event, kept for the thread's life.
            e.set(unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) } as usize);
        }
        e.get()
    })
}

/// The lock key of a lockable file (None: not a file of the VFS).
pub fn key(f: &OpenFile) -> Option<u64> {
    match &f.kind {
        FileKind::Host { node, .. } | FileKind::Empty { node, .. } => Some(node.st_ino()),
        FileKind::Dir { node: Some(n), .. } => Some(n.st_ino()),
        // both ends of a pipe are one file (a bit no st_ino of ours has)
        FileKind::Pipe(h) => h.id().map(|i| i | 1 << 62),
        _ => None,
    }
}

/// F_SETLEASE: `arg` is F_RDLCK 0, F_WRLCK 1 or F_UNLCK 2; `open` is this process's table.
/// shortcut: a lease is never broken, and only this process's opens stand against it;
/// breaking (SIGIO, a blocked opener) waits for a program that depends on it.
pub fn set_lease<'a>(
    p: &crate::Process,
    f: &Arc<OpenFile>,
    arg: u64,
    mut open: impl Iterator<Item = &'a Arc<OpenFile>>,
) -> R<()> {
    const CAP_LEASE: u32 = 28;
    let st = p.fstat_file(f);
    let c = p.cred.lock().unwrap();
    if st.st_uid != c.fs[0].unwrap_or(c.uid[1]) && !c.cap(CAP_LEASE) {
        return Err(EACCES);
    }
    drop(c);
    let lease = match arg {
        0 => 1,
        1 => 2,
        2 => match f.lease.swap(0, Ordering::SeqCst) {
            0 => return Err(EAGAIN),
            _ => return Ok(()),
        },
        _ => return Err(EINVAL),
    };
    let FileKind::Host { node, .. } = &f.kind else {
        return Err(EINVAL);
    };
    if st.st_mode & 0o170000 != 0o100000 {
        return Err(EINVAL);
    }
    let same = |o: &Arc<OpenFile>| !o.is_path() && key(o) == Some(node.st_ino());
    // read: nobody has it open for writing, the asker included; write: nobody else at all
    let taken = match lease {
        1 => f.writable() || open.any(|o| same(o) && o.writable()),
        _ => open.any(|o| same(o) && !Arc::ptr_eq(o, f)),
    };
    if taken {
        return Err(EAGAIN);
    }
    f.lease.store(lease, Ordering::SeqCst);
    Ok(())
}

/// A conflicting lock, for F_GETLK: (write?, start, end, pid; -1 for OFD/flock).
pub struct Conflict {
    pub wr: bool,
    pub start: u64,
    pub end: u64,
    pub pid: i32,
}

/// Acquires (or releases) a lock. `ofd` = description-owned record lock,
/// `flock` = flock(2) lock (whole file). `wait` blocks (F_SETLKW / no LOCK_NB).
#[allow(clippy::too_many_arguments)]
pub fn set(
    f: &OpenFile,
    kind_flock: bool,
    ofd: bool,
    wr: Option<bool>,
    start: u64,
    end: u64,
    wait: bool,
) -> R<()> {
    let Some(key) = key(f) else {
        return Ok(()); // pipes, sockets...: nothing to exclude across processes
    };
    let kind = if kind_flock {
        FLOCK
    } else if ofd {
        OFD
    } else {
        POSIX
    };
    let owner = if kind == POSIX {
        me() as u64
    } else {
        f.lock.id()
    };
    // SAFETY: GetCurrentThreadId has no preconditions.
    let tid = unsafe { GetCurrentThreadId() };
    let req = Waiter {
        key,
        owner,
        start,
        end,
        winpid: me(),
        tid,
        kind,
        wr: wr.unwrap_or(false) as u8,
        _p: [0; 6],
    };
    loop {
        let Some(mut g) = tables() else {
            return Ok(()); // no shared table: degrade to no-op locks
        };
        g.remove_waiter(tid);
        let Some(_) = wr else {
            g.apply(&req, 0, true)?;
            g.wake(key);
            return Ok(());
        };
        let (c, freed) = g.conflict(&req);
        if freed {
            g.wake(key);
        }
        let Some(c) = c else {
            g.apply(&req, LINUX_PID.load(Ordering::Relaxed), false)?;
            g.wake(key); // a downgrade may unblock readers
            return Ok(());
        };
        if !wait {
            return Err(EAGAIN);
        }
        if kind == POSIX && g.deadlock(owner, c.owner) {
            return Err(EDEADLK);
        }
        let ev = my_event();
        // table full: no row, the timed wait below still re-checks
        if let Some(w) = g.t.waiters.iter_mut().find(|w| w.winpid == 0) {
            *w = req;
        }
        drop(g);
        // 50 ms cap: dead holders are only noticed by re-checking.
        // SAFETY: our own event handle (or 0 => plain sleep via the timeout).
        unsafe {
            if ev != 0 {
                WaitForSingleObject(ev as _, 50);
            } else {
                Sleep(10);
            }
        }
        if crate::signal::interrupted() {
            if let Some(mut g) = tables() {
                g.remove_waiter(tid);
            }
            return Err(EINTR);
        }
    }
}

/// F_GETLK / F_OFD_GETLK: the first lock that would block the request.
pub fn get(f: &OpenFile, ofd: bool, wr: bool, start: u64, end: u64) -> R<Option<Conflict>> {
    let Some(key) = key(f) else { return Ok(None) };
    // before `tables()`: id() may register, which takes the (reentrant) mutex
    let owner = if ofd { f.lock.id() } else { me() as u64 };
    let Some(mut g) = tables() else {
        return Ok(None);
    };
    let req = Waiter {
        key,
        owner,
        start,
        end,
        winpid: me(),
        tid: 0,
        kind: if ofd { OFD } else { POSIX },
        wr: wr as u8,
        _p: [0; 6],
    };
    Ok(g.conflict(&req).0.map(|l| Conflict {
        wr: l.wr != 0,
        start: l.start,
        end: l.end,
        pid: if l.kind == POSIX { l.pid as i32 } else { -1 },
    }))
}

/// close() of any fd of `f` in this process: drops our POSIX locks on the file.
pub fn fd_closed(f: &OpenFile) {
    // every close path comes here; a message queue drops its notification then
    if let crate::vfs::FileKind::Mq(m) = &f.kind {
        m.closed();
    }
    let Some(key) = key(f) else { return };
    let held = POSIX_KEYS
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.contains(&key));
    if !held {
        return;
    }
    if let Some(g) = tables() {
        let me = me() as u64;
        for l in g.t.locks.iter_mut() {
            if l.kind == POSIX && l.key == key && l.owner == me {
                l.kind = FREE;
            }
        }
        g.wake(key);
    }
    if let Some(s) = POSIX_KEYS.lock().unwrap().as_mut() {
        s.remove(&key);
    }
}

/// Identity of an open file description for OFD and flock locks. Allocated on
/// first use; every process holding the description has a holder row, and the
/// description's locks go away when the last live holder drops it.
#[derive(Default)]
pub struct Desc {
    id: OnceLock<u64>,
}

impl Desc {
    fn register(id: u64, winpid: u32) {
        if let Some(g) = tables() {
            if g.t
                .holders
                .iter()
                .any(|h| h.desc == id && h.winpid == winpid)
            {
                return;
            }
            let slot = match g.t.holders.iter().position(|h| h.desc == 0) {
                Some(i) => Some(i),
                None => {
                    // purge rows of dead processes, then retry once
                    for h in g.t.holders.iter_mut() {
                        if !alive(h.winpid) {
                            h.desc = 0;
                        }
                    }
                    g.t.holders.iter().position(|h| h.desc == 0)
                }
            };
            if let Some(i) = slot {
                g.t.holders[i] = Holder {
                    desc: id,
                    winpid,
                    _p: 0,
                };
            }
        }
    }

    pub fn id(&self) -> u64 {
        *self.id.get_or_init(|| {
            // never collides with a pid owner: winpid << 32 >= 2^32
            let id = (me() as u64) << 32 | NEXT_DESC.fetch_add(1, Ordering::Relaxed) as u64;
            Self::register(id, me());
            id
        })
    }

    /// Fork/SCM_RIGHTS sender: the id to send, registering `child` as a holder
    /// now (before we could close our copy and drop its locks).
    pub fn share(&self, child: Option<u32>) -> u64 {
        let id = self.id();
        if let Some(c) = child {
            Self::register(id, c);
        }
        id
    }

    /// Receiver side of `share`.
    pub fn adopt(&self, id: u64) {
        if id != 0 && self.id.set(id).is_ok() {
            Self::register(id, me());
        }
    }
}

impl Drop for Desc {
    fn drop(&mut self) {
        let Some(&id) = self.id.get() else { return };
        let Some(mut g) = tables() else { return };
        let me = me();
        for h in g.t.holders.iter_mut() {
            if h.desc == id && h.winpid == me {
                h.desc = 0;
            }
        }
        if g.desc_live(id) {
            return;
        }
        let mut keys = Vec::new();
        for l in g.t.locks.iter_mut() {
            if l.kind != FREE && l.kind != POSIX && l.owner == id {
                l.kind = FREE;
                keys.push(l.key);
            }
        }
        keys.dedup();
        for k in keys {
            g.wake(k);
        }
    }
}
