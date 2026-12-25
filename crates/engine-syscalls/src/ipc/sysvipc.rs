//! SysV semaphores and message queues (A15). All state is in one named section per
//! container, under a named mutex; blocked calls wait in the futex table (futex_shared.rs)
//! under keys of their own. The section and shm segments stay alive after their creator
//! because a handle to them is given to the container's init (`keep`).
//! shortcuts: 128 semaphore sets with 8192 semaphores in all, 4096 queues (Linux: 32000) of at
//! most 64 KiB with headers, until a program needs more; msgrcv has no MSG_COPY.
use crate::clock::read_ts;
use crate::guest::{copy, read_val, write, write_val};
use crate::sys::ok;
use crate::sysvshm::{ROWS, Row, SEGS, Seg};
use engine_vfs::named::{CreateFileMappingW, CreateMutexW, OpenFileMappingW};

use crate::{Cred, Flow, Process, R};
use engine_abi::errno::*;
use engine_vfs::peer;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

pub const SETS: usize = 128;
pub const SEMS: usize = 8192;
const UNDOS: usize = 2048;
pub const QUEUES: usize = 4096; // msgmni; stress-ng's msg holds over 1000 at once
/// Bytes for the messages of one queue, each with a header of 16.
const REGION: usize = 64 << 10;
const MSGMAX: usize = 8192;
const MSGMNB: u64 = 16384;
const SEMVMX: i32 = 32767;

const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const IPC_NOWAIT: u64 = 0o4000;
const SEM_UNDO: u16 = 0x1000;
const MSG_NOERROR: u64 = 0o10000;
const MSG_EXCEPT: u64 = 0o20000;

/// struct ipc_perm; `id` 0 = a free entry.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Perm {
    pub(crate) id: i32,
    pub(crate) key: i32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) cuid: u32,
    pub(crate) cgid: u32,
    pub(crate) mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Set {
    p: Perm,
    /// Its semaphores are `sems[off..off + n]`.
    off: u32,
    n: u32,
    otime: u64,
    ctime: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Sem {
    val: i32,
    pid: u32,
}

/// What a process takes back when it ends (SEM_UNDO).
#[repr(C)]
#[derive(Clone, Copy)]
struct Undo {
    winpid: u32,
    id: i32,
    num: u32,
    adj: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Queue {
    p: Perm,
    /// Bytes used in its region: messages one after the other, oldest first.
    used: u32,
    qnum: u64,
    cbytes: u64,
    qbytes: u64,
    lspid: u32,
    lrpid: u32,
    stime: u64,
    rtime: u64,
    ctime: u64,
}

#[repr(C)]
pub(crate) struct Tables {
    generation: u32,
    sets: [Set; SETS],
    sems: [Sem; SEMS],
    undo: [Undo; UNDOS],
    queues: [Queue; QUEUES],
    pub(crate) segs: [Seg; SEGS],
    pub(crate) rows: [Row; ROWS],
}

/// Start of the message regions in the section (64 KiB pages are committed one by one).
const DATA: usize = size_of::<Tables>().next_multiple_of(REGION);

/// A named section of the container and the mutex that guards it.
pub(crate) struct Shared {
    pub(crate) view: usize,
    mutex: usize,
}

/// Holds the mutex of a `Shared` until drop.
pub(crate) struct Locked(usize);

impl Shared {
    pub(crate) fn lock(&self) -> Locked {
        // SAFETY: a mutex handle of ours. WAIT_ABANDONED also grants ownership (its holder
        // died in between; the tables are plain values).
        unsafe { WaitForSingleObject(self.mutex as _, INFINITE) };
        Locked(self.mutex)
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: releases the mutex that `lock` acquired on this thread.
        unsafe { ReleaseMutex(self.0 as _) };
    }
}

static SH: OnceLock<Option<Shared>> = OnceLock::new();
/// The container's name, for callers that have no `Process` (mqueue's poll).
static HOST: OnceLock<Vec<u8>> = OnceLock::new();

pub(crate) fn host() -> &'static [u8] {
    HOST.get().map_or(&[], |h| h)
}

/// Gives the container's init a handle to `h`, so that a named object outlives us; the
/// value of that handle (0 = not needed or not possible).
pub(crate) fn keep(h: HANDLE) -> usize {
    let Some(init) = crate::proctab::get(1).filter(|i| i.winpid != std::process::id()) else {
        return 0;
    };
    let mut there: HANDLE = std::ptr::null_mut();
    if let Some(to) = peer::open(init.winpid, peer::HANDLES) {
        // SAFETY: duplicates our own handle into a process we hold.
        unsafe {
            let me = GetCurrentProcess();
            DuplicateHandle(me, h, to.0, &mut there, 0, 0, DUPLICATE_SAME_ACCESS);
        }
    }
    there as usize
}

/// Closes the handle `there` that `keep` returned.
pub(crate) fn unkeep(there: usize) {
    let Some(init) = crate::proctab::get(1).filter(|_| there != 0) else {
        return;
    };
    let Some(from) = peer::open(init.winpid, peer::HANDLES) else {
        return;
    };
    // SAFETY: closes the handle in init that `keep` made for this object, and ours.
    unsafe {
        let (me, mut h) = (GetCurrentProcess(), std::ptr::null_mut());
        let how = DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS;
        if DuplicateHandle(from.0, there as _, me, &mut h, 0, 0, how) != 0 {
            CloseHandle(h);
        }
    }
}

/// Section `what` of the container, `size` bytes of which the first `commit` are usable.
pub(crate) fn open(host: &[u8], what: &str, size: usize, commit: usize) -> Option<Shared> {
    HOST.get_or_init(|| host.to_vec());
    let host = String::from_utf8_lossy(host);
    let name = |s: &str| engine_vfs::sandbox::wide(format!("Local\\winlinux-{what}{s}-{host}"));
    let sa = engine_vfs::sandbox::private();
    // SAFETY: a named section, reserved and committed as needed, mapped for the life of the
    // process; the tables are plain integers, for which zero is a valid start.
    unsafe {
        let mutex = CreateMutexW(sa, 0, name("-m").as_ptr());
        let h = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            sa,
            PAGE_READWRITE | SEC_RESERVE,
            0,
            size as u32,
            name("").as_ptr(),
        );
        let new = GetLastError() != ERROR_ALREADY_EXISTS;
        if h.is_null() || mutex.is_null() {
            return None;
        }
        let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size);
        if v.Value.is_null() || VirtualAlloc(v.Value, commit, MEM_COMMIT, PAGE_READWRITE).is_null()
        {
            return None;
        }
        if new {
            keep(h);
        }
        Some(Shared {
            view: v.Value as usize,
            mutex: mutex as usize,
        })
    }
}

/// The tables, locked across processes until drop.
pub(crate) struct G {
    pub(crate) t: &'static mut Tables,
    s: &'static Shared,
    _locked: Locked,
}

pub(crate) fn lock(p: &Process) -> R<G> {
    lock_host(&p.hostname)
}

pub(crate) fn lock_host(host: &[u8]) -> R<G> {
    let size = DATA + QUEUES * REGION;
    let s = SH
        .get_or_init(|| open(host, "sysvipc", size, DATA))
        .as_ref()
        .ok_or(ENOMEM)?;
    let _locked = s.lock();
    // SAFETY: while we own the mutex nobody else touches the view.
    let t = unsafe { &mut *(s.view as *mut Tables) };
    Ok(G { t, s, _locked })
}

pub(crate) fn now() -> u64 {
    crate::vfs::now_secs() as u64
}

/// Keys in the futex table, far from any section offset.
fn sem_key(id: i32, num: u32, zero: bool) -> u64 {
    1 << 62 | (id as u64) << 24 | (num as u64) << 4 | (zero as u64) << 3
}
fn msg_key(id: i32, sender: bool) -> u64 {
    1 << 62 | 1 << 61 | (id as u64) << 4 | (sender as u64) << 3
}

pub(crate) fn wake(p: &Process, keys: impl IntoIterator<Item = u64>) {
    if let Some(t) = crate::futex_shared::table(&p.hostname) {
        keys.into_iter().for_each(|k| {
            t.wake(k);
        });
    }
}

impl Perm {
    pub(crate) fn new(id: i32, key: i32, flags: u64, p: &Process) -> Perm {
        let (uid, gid) = p.owner();
        Perm {
            id,
            key,
            uid,
            gid,
            cuid: uid,
            cgid: gid,
            mode: flags as u32 & 0o777,
        }
    }

    /// `want`: 4 read, 2 alter.
    pub(crate) fn may(&self, c: &Cred, want: u32) -> R<()> {
        let bits = if c.uid[1] == self.uid || c.uid[1] == self.cuid {
            self.mode >> 6
        } else if c.in_group(self.gid) || c.in_group(self.cgid) {
            self.mode >> 3
        } else {
            self.mode
        };
        const CAP_IPC_OWNER: u32 = 15;
        (want & !bits & 7 == 0 || c.cap(CAP_IPC_OWNER))
            .then_some(())
            .ok_or(EACCES)
    }

    /// For IPC_SET and IPC_RMID.
    pub(crate) fn owned(&self, c: &Cred) -> R<()> {
        const CAP_SYS_ADMIN: u32 = 21;
        (c.uid[1] == self.uid || c.uid[1] == self.cuid || c.cap(CAP_SYS_ADMIN))
            .then_some(())
            .ok_or(EPERM)
    }

    /// struct ipc64_perm (48 bytes) at the start of `d`.
    pub(crate) fn put(&self, d: &mut [u8]) {
        let v = [
            self.key as u32,
            self.uid,
            self.gid,
            self.cuid,
            self.cgid,
            self.mode,
            self.id as u32 >> 7 & 0xffff,
        ];
        for (i, x) in v.iter().enumerate() {
            d[i * 4..i * 4 + 4].copy_from_slice(&x.to_le_bytes());
        }
    }

    /// IPC_SET: uid, gid and mode of the ipc64_perm at `buf`.
    pub(crate) fn set(&mut self, p: &Process, buf: u64) -> R<()> {
        let d: [u32; 6] = read_val(&p.mem, buf)?;
        (self.uid, self.gid) = (d[1], d[2]);
        self.mode = self.mode & !0o777 | d[5] & 0o777;
        Ok(())
    }
}

/// The access that the mode bits of a get call ask for.
pub(crate) fn asked(flags: u64) -> u32 {
    ((flags >> 6 | flags >> 3 | flags) & 7) as u32
}

impl G {
    /// An id for entry `idx` of a table of `n`.
    pub(crate) fn new_id(&mut self, idx: usize, n: usize) -> i32 {
        self.t.generation = self.t.generation.wrapping_add(1);
        let times = i32::MAX as usize / n; // the id stays positive
        ((self.t.generation as usize % times + 1) * n + idx) as i32
    }

    fn set(&self, id: i32) -> R<usize> {
        let i = (id & 0x7f) as usize;
        (id > 0 && self.t.sets[i].p.id == id)
            .then_some(i)
            .ok_or(EINVAL)
    }

    fn queue(&self, id: i32) -> R<usize> {
        let i = id as usize % QUEUES;
        (id > 0 && self.t.queues[i].p.id == id)
            .then_some(i)
            .ok_or(EINVAL)
    }

    /// The first `n` free semaphores in a row.
    fn room(&self, n: usize) -> Option<usize> {
        let mut used: Vec<(usize, usize)> = self
            .t
            .sets
            .iter()
            .filter(|s| s.p.id != 0)
            .map(|s| (s.off as usize, s.n as usize))
            .collect();
        used.sort();
        let mut at = 0;
        for (off, len) in used {
            if off - at >= n {
                break;
            }
            at = off + len;
        }
        (at + n <= SEMS).then_some(at)
    }

    /// Does all of `ops`, or none: Err(Ok(key)) = the call has to wait under `key`.
    fn try_ops(&mut self, i: usize, ops: &[(u32, i32, u16)], pid: u32) -> Result<(), R<u64>> {
        let (id, off) = (self.t.sets[i].p.id, self.t.sets[i].off as usize);
        let old: Vec<i32> = ops
            .iter()
            .map(|o| self.t.sems[off + o.0 as usize].val)
            .collect();
        let mut stop = None;
        for &(num, op, flags) in ops {
            let v = &mut self.t.sems[off + num as usize].val;
            let wait = if op == 0 { *v != 0 } else { *v + op < 0 };
            if wait {
                let nb = flags as u64 & IPC_NOWAIT != 0;
                let key = sem_key(id, num, op == 0);
                stop = Some(if nb { Err(EAGAIN) } else { Ok(key) });
            } else if *v + op > SEMVMX {
                stop = Some(Err(ERANGE));
            } else {
                *v += op;
                continue;
            }
            break;
        }
        let me = std::process::id();
        if stop.is_none() {
            for &(num, op, _) in ops.iter().filter(|o| o.1 != 0 && o.2 & SEM_UNDO != 0) {
                let mine = |u: &Undo| u.winpid == me && u.id == id && u.num == num;
                let u = &mut self.t.undo;
                let Some(k) = u
                    .iter()
                    .position(mine)
                    .or_else(|| u.iter().position(|u| u.id == 0))
                else {
                    stop = Some(Err(ENOSPC));
                    break;
                };
                let adj = if u[k].id == 0 { 0 } else { u[k].adj };
                u[k] = Undo {
                    winpid: me,
                    id,
                    num,
                    adj: adj - op,
                };
            }
        }
        if let Some(s) = stop {
            // backwards: a semaphore may be named twice
            for (o, v) in ops.iter().zip(old).rev() {
                self.t.sems[off + o.0 as usize].val = v;
            }
            return Err(s);
        }
        for o in ops {
            self.t.sems[off + o.0 as usize].pid = pid;
        }
        self.t.sets[i].otime = now();
        Ok(())
    }

    /// Takes back what processes that are `gone` did with SEM_UNDO; the keys to wake.
    fn undo(&mut self, gone: impl Fn(u32) -> bool) -> Vec<u64> {
        let mut keys = Vec::new();
        for k in 0..UNDOS {
            let u = self.t.undo[k];
            if u.id == 0 || !gone(u.winpid) {
                continue;
            }
            self.t.undo[k].id = 0;
            if let Ok(i) = self.set(u.id) {
                let s = &mut self.t.sems[self.t.sets[i].off as usize + u.num as usize];
                s.val = (s.val + u.adj).clamp(0, SEMVMX);
                keys.extend([false, true].map(|z| sem_key(u.id, u.num, z)));
            }
        }
        keys
    }

    fn forget_undo(&mut self, id: i32, num: Option<u32>) {
        for u in self.t.undo.iter_mut() {
            if u.id == id && num.is_none_or(|n| n == u.num) {
                u.id = 0;
            }
        }
    }

    fn region(&mut self, i: usize) -> &mut [u8] {
        // SAFETY: committed by msgget; ours while we hold the mutex.
        unsafe {
            std::slice::from_raw_parts_mut((self.s.view + DATA + i * REGION) as *mut u8, REGION)
        }
    }
}

/// The child `winpid` has ended (called before its parent can know).
pub fn gone(p: &Process, winpid: u32) {
    if SH.get().is_none() {
        let host = String::from_utf8_lossy(&p.hostname);
        let name = engine_vfs::sandbox::wide(format!("Local\\winlinux-sysvipc-{host}"));
        // SAFETY: only asks whether the container uses SysV IPC at all.
        unsafe {
            let h = OpenFileMappingW(FILE_MAP_READ, 0, name.as_ptr());
            if h.is_null() {
                return;
            }
            CloseHandle(h);
        }
    }
    let keys = lock(p).map(|mut g| {
        g.attach(winpid, winpid, &[]);
        g.undo(|w| w == winpid)
    });
    wake(p, keys.unwrap_or_default());
}

/// Repeats `step` until it does not say Err(Ok(key)) = "wait under `key`".
pub(crate) fn block<T>(
    p: &Process,
    deadline: Option<Instant>,
    late: i32,
    mut step: impl FnMut() -> Result<T, R<u64>>,
) -> R<T> {
    let mut slot: Option<(u64, crate::futex_shared::Entry)> = None;
    loop {
        let key = match step() {
            Ok(v) => return Ok(v),
            Err(Err(e)) => return Err(e),
            Err(Ok(key)) => key,
        };
        if slot.as_ref().is_none_or(|(k, e)| *k != key || e.woken()) {
            drop(slot.take());
            slot = crate::futex_shared::table(&p.hostname).and_then(|t| Some((key, t.enter(key)?)));
            if slot.is_some() {
                continue; // look again: it may have changed before we were in the table
            }
        }
        if p.signal_pending() {
            return Err(EINTR);
        }
        let t = Instant::now();
        if deadline.is_some_and(|d| t >= d) {
            return Err(late);
        }
        // Now and then without a wake-up: processes that died without a parent of ours.
        let look = t + Duration::from_millis(if slot.is_some() { 500 } else { 5 });
        let ev = slot.as_ref().map(|(_, e)| e.event());
        crate::waiter::sleep_or_look(ev.as_slice(), deadline, Some(look));
    }
}

// ---------------------------------------------------------------- semaphores

pub fn semget(p: &Process, key: i32, n: i32, flags: u64) -> R<u64> {
    if !(0..=32000).contains(&n) {
        return Err(EINVAL);
    }
    let c = p.cred.lock().unwrap().clone();
    let mut g = lock(p)?;
    if key != 0 {
        if let Some(s) = g.t.sets.iter().find(|s| s.p.id != 0 && s.p.key == key) {
            if flags & (IPC_CREAT | IPC_EXCL) == IPC_CREAT | IPC_EXCL {
                return Err(EEXIST);
            }
            if n as u32 > s.n {
                return Err(EINVAL);
            }
            s.p.may(&c, asked(flags))?;
            return Ok(s.p.id as u64);
        }
        if flags & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    if n == 0 {
        return Err(EINVAL);
    }
    let i = g.t.sets.iter().position(|s| s.p.id == 0).ok_or(ENOSPC)?;
    let off = g.room(n as usize).ok_or(ENOSPC)?;
    g.t.sems[off..off + n as usize].fill(Sem { val: 0, pid: 0 });
    let id = g.new_id(i, SETS);
    g.t.sets[i] = Set {
        p: Perm::new(id, key, flags, p),
        off: off as u32,
        n: n as u32,
        otime: 0,
        ctime: now(),
    };
    Ok(id as u64)
}

/// semop and semtimedop.
pub fn semop(p: &Process, id: i32, sops: u64, n: u64, timeout: Option<Duration>) -> R<u64> {
    if n == 0 {
        return Err(EINVAL);
    }
    if n > 500 {
        return Err(E2BIG);
    }
    let raw = copy(&p.mem, sops, n as usize * 6)?;
    let two = |c: &[u8], i: usize| u16::from_le_bytes([c[i], c[i + 1]]);
    let op = |c: &[u8]| (two(c, 0) as u32, two(c, 2) as i16 as i32, two(c, 4));
    let ops: Vec<(u32, i32, u16)> = raw.chunks(6).map(op).collect();
    let c = p.cred.lock().unwrap().clone();
    let alter = ops.iter().any(|o| o.1 != 0);
    {
        let g = lock(p)?;
        let s = &g.t.sets[g.set(id)?];
        if ops.iter().any(|o| o.0 >= s.n) {
            return Err(EFBIG);
        }
        s.p.may(&c, if alter { 2 } else { 4 })?;
    }
    let deadline = crate::signal::deadline(timeout);
    block(p, deadline, EAGAIN, || {
        let (r, mut keys) = {
            let mut g = lock(p).map_err(Err)?;
            let keys = g.undo(|w| w != std::process::id() && !crate::proctab::alive(w));
            let i = g.set(id).map_err(|_| Err(EIDRM))?;
            (g.try_ops(i, &ops, p.pid), keys)
        };
        if r.is_ok() {
            let changed = ops.iter().filter(|o| o.1 != 0);
            keys.extend(changed.map(|o| sem_key(id, o.0, o.1 < 0)));
        }
        wake(p, keys);
        r
    })?;
    Ok(0)
}

pub fn semctl(p: &Process, id: i32, num: i32, cmd: u64, arg: u64) -> R<u64> {
    let m = &p.mem;
    let cmd = cmd & !0x100; // IPC_64
    let c = p.cred.lock().unwrap().clone();
    let mut g = lock(p)?;
    if cmd == 3 || cmd == 19 {
        // IPC_INFO, SEM_INFO: struct seminfo; the highest index in use
        let used = || g.t.sets.iter().filter(|s| s.p.id != 0);
        let (sets, sems) = match cmd {
            3 => (20, SEMVMX),
            _ => (used().count() as i32, used().map(|s| s.n as i32).sum()),
        };
        let big = 1_024_000_000;
        write_val(
            m,
            arg,
            &[big, 32000, big, big, 32000, 500, 500, sets, SEMVMX, sems],
        )?;
        return Ok(g.t.sets.iter().rposition(|s| s.p.id != 0).unwrap_or(0) as u64);
    }
    let i = match cmd {
        // the index, or an id: Linux takes the index part of what it gets
        18 | 20 => Some(id as usize % SETS)
            .filter(|&i| id >= 0 && g.t.sets[i].p.id != 0)
            .ok_or(EINVAL)?,
        _ => g.set(id)?,
    };
    let s = g.t.sets[i];
    let one = || {
        let ok = (0..s.n as i32).contains(&num);
        ok.then_some(s.off as usize + num as usize).ok_or(EINVAL)
    };
    let all = s.off as usize..(s.off + s.n) as usize;
    let both = |n: u32| [false, true].map(|z| sem_key(id, n, z));
    match cmd {
        0 => {
            s.p.owned(&c)?;
            g.t.sets[i].p.id = 0;
            g.forget_undo(id, None);
            drop(g);
            wake(p, (0..s.n).flat_map(both));
        }
        1 => {
            s.p.owned(&c)?;
            g.t.sets[i].p.set(p, arg)?;
            g.t.sets[i].ctime = now();
        }
        2 | 18 | 20 => {
            if cmd != 20 {
                s.p.may(&c, 4)?;
            }
            let mut d = [0u8; 104];
            s.p.put(&mut d);
            // x86-64 has a word of padding after each time, asm-generic (arm64) has none
            let (at, size) = if engine_cpu::a64::active() {
                ([48, 56, 64], 88)
            } else {
                ([48, 64, 80], 104)
            };
            for (at, v) in at.into_iter().zip([s.otime, s.ctime, s.n as u64]) {
                d[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
            write(m, arg, &d[..size])?;
            return Ok(if cmd == 2 { 0 } else { s.p.id as u64 });
        }
        11 | 12 | 14 | 15 => {
            let k = one()?;
            s.p.may(&c, 4)?;
            let waiting = |zero| {
                let t = crate::futex_shared::table(&p.hostname);
                t.map_or(0, |t| t.count(sem_key(id, num as u32, zero)))
            };
            return Ok(match cmd {
                11 => g.t.sems[k].pid as u64,
                12 => g.t.sems[k].val as u64,
                _ => waiting(cmd == 15),
            });
        }
        13 => {
            s.p.may(&c, 4)?;
            let v: Vec<u8> = g.t.sems[all]
                .iter()
                .flat_map(|s| (s.val as u16).to_le_bytes())
                .collect();
            write(m, arg, &v)?;
        }
        16 => {
            let k = one()?;
            if !(0..=SEMVMX).contains(&(arg as i32)) {
                return Err(ERANGE);
            }
            s.p.may(&c, 2)?;
            g.t.sems[k] = Sem {
                val: arg as i32,
                pid: p.pid,
            };
            g.forget_undo(id, Some(num as u32));
            g.t.sets[i].ctime = now();
            drop(g);
            wake(p, both(num as u32));
        }
        17 => {
            s.p.may(&c, 2)?;
            let v = copy(m, arg, s.n as usize * 2)?;
            let v: Vec<i32> = v
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]) as i32)
                .collect();
            if v.iter().any(|v| *v > SEMVMX) {
                return Err(ERANGE);
            }
            for (x, val) in g.t.sems[all].iter_mut().zip(v) {
                *x = Sem { val, pid: p.pid };
            }
            g.forget_undo(id, None);
            g.t.sets[i].ctime = now();
            drop(g);
            wake(p, (0..s.n).flat_map(both));
        }
        _ => return Err(EINVAL),
    }
    Ok(0)
}

// ---------------------------------------------------------------- message queues

pub fn msgget(p: &Process, key: i32, flags: u64) -> R<u64> {
    let c = p.cred.lock().unwrap().clone();
    let mut g = lock(p)?;
    if key != 0 {
        if let Some(q) = g.t.queues.iter().find(|q| q.p.id != 0 && q.p.key == key) {
            if flags & (IPC_CREAT | IPC_EXCL) == IPC_CREAT | IPC_EXCL {
                return Err(EEXIST);
            }
            q.p.may(&c, asked(flags))?;
            return Ok(q.p.id as u64);
        }
        if flags & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    let i = g.t.queues.iter().position(|q| q.p.id == 0).ok_or(ENOSPC)?;
    let at = g.s.view + DATA + i * REGION;
    // SAFETY: commits this queue's part of our own view (again is fine).
    if unsafe { VirtualAlloc(at as _, REGION, MEM_COMMIT, PAGE_READWRITE) }.is_null() {
        return Err(ENOMEM);
    }
    let id = g.new_id(i, QUEUES);
    g.t.queues[i] = Queue {
        p: Perm::new(id, key, flags, p),
        used: 0,
        qnum: 0,
        cbytes: 0,
        qbytes: MSGMNB,
        lspid: 0,
        lrpid: 0,
        stime: 0,
        rtime: 0,
        ctime: now(),
    };
    Ok(id as u64)
}

pub fn msgsnd(p: &Process, id: i32, msg: u64, size: u64, flags: u64) -> R<u64> {
    let kind: i64 = read_val(&p.mem, msg)?;
    if size > MSGMAX as u64 || id < 0 || kind < 1 {
        return Err(EINVAL);
    }
    let size = size as usize;
    let data = copy(&p.mem, msg + 8, size)?;
    let c = p.cred.lock().unwrap().clone();
    let mut first = true;
    block(p, crate::signal::deadline(None), EAGAIN, || {
        let mut g = lock(p).map_err(Err)?;
        let i = g
            .queue(id)
            .map_err(|e| Err(if first { e } else { EIDRM }))?;
        first = false;
        let q = g.t.queues[i];
        q.p.may(&c, 2).map_err(Err)?;
        let (at, len) = (q.used as usize, 16 + size.next_multiple_of(8));
        if q.cbytes + size as u64 > q.qbytes || q.qnum + 1 > q.qbytes || at + len > REGION {
            let nb = flags & IPC_NOWAIT != 0;
            return Err(if nb {
                Err(EAGAIN)
            } else {
                Ok(msg_key(id, true))
            });
        }
        let r = &mut g.region(i)[at..at + len];
        r[..8].copy_from_slice(&kind.to_le_bytes());
        r[8..16].copy_from_slice(&(size as u64).to_le_bytes());
        r[16..16 + size].copy_from_slice(&data);
        let q = &mut g.t.queues[i];
        q.used += len as u32;
        q.qnum += 1;
        q.cbytes += size as u64;
        (q.lspid, q.stime) = (p.pid, now());
        Ok(())
    })?;
    wake(p, [msg_key(id, false)]);
    Ok(0)
}

pub fn msgrcv(p: &Process, id: i32, msg: u64, size: u64, want: i64, flags: u64) -> R<u64> {
    // MSG_COPY: the `want`th message stays in the queue
    let copy = flags & 0o40000 != 0;
    if id < 0
        || size > i64::MAX as u64
        || copy && (flags & MSG_EXCEPT != 0 || flags & IPC_NOWAIT == 0)
    {
        return Err(EINVAL);
    }
    let c = p.cred.lock().unwrap().clone();
    let mut first = true;
    let (kind, data) = block(p, crate::signal::deadline(None), ENOMSG, || {
        let mut g = lock(p).map_err(Err)?;
        let i = g
            .queue(id)
            .map_err(|e| Err(if first { e } else { EIDRM }))?;
        first = false;
        let q = g.t.queues[i];
        q.p.may(&c, 4).map_err(Err)?;
        let r = &mut g.region(i)[..q.used as usize];
        let word = |r: &[u8], at: usize| i64::from_le_bytes(r[at..at + 8].try_into().unwrap());
        // (type, offset) of the message to take
        let mut best: Option<(i64, usize)> = None;
        let (mut at, mut nth) = (0, 0);
        while at < r.len() {
            let (k, n) = (word(r, at), word(r, at + 8) as usize);
            let fits = match want {
                _ if copy => nth == want,
                0 => true,
                1.. if flags & MSG_EXCEPT != 0 => k != want,
                1.. => k == want,
                _ => k as u64 <= want.unsigned_abs(),
            };
            if fits && best.is_none_or(|b| want < 0 && k < b.0) {
                best = Some((k, at));
            }
            at += 16 + n.next_multiple_of(8);
            nth += 1;
        }
        let Some((k, at)) = best else {
            let nb = flags & IPC_NOWAIT != 0;
            return Err(if nb {
                Err(ENOMSG)
            } else {
                Ok(msg_key(id, false))
            });
        };
        let n = word(r, at + 8) as usize;
        if n as u64 > size && flags & MSG_NOERROR == 0 {
            return Err(Err(E2BIG));
        }
        let data = r[at + 16..at + 16 + n.min(size as usize)].to_vec();
        if copy {
            return Ok((k, data));
        }
        let len = 16 + n.next_multiple_of(8);
        r.copy_within(at + len.., at);
        let q = &mut g.t.queues[i];
        q.used -= len as u32;
        q.qnum -= 1;
        q.cbytes -= n as u64;
        (q.lrpid, q.rtime) = (p.pid, now());
        Ok((k, data))
    })?;
    wake(p, [msg_key(id, true)]);
    write_val(&p.mem, msg, &kind)?;
    write(&p.mem, msg + 8, &data)?;
    Ok(data.len() as u64)
}

pub fn msgctl(p: &Process, id: i32, cmd: u64, buf: u64) -> R<u64> {
    let m = &p.mem;
    let cmd = cmd & !0x100; // IPC_64
    let c = p.cred.lock().unwrap().clone();
    let g = lock(p)?;
    if cmd == 3 || cmd == 12 {
        // IPC_INFO, MSG_INFO: struct msginfo; the highest index in use
        let used = || g.t.queues.iter().filter(|q| q.p.id != 0);
        let (pool, map, tql) = match cmd {
            3 => (512_000, 16384, 16384),
            _ => (
                used().count() as i32,
                used().map(|q| q.qnum as i32).sum(),
                used().map(|q| q.cbytes as i32).sum(),
            ),
        };
        let max = (MSGMAX as i32, MSGMNB as i32);
        write_val(
            m,
            buf,
            &[pool, map, max.0, max.1, QUEUES as i32, 16, tql, 0xffff],
        )?;
        return Ok(g.t.queues.iter().rposition(|q| q.p.id != 0).unwrap_or(0) as u64);
    }
    let i = match cmd {
        11 | 13 => Some(id as usize % QUEUES)
            .filter(|&i| id >= 0 && g.t.queues[i].p.id != 0)
            .ok_or(EINVAL)?,
        _ => g.queue(id)?,
    };
    let q = g.t.queues[i];
    match cmd {
        0 => {
            q.p.owned(&c)?;
            g.t.queues[i].p.id = 0;
        }
        1 => {
            let qbytes: u64 = read_val(m, buf + 88)?;
            q.p.owned(&c)?;
            const CAP_SYS_RESOURCE: u32 = 24;
            if qbytes > MSGMNB && !c.cap(CAP_SYS_RESOURCE) {
                return Err(EPERM);
            }
            g.t.queues[i].p.set(p, buf)?;
            g.t.queues[i].qbytes = qbytes;
            g.t.queues[i].ctime = now();
        }
        2 | 11 | 13 => {
            if cmd != 13 {
                q.p.may(&c, 4)?;
            }
            let mut d = [0u8; 120];
            q.p.put(&mut d);
            let pids = q.lspid as u64 | (q.lrpid as u64) << 32;
            let v = [q.stime, q.rtime, q.ctime, q.cbytes, q.qnum, q.qbytes, pids];
            for (n, x) in v.iter().enumerate() {
                d[48 + n * 8..56 + n * 8].copy_from_slice(&x.to_le_bytes());
            }
            write(m, buf, &d)?;
            return Ok(if cmd == 2 { 0 } else { q.p.id as u64 });
        }
        _ => return Err(EINVAL),
    }
    drop(g);
    wake(p, [false, true].map(|s| msg_key(id, s))); // removed, or more room
    Ok(0)
}

/// /proc/sysvipc/{msg,sem,shm}
pub(crate) fn proc(what: &[u8], host: &[u8]) -> Option<String> {
    let mut o = match what {
        b"shm" => return Some(crate::sysvshm::proc_shm(host)),
        b"msg" => String::from(
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  \
             cgid      stime      rtime      ctime\n",
        ),
        b"sem" => String::from(
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
        ),
        _ => return None,
    };
    let Ok(g) = lock_host(host) else {
        return Some(o);
    };
    let who = |p: &Perm| format!("{:5} {:5} {:5} {:5}", p.uid, p.gid, p.cuid, p.cgid);
    let start = |p: &Perm| format!("{:10} {:10}  {:4o}", p.key, p.id, p.mode);
    if what == b"msg" {
        for q in g.t.queues.iter().filter(|q| q.p.id != 0) {
            o += &format!(
                "{}  {:10} {:10} {:5} {:5} {} {:10} {:10} {:10}\n",
                start(&q.p),
                q.cbytes,
                q.qnum,
                q.lspid,
                q.lrpid,
                who(&q.p),
                q.stime,
                q.rtime,
                q.ctime
            );
        }
    } else {
        for s in g.t.sets.iter().filter(|s| s.p.id != 0) {
            let (a, b) = (start(&s.p), who(&s.p));
            o += &format!("{a} {:10} {b} {:10} {:10}\n", s.n, s.otime, s.ctime);
        }
    }
    Some(o)
}

/// semop (65), semtimedop (220)
pub(crate) fn sys_semop(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let t = nr == 220 && a[3] != 0;
    let t = t.then(|| read_ts(p, a[3])).transpose()?;
    ok(crate::sysvipc::semop(
        p,
        a[0] as i32,
        a[1],
        a[2] & 0xffff_ffff,
        t,
    )?)
}

pub(crate) fn sys_semctl(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    ok(crate::sysvipc::semctl(
        p,
        a[0] as i32,
        a[1] as i32,
        a[2],
        a[3],
    )?)
}

pub(crate) fn sys_msgrcv(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    ok(crate::sysvipc::msgrcv(
        p,
        a[0] as i32,
        a[1],
        a[2],
        a[3] as i64,
        a[4],
    )?)
}
