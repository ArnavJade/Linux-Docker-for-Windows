//! SysV shared memory (shmget/shmat/shmdt/shmctl), needed by postgres.
//! The segment table is part of the locked tables of sysvipc.rs. The pages of a segment are
//! a named section `Local\winlinux-sysv-<container>-<id>`, which the container's init keeps
//! open until the segment goes away: after IPC_RMID, when nobody has it attached any more.
//! Who has it attached is in `Tables::rows`: written by shmat, shmdt, munmap and exec for
//! the process itself, by fork for the child, and taken out by the parent of a process that
//! ended (or by the next caller here, for processes without a parent of ours).
//! shortcuts: nattch counts attachments, not VMAs (a partial munmap or mprotect does not
//! raise it); SHM_HUGETLB is refused, as there are no huge pages.
use crate::guest::{write, write_val};
use crate::sysvipc::{G, Perm, asked, keep, lock, lock_host, now, unkeep};
use crate::{Process, R};
use engine_abi::errno::*;
use engine_cpu::mem::{At, PAGE, page_down, page_up};
use engine_vfs::named::{CreateFileMappingW, OpenFileMappingW};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;

/// SHMMNI
pub(crate) const SEGS: usize = 4096;
pub(crate) const ROWS: usize = 4096;
/// SHMMAX and SHMALL
pub(crate) const MAX: u64 = u64::MAX - (1 << 24);

const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const SHM_HUGETLB: u64 = 0o4000;
const SHM_RDONLY: u64 = 0o10000;
const SHM_RND: u64 = 0o20000;
const SHM_REMAP: u64 = 0o40000;
const SHM_EXEC: u64 = 0o100000;
/// Bits of `Perm::mode`: removed, but still attached; SHM_LOCK.
const DEST: u32 = 0o1000;
const SHM_LOCKED: u32 = 0o2000;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Seg {
    pub(crate) p: Perm,
    cpid: u32,
    lpid: u32,
    size: u64,
    atime: u64,
    dtime: u64,
    ctime: u64,
    /// The handle in init that keeps the section.
    kept: u64,
}

/// Process `winpid` has segment `id` attached `n` times; `id` 0 = a free row.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Row {
    winpid: u32,
    id: i32,
    n: u32,
}

/// The segments that this process has attached, as `rows` has them.
static MINE: Mutex<Vec<i32>> = Mutex::new(Vec::new());

fn section_name(host: &[u8], id: i32) -> Vec<u16> {
    let host = String::from_utf8_lossy(host);
    engine_vfs::sandbox::wide(format!("Local\\winlinux-sysv-{host}-{id}"))
}

impl G {
    fn seg(&self, id: i32) -> R<usize> {
        let i = id as usize % SEGS;
        (id > 0 && self.t.segs[i].p.id == id)
            .then_some(i)
            .ok_or(EINVAL)
    }

    fn nattch(&self, id: i32) -> u64 {
        let of = self.t.rows.iter().filter(|r| r.id == id);
        of.map(|r| r.n as u64).sum()
    }

    /// Process `winpid` (`pid` in the container) now has just `ids` attached.
    pub(crate) fn attach(&mut self, winpid: u32, pid: u32, ids: &[i32]) {
        let mut want: Vec<(i32, u32)> = Vec::new();
        for &id in ids {
            match want.iter_mut().find(|w| w.0 == id) {
                Some(w) => w.1 += 1,
                None => want.push((id, 1)),
            }
        }
        let mut changed = Vec::new();
        for r in self.t.rows.iter_mut() {
            if r.id == 0 || r.winpid != winpid {
                continue;
            }
            let n = match want.iter().position(|w| w.0 == r.id) {
                Some(k) => want.swap_remove(k).1,
                None => 0,
            };
            if n != r.n {
                changed.push((r.id, n > r.n));
                r.n = n;
            }
            if n == 0 {
                r.id = 0;
            }
        }
        for (id, n) in want {
            // shortcut: with 4096 rows in use an attachment is not counted
            if let Some(r) = self.t.rows.iter_mut().find(|r| r.id == 0) {
                *r = Row { winpid, id, n };
                changed.push((id, true));
            }
        }
        for (id, more) in changed {
            let Ok(i) = self.seg(id) else { continue };
            let s = &mut self.t.segs[i];
            s.lpid = pid;
            *(if more { &mut s.atime } else { &mut s.dtime }) = now();
            if !more && s.p.mode & DEST != 0 && self.nattch(id) == 0 {
                self.destroy(i);
            }
        }
    }

    fn destroy(&mut self, i: usize) {
        unkeep(self.t.segs[i].kept as usize);
        self.t.segs[i].p.id = 0;
    }

    /// Forgets processes that ended without a parent that told us.
    fn prune(&mut self) {
        let mut pids: Vec<u32> = (self.t.rows.iter())
            .filter(|r| r.id != 0)
            .map(|r| r.winpid)
            .collect();
        pids.sort();
        pids.dedup();
        for w in pids {
            if w != std::process::id() && !crate::proctab::alive(w) {
                self.attach(w, w, &[]);
            }
        }
    }
}

/// The tables with only live processes in them.
fn table(p: &Process) -> R<G> {
    let mut g = lock(p)?;
    g.prune();
    Ok(g)
}

/// After a call that may have unmapped a segment.
pub(crate) fn sync(p: &Process) {
    let mut mine = MINE.lock().unwrap();
    if mine.is_empty() {
        return;
    }
    let now = p.mem.attached(false);
    if *mine != now
        && let Ok(mut g) = lock(p)
    {
        g.attach(std::process::id(), p.pid, &now);
        *mine = now;
    }
}

/// fork: the child `winpid` has what we have.
pub(crate) fn forked(p: &Process, winpid: u32) {
    if MINE.lock().unwrap().is_empty() {
        return;
    }
    if let Ok(mut g) = lock(p) {
        g.attach(winpid, winpid, &p.mem.attached(true));
    }
}

/// In that child, when its memory is there.
pub(crate) fn inherited(p: &Process) {
    *MINE.lock().unwrap() = p.mem.attached(false);
}

/// shmget(key, size, flags)
pub fn shmget(p: &Process, key: i32, size: u64, flags: u64) -> R<u64> {
    let c = p.cred.lock().unwrap().clone();
    let mut g = table(p)?;
    if key != 0 {
        if let Some(s) = g.t.segs.iter().find(|s| s.p.id != 0 && s.p.key == key) {
            if flags & (IPC_CREAT | IPC_EXCL) == IPC_CREAT | IPC_EXCL {
                return Err(EEXIST);
            }
            if size > s.size {
                return Err(EINVAL);
            }
            s.p.may(&c, asked(flags))?;
            return Ok(s.p.id as u64);
        }
        if flags & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    if size == 0 || size > MAX {
        return Err(EINVAL);
    }
    if flags & SHM_HUGETLB != 0 {
        return Err(ENOMEM);
    }
    let i = g.t.segs.iter().position(|s| s.p.id == 0).ok_or(ENOSPC)?;
    let id = g.new_id(i, SEGS);
    let len = page_up(size);
    // SAFETY: a named pagefile section; the handle goes to `keep`.
    let h = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            engine_vfs::sandbox::private(),
            PAGE_EXECUTE_READWRITE,
            (len >> 32) as u32,
            len as u32,
            section_name(&p.hostname, id).as_ptr(),
        )
    };
    if h.is_null() {
        return Err(ENOMEM);
    }
    let mut kept = keep(h);
    if kept == 0 {
        kept = h as usize; // we are init
    } else {
        // SAFETY: our own handle; init has one now.
        unsafe { CloseHandle(h) };
    }
    g.t.segs[i] = Seg {
        p: Perm::new(id, key, flags, p),
        cpid: p.pid,
        lpid: 0,
        size,
        atime: 0,
        dtime: 0,
        ctime: now(),
        kept: kept as u64,
    };
    Ok(id as u64)
}

/// shmat(id, addr, flags) -> guest address
pub fn shmat(p: &Process, id: i32, addr: u64, flags: u64) -> R<u64> {
    let at = match page_down(addr) {
        _ if !addr.is_multiple_of(PAGE) && flags & SHM_RND == 0 => return Err(EINVAL),
        0 if flags & SHM_REMAP != 0 => return Err(EINVAL),
        0 => At::Any,
        a if flags & SHM_REMAP != 0 => At::Fixed(a),
        a => At::NoReplace(a),
    };
    let (ro, exec) = (flags & SHM_RDONLY != 0, flags & SHM_EXEC != 0);
    let c = p.cred.lock().unwrap().clone();
    let mut mine = MINE.lock().unwrap();
    let mut g = table(p)?;
    let i = g.seg(id)?;
    let s = g.t.segs[i];
    s.p.may(&c, 4 | if ro { 0 } else { 2 } | exec as u32)?;
    let access = if ro {
        FILE_MAP_READ | FILE_MAP_EXECUTE
    } else {
        crate::shm::ACCESS_ALL
    };
    // SAFETY: opening the named section; the Object takes ownership of the handle.
    let h = unsafe { OpenFileMappingW(access, 0, section_name(&p.hostname, id).as_ptr()) };
    if h.is_null() {
        return Err(ENOMEM);
    }
    let size = page_up(s.size);
    let obj = std::sync::Arc::new(engine_cpu::section::Object {
        handle: h as usize,
        ino: 0,
        id: id as u64, // in every process, and no `new_id` is that small
        size,
        write: !ro,
        exec: true,
        image: false,
    });
    let prot = 1 | if ro { 0 } else { 2 } | if exec { 4 } else { 0 };
    let name = format!("/SYSV{:08x} (deleted)", s.p.key as u32);
    let at = p
        .mem
        .map_shared(at, size, prot, &obj, 0, &name)
        .map_err(|e| if e == EEXIST { EINVAL } else { e })?;
    p.mem.set_shm(at, id);
    *mine = p.mem.attached(false);
    g.attach(std::process::id(), p.pid, &mine);
    Ok(at)
}

/// shmdt(addr)
pub fn shmdt(p: &Process, addr: u64) -> R<u64> {
    p.mem.detach(addr)?.ok_or(EINVAL)?;
    sync(p);
    Ok(0)
}

/// shmctl(id, cmd, buf)
pub fn shmctl(p: &Process, id: i32, cmd: u64, buf: u64) -> R<u64> {
    let c = p.cred.lock().unwrap().clone();
    let mut g = table(p)?;
    let cmd = cmd & !0x100; // IPC_64
    if cmd == 3 || cmd == 14 {
        let used = || g.t.segs.iter().filter(|s| s.p.id != 0);
        if cmd == 3 {
            // IPC_INFO: struct shminfo (shmmax, shmmin, shmmni, shmseg, shmall)
            let n = SEGS as u64;
            write_val(&p.mem, buf, &[MAX, 1, n, n, MAX, 0, 0, 0, 0])?;
        } else {
            // SHM_INFO: struct shm_info
            let pages = used().map(|s| page_up(s.size) / PAGE).sum();
            write_val(&p.mem, buf, &[used().count() as u64, pages, pages, 0, 0, 0])?;
        }
        return Ok(g.t.segs.iter().rposition(|s| s.p.id != 0).unwrap_or(0) as u64);
    }
    let i = match cmd {
        13 | 15 => Some(id as usize % SEGS)
            .filter(|&i| id >= 0 && g.t.segs[i].p.id != 0)
            .ok_or(EINVAL)?,
        _ => g.seg(id)?,
    };
    let s = g.t.segs[i];
    match cmd {
        0 => {
            // IPC_RMID
            s.p.owned(&c)?;
            if g.nattch(id) == 0 {
                g.destroy(i);
            } else {
                g.t.segs[i].p.key = 0;
                g.t.segs[i].p.mode |= DEST;
            }
        }
        1 => {
            // IPC_SET
            s.p.owned(&c)?;
            g.t.segs[i].p.set(p, buf)?;
            g.t.segs[i].ctime = now();
        }
        2 | 13 | 15 => {
            // IPC_STAT, SHM_STAT, SHM_STAT_ANY: struct shmid64_ds
            if cmd != 15 {
                s.p.may(&c, 4)?;
            }
            let mut d = [0u8; 112];
            s.p.put(&mut d);
            let pids = s.cpid as u64 | (s.lpid as u64) << 32;
            let v = [s.size, s.atime, s.dtime, s.ctime, pids, g.nattch(s.p.id)];
            for (d, v) in d[48..].chunks_mut(8).zip(v) {
                d.copy_from_slice(&v.to_le_bytes());
            }
            write(&p.mem, buf, &d)?;
            return Ok(if cmd == 2 { 0 } else { s.p.id as u64 });
        }
        11 | 12 => {
            // SHM_LOCK, SHM_UNLOCK: only noted
            const CAP_IPC_LOCK: u32 = 14;
            if !c.cap(CAP_IPC_LOCK) {
                let own = c.uid[1] == s.p.uid || c.uid[1] == s.p.cuid;
                if !own || cmd == 11 && crate::memory::lock_limit(p)? == 0 {
                    return Err(EPERM);
                }
            }
            let m = &mut g.t.segs[i].p.mode;
            *m = *m & !SHM_LOCKED | if cmd == 11 { SHM_LOCKED } else { 0 };
        }
        _ => return Err(EINVAL),
    }
    Ok(0)
}

/// /proc/sysvipc/shm
pub(crate) fn proc_shm(host: &[u8]) -> String {
    let mut o = String::from(
        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  \
         cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
    );
    let Ok(mut g) = lock_host(host) else { return o };
    g.prune();
    for s in g.t.segs.iter().filter(|s| s.p.id != 0) {
        let q = &s.p;
        o += &format!(
            "{:10} {:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} \
             {:21} {:21}\n",
            q.key,
            q.id,
            q.mode,
            s.size,
            s.cpid,
            s.lpid,
            g.nattch(q.id),
            q.uid,
            q.gid,
            q.cuid,
            q.cgid,
            s.atime,
            s.dtime,
            s.ctime,
            page_up(s.size),
            0
        );
    }
    o
}
