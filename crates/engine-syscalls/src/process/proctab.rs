//! Container-wide process table: a named pagefile section
//! `Local\winlinux-procs-<container id>` of fixed slots, one per live winlinux
//! process. It backs /proc/<pid> (ps, pgrep, pidof), process groups and sessions
//! (setpgid/setsid/getpgid/getsid, kill(-pgid), kill(0), kill(-1)) and the
//! console's foreground process group. Each process writes only its own slot
//! (setpgid also writes a child's pgid); readers check liveness through the
//! Windows process. An exited process keeps its row (a zombie, state Z) until
//! its parent reaps it or ends; `orphan` moves children to the nearest subreaper.
use crate::Process;
use engine_vfs::named::{CreateFileMappingW, OpenFileMappingW};
use engine_vfs::peer;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::SeqCst};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

const SLOTS: usize = 1024;
const CMDLINE: usize = 400;

#[repr(C)]
struct Slot {
    /// Linux pid; 0 = free.
    pid: AtomicU32,
    winpid: AtomicU32,
    ppid: AtomicU32,
    pgid: AtomicU32,
    sid: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    threads: AtomicU32,
    /// timer::mono() at start, in ns.
    start_ns: AtomicU64,
    comm: [AtomicU8; 16],
    cmdline_len: AtomicU32,
    cmdline: [AtomicU8; CMDLINE],
    /// Job-control event for the parent's wait4: seq << 16 | kind << 8 | sig
    /// (kind JOB_STOPPED / JOB_CONTINUED; 0 = none yet).
    job: AtomicU32,
    /// sched_setaffinity mask; 0 = all CPUs.
    affinity: AtomicU64,
    /// Real and saved uid (`uid` is the effective one): who may signal us.
    ruid: AtomicU32,
    suid: AtomicU32,
    /// Bits below.
    state: AtomicU32,
    /// Windows exit code, valid with EXITED.
    status: AtomicU32,
    /// nice + 20 | policy << 8 (see `Info::nice`).
    sched: AtomicU32,
    ioprio: AtomicU32,
    /// oom_score_adj (an i32).
    oom: AtomicU32,
    coredump: AtomicU32,
    /// Signals put into the process's mailbox, and those its listener has handed on.
    posted: AtomicU32,
    taken: AtomicU32,
}

/// The process has exited.
pub const EXITED: u32 = 1;
pub const SUBREAPER: u32 = 2;
/// The main thread sleeps in a blocking call.
pub(crate) const SLEEPING: u32 = 4;
/// Reparented: the new parent has not taken it yet (`take_orphans`).
const ORPHAN: u32 = 8;
/// Has done execve (setpgid by the parent is then EACCES).
pub const EXECED: u32 = 16;
/// For `NoNewPrivs:` and `Seccomp:` in status.
const NNP: u32 = 32;
const FILTERED: u32 = 64;
const STRICT: u32 = 128;
/// `sched` of a new process: nice 0, SCHED_OTHER.
const SCHED0: u32 = 20;
/// `coredump` of a new process: what Linux dumps by default.
const COREDUMP0: u32 = 0x33;
const _: () = assert!(size_of::<Slot>() == 512);

/// What the slot has no room for, in an array of its own: exe, cwd, root, limits
/// (`rlimit::save`), environ, credentials (`Cred::save`). shortcut: each is cut at its size here.
const EXTRA: [usize; 6] = [512, 512, 256, 256, 4096, 256];
/// The credentials' place in it.
const CRED: usize = 5;

#[repr(C)]
struct Extra {
    /// See `Info::sigs`.
    sigs: [AtomicU64; 3],
    len: [AtomicU32; 6],
    bytes: [AtomicU8; 512 + 512 + 256 + 256 + 4096 + 256],
}

/// Another process's /proc/<pid> data.
pub struct Files {
    pub exe: Vec<u8>,
    pub cwd: Vec<u8>,
    pub root: Vec<u8>,
    pub limits: Vec<u8>,
    pub environ: Vec<u8>,
}

/// A snapshot of one process's row.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub pid: u32,
    pub winpid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub gid: u32,
    pub threads: u32,
    pub start_ns: u64,
    pub comm: Vec<u8>,
    pub cmdline: Vec<u8>,
    /// See `Slot::job`.
    pub job: u32,
    pub ruid: u32,
    pub suid: u32,
    pub state: u32,
    pub status: u32,
    pub sched: u32,
    pub affinity: u64,
    pub ioprio: u32,
    pub oom: i32,
    pub coredump: u32,
    /// Full credentials: of the calling process, and of another one after `whole`.
    pub cred: Option<crate::Cred>,
    /// A thread's process, for its own files in task/; 0 = this is a process.
    pub tgid: u32,
    /// Blocked (by the main thread), ignored and caught signals: known as `cred` is.
    pub sigs: [u64; 3],
}

struct Table {
    slots: &'static [Slot],
    extra: &'static [Extra],
    tids: &'static AtomicU32,
    moves: &'static crate::moves::Moves,
    /// This process's slot.
    mine: AtomicU32,
}

thread_local! {
    /// The row of the task that this thread acts for (task.rs), else MAX.
    static TASK: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
}

impl Table {
    /// The row of the process that the calling thread belongs to.
    fn mine(&self) -> usize {
        match TASK.get() {
            u32::MAX => self.mine.load(SeqCst) as usize,
            i => i as usize,
        }
    }
}

/// The calling thread acts for the task `pid`.
pub(crate) fn be(pid: u32) {
    let row = |t: &Table| t.slots.iter().position(|s| s.pid.load(SeqCst) == pid);
    TASK.set(table().and_then(row).map_or(u32::MAX, |i| i as u32));
}

static TABLE: OnceLock<Option<Table>> = OnceLock::new();

fn table() -> Option<&'static Table> {
    TABLE.get()?.as_ref()
}

pub(crate) fn moves() -> Option<&'static crate::moves::Moves> {
    table().map(|t| t.moves)
}

fn put_bytes(dst: &[AtomicU8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    for (d, s) in dst.iter().zip(&src[..n]) {
        d.store(*s, SeqCst);
    }
    n
}

pub(crate) fn alive(winpid: u32) -> bool {
    let h = peer::open(winpid, peer::LOOK | peer::WAIT);
    // SAFETY: a live handle.
    h.is_some_and(|h| unsafe { WaitForSingleObject(h.0, 0) } == WAIT_TIMEOUT)
}

impl Slot {
    fn info(&self) -> Info {
        let get = |a: &[AtomicU8], n: usize| a[..n].iter().map(|b| b.load(SeqCst)).collect();
        let comm: Vec<u8> = get(&self.comm, 16);
        let clen = (self.cmdline_len.load(SeqCst) as usize).min(CMDLINE);
        // kill() makes a sleeping process runnable at once, before its listener has looked
        let woken = self.posted.load(SeqCst) != self.taken.load(SeqCst);
        let hide = if woken { SLEEPING } else { 0 };
        Info {
            pid: self.pid.load(SeqCst),
            winpid: self.winpid.load(SeqCst),
            ppid: self.ppid.load(SeqCst),
            pgid: self.pgid.load(SeqCst),
            sid: self.sid.load(SeqCst),
            uid: self.uid.load(SeqCst),
            gid: self.gid.load(SeqCst),
            threads: self.threads.load(SeqCst),
            start_ns: self.start_ns.load(SeqCst),
            comm: comm.split(|&b| b == 0).next().unwrap_or(&[]).to_vec(),
            cmdline: get(&self.cmdline, clen),
            job: self.job.load(SeqCst),
            ruid: self.ruid.load(SeqCst),
            suid: self.suid.load(SeqCst),
            state: self.state.load(SeqCst) & !hide,
            status: self.status.load(SeqCst),
            sched: self.sched.load(SeqCst),
            affinity: self.affinity.load(SeqCst),
            ioprio: self.ioprio.load(SeqCst),
            oom: self.oom.load(SeqCst) as i32,
            coredump: self.coredump.load(SeqCst),
            cred: None,
            tgid: 0,
            sigs: [0; 3],
        }
    }

    fn running(&self) -> bool {
        self.state.load(SeqCst) & EXITED == 0 && alive(self.winpid.load(SeqCst))
    }

    /// The row, if its process runs or is a zombie (else the slot is freed).
    fn live(&self, all: &[Slot]) -> Option<Info> {
        let pid = self.pid.load(SeqCst);
        if pid == 0 || pid == u32::MAX {
            return None;
        }
        // the pid seen above: the row may be freed meanwhile, and /proc would list a 0
        let mut i = Info { pid, ..self.info() };
        if i.state & EXITED == 0 && alive(i.winpid) {
            return Some(i);
        }
        // gone: a zombie as long as its parent runs
        let parent = all.iter().find(|s| s.pid.load(SeqCst) == i.ppid);
        if i.ppid != 0 && parent.is_some_and(Slot::running) {
            i.state = i.state & !SLEEPING | EXITED;
            i.threads = 1;
            i.cmdline.clear();
            return Some(i);
        }
        let _ = self.pid.compare_exchange(pid, 0, SeqCst, SeqCst);
        None
    }
}

fn section_name(host: &[u8]) -> Vec<u16> {
    format!("Local\\winlinux-procs-{}", String::from_utf8_lossy(host))
        .encode_utf16()
        .chain([0])
        .collect()
}

/// The live rows of container `host`, for a process outside it (`docker top`,
/// `docker resize`). Empty when the container does not run.
pub fn peek(host: &[u8]) -> Vec<Info> {
    let name = section_name(host);
    // SAFETY: a view of the whole named section, unmapped before return; all fields
    // are atomics (see `register`).
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, name.as_ptr());
        if h.is_null() {
            return Vec::new();
        }
        let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, SLOTS * size_of::<Slot>());
        let mut out = Vec::new();
        if !v.Value.is_null() {
            let slots = std::slice::from_raw_parts(v.Value as *const Slot, SLOTS);
            out.extend(slots.iter().filter_map(|s| s.live(slots)));
            UnmapViewOfFile(v);
        }
        CloseHandle(h);
        out.sort_by_key(|i| i.pid);
        out
    }
}

/// Opens (or creates) the table and claims this process's slot. Once per OS process.
pub fn register(p: &Process) {
    let t = TABLE.get_or_init(|| {
        let name = section_name(&p.hostname);
        let rows = SLOTS * (size_of::<Slot>() + size_of::<Extra>());
        // packet captures (tap.rs) have the end of it
        let tap =
            (rows + size_of::<AtomicU32>() + size_of::<crate::moves::Moves>()).next_multiple_of(8);
        let size = tap + size_of::<crate::tap::Shared>();
        // SAFETY: pagefile-backed named section, mapped for the life of the process;
        // all fields are atomics, so concurrent access from other processes is fine.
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
            if v.Value.is_null() {
                return None;
            }
            crate::tap::attach((v.Value as *const u8).add(tap), &p.hostname);
            let slots = std::slice::from_raw_parts(v.Value as *const Slot, SLOTS);
            // the `Extra` array follows the slots in the same view
            let extra = (v.Value as *const u8).add(SLOTS * size_of::<Slot>());
            let extra = std::slice::from_raw_parts(extra as *const Extra, SLOTS);
            Some(Table {
                slots,
                extra,
                // and the counter of `new_tid` follows that
                tids: &*(extra.as_ptr().add(SLOTS) as *const AtomicU32),
                // and `moves.rs`'s log that
                moves: &*(v.Value as *const u8)
                    .add(rows + size_of::<AtomicU32>())
                    .cast(),
                mine: AtomicU32::new(u32::MAX),
            })
        }
    });
    let Some(t) = t else { return };
    let me = std::process::id();
    // A fork child adopts the row its parent made before it ran (B-G11).
    if let Some(i) = t
        .slots
        .iter()
        .position(|s| s.pid.load(SeqCst) == p.pid && s.winpid.load(SeqCst) == me)
    {
        t.mine.store(i as u32, SeqCst);
        update(p);
        return;
    }
    // Inherit the parent's group and session (fork); init leads both.
    let (pgid, sid) = if p.pid == 1 {
        (1, 1)
    } else {
        get(p.ppid).map_or((p.pid, p.pid), |i| (i.pgid, i.sid))
    };
    claim(t, p, me, p.pid, p.ppid, (pgid, sid));
}

/// Parent side of fork: publishes the child's row before the child runs, so
/// setpgid(child), kill(-pgid) and ps see it at once (B-G11).
pub fn register_child(p: &Process, pid: u32) {
    let Some(t) = table() else { return };
    claim(t, p, pid, pid, p.pid, my_ids(p));
}

/// `register_child` for CLONE_PARENT: the child belongs to our parent, which
/// takes it like an orphan.
pub fn register_sibling(p: &Process, pid: u32, parent: u32) {
    let Some(t) = table() else { return };
    claim(t, p, pid, pid, parent, my_ids(p));
    set_bit(pid, ORPHAN);
}

/// The parent makes the row of its task `t` before that runs.
pub(crate) fn register_task(p: &Process, t: &Process) {
    let Some(tab) = table() else { return };
    claim(tab, t, std::process::id(), t.pid, p.pid, my_ids(p));
}

/// `pid` is that of a task (task.rs): no Windows process has it as number.
pub fn is_task(pid: u32) -> bool {
    pid > 1_000_000 && !pid.is_multiple_of(4)
}

/// A thread id that no other thread of the container has. Process ids are multiples of 4,
/// these are not.
pub fn new_tid() -> u32 {
    let n = table().map_or(0, |t| t.tids.fetch_add(1, SeqCst)) % 2_250_000;
    1_000_000 + n / 3 * 4 + n % 3 + 1
}

fn slot(pid: u32) -> Option<&'static Slot> {
    table()?.slots.iter().find(|s| s.pid.load(SeqCst) == pid)
}

fn set_bit(pid: u32, bit: u32) {
    if let Some(s) = slot(pid) {
        s.state.fetch_or(bit, SeqCst);
    }
}

/// Frees the row of a fork that failed, or of a reaped child.
pub fn free(pid: u32) {
    if let Some(s) = slot(pid).filter(|s| !s.running()) {
        let _ = s.pid.compare_exchange(pid, 0, SeqCst, SeqCst);
    }
}

/// Records how `pid` ended (the first one to say so wins: itself, its killer,
/// its parent).
pub fn set_exited(pid: u32, code: u32) {
    if let Some(s) = slot(pid)
        && s.state.load(SeqCst) & EXITED == 0
    {
        s.status.store(code, SeqCst);
        s.state.fetch_or(EXITED, SeqCst);
    }
}

/// The children of the ending process `dead` go to its nearest running subreaper
/// ancestor, else to init. Returns that parent if there were any.
pub fn orphan(dead: u32) -> Option<u32> {
    let t = table()?;
    let mut a = slot(dead).map_or(1, |s| s.ppid.load(SeqCst));
    for _ in 0..64 {
        let Some(s) = slot(a).filter(|_| a > 1) else {
            a = 1;
            break;
        };
        if s.state.load(SeqCst) & SUBREAPER != 0 && s.running() {
            break;
        }
        a = s.ppid.load(SeqCst);
    }
    let mut any = false;
    for s in t.slots {
        let pid = s.pid.load(SeqCst);
        if pid != 0 && pid != dead && pid != a && s.ppid.load(SeqCst) == dead {
            s.ppid.store(a, SeqCst);
            s.state.fetch_or(ORPHAN, SeqCst);
            any = true;
        }
    }
    any.then_some(a)
}

/// The rows reparented to `me` since the last call (zombies among them).
pub fn take_orphans(me: u32) -> Vec<Info> {
    let Some(t) = table() else { return Vec::new() };
    t.slots
        .iter()
        .filter(|s| s.pid.load(SeqCst) != 0 && s.ppid.load(SeqCst) == me)
        .filter(|s| s.state.fetch_and(!ORPHAN, SeqCst) & ORPHAN != 0)
        .map(Slot::info)
        .collect()
}

/// PR_SET_CHILD_SUBREAPER, execve.
pub fn set_state(bit: u32, on: bool) {
    if let Some(s) = my_slot() {
        if on {
            s.state.fetch_or(bit, SeqCst);
        } else {
            s.state.fetch_and(!bit, SeqCst);
        }
    }
}

/// A signal is in the mailbox of `pid`: not asleep until `took`.
pub(crate) fn posted(pid: u32) {
    if let Some(s) = slot(pid) {
        s.posted.fetch_add(1, SeqCst);
    }
}

/// A thread of this process came or went: its row says how many there are.
pub(crate) fn threads(p: &Process) {
    let Some(s) = my_slot() else { return };
    loop {
        // another thread may come or go meanwhile: the last one to store has seen it
        let n = p.threads.load(SeqCst).max(1);
        s.threads.store(n as u32, SeqCst);
        if p.threads.load(SeqCst).max(1) == n {
            return;
        }
    }
}

/// How many signals were posted to this process; read before its mailbox is emptied.
pub(crate) fn posts() -> u32 {
    my_slot().map_or(0, |s| s.posted.load(SeqCst))
}

/// The first `n` of them have woken whom they had to.
pub(crate) fn took(n: u32) {
    if let Some(s) = my_slot() {
        s.taken.store(n, SeqCst);
    }
}

/// Around every blocking wait: /proc shows S for the thread, and for the process while its
/// main thread is in one.
pub fn sleeping(on: bool) {
    crate::signal::thread_sig().asleep.store(on, SeqCst);
    if my_slot().is_some_and(|s| s.pid.load(SeqCst) == crate::current_tid()) {
        set_state(SLEEPING, on);
    }
}

/// The scheduling words of `pid` (0 = this process), read and written by any
/// process of the container: (sched, affinity, ioprio).
pub fn sched(pid: u32) -> Option<(&'static AtomicU32, &'static AtomicU64, &'static AtomicU32)> {
    let s = if pid == 0 { my_slot() } else { slot(pid) }?;
    Some((&s.sched, &s.affinity, &s.ioprio))
}

/// Claims a free (or dead) slot for `winpid`, filled from `p` (the process itself,
/// or the parent whose state a fork child copies).
fn claim(t: &Table, p: &Process, winpid: u32, pid: u32, ppid: u32, (pgid, sid): (u32, u32)) {
    let me = std::process::id();
    // a fork child starts with the parent's scheduling values
    let inherit = my_slot().map_or((SCHED0, 0, 0, 0, COREDUMP0), |s| {
        (
            s.sched.load(SeqCst),
            s.affinity.load(SeqCst),
            s.ioprio.load(SeqCst),
            s.oom.load(SeqCst),
            s.coredump.load(SeqCst),
        )
    });
    for (i, s) in t.slots.iter().enumerate() {
        let mut cur = s.pid.load(SeqCst);
        // `live` frees the row of a process nobody will reap
        let dead = |w: u32| w != me && !alive(w);
        if cur != 0 && cur != u32::MAX && dead(s.winpid.load(SeqCst)) && s.live(t.slots).is_none() {
            cur = 0;
        }
        if cur == 0
            && s.pid
                .compare_exchange(cur, u32::MAX, SeqCst, SeqCst)
                .is_ok()
        {
            s.winpid.store(winpid, SeqCst);
            s.job.store(0, SeqCst);
            s.state.store(0, SeqCst);
            s.status.store(0, SeqCst);
            s.posted.store(0, SeqCst);
            s.taken.store(0, SeqCst);
            s.sched.store(inherit.0, SeqCst);
            s.affinity.store(inherit.1, SeqCst);
            s.ioprio.store(inherit.2, SeqCst);
            s.oom.store(inherit.3, SeqCst);
            s.coredump.store(inherit.4, SeqCst);
            s.ppid.store(ppid, SeqCst);
            s.pgid.store(pgid, SeqCst);
            s.sid.store(sid, SeqCst);
            s.start_ns
                .store(crate::timer::mono().as_nanos() as u64, SeqCst);
            if winpid == me && !is_task(pid) {
                t.mine.store(i as u32, SeqCst);
            }
            fill(s, p);
            fill_extra(&t.extra[i], p);
            // the caller is the process's first thread, or makes it
            t.extra[i].sigs[0].store(crate::signal::mask(), SeqCst);
            s.pid.store(pid, SeqCst); // published last
            return;
        }
    }
}

fn my_slot() -> Option<&'static Slot> {
    let t = table()?;
    t.slots.get(t.mine())
}

/// Refreshes comm/cmdline/ids/threads of this process's row (exec, prctl, setuid).
pub fn update(p: &Process) {
    if let Some(t) = table() {
        let i = t.mine();
        if i < SLOTS {
            fill(&t.slots[i], p);
            fill_extra(&t.extra[i], p);
        }
    }
}

/// `update` for a change of nothing but credentials.
pub fn creds(p: &Process) {
    let Some((t, s)) = table().zip(my_slot()) else {
        return;
    };
    let c = p.cred.leader();
    fill_ids(s, &c);
    let e = &t.extra[t.mine()];
    let at = EXTRA[..CRED].iter().sum();
    let n = put_bytes(&e.bytes[at..at + EXTRA[CRED]], &c.save());
    e.len[CRED].store(n as u32, SeqCst);
}

fn my_sigs() -> Option<&'static [AtomicU64; 3]> {
    let t = table()?;
    Some(&t.extra.get(t.mine())?.sigs)
}

/// The calling thread blocks the signals `mask` now.
pub fn blocks(mask: u64) {
    if my_slot().is_some_and(|s| s.pid.load(SeqCst) == crate::current_tid())
        && let Some(s) = my_sigs()
    {
        s[0].store(mask, SeqCst);
    }
}

/// The process's handlers are `s` now; for a caller that holds their lock.
pub fn handles(s: &crate::Signals) {
    if let Some(to) = my_sigs() {
        put_handlers(to, s);
    }
}

fn put_handlers(to: &[AtomicU64; 3], s: &crate::Signals) {
    let [ignored, caught] = s.shown();
    to[1].store(ignored, SeqCst);
    to[2].store(caught, SeqCst);
}

fn fill_extra(e: &Extra, p: &Process) {
    put_handlers(&e.sigs, &p.sig.lock().unwrap());
    let path = |c: &crate::Comps| crate::vfs::join(c);
    let fields = [
        p.exe.lock().unwrap().clone(),
        path(&p.cwd.lock().unwrap()),
        path(&p.root.lock().unwrap()),
        crate::rlimit::save(),
        p.environ.lock().unwrap().clone(),
        p.cred.leader().save(),
    ];
    let mut at = 0;
    for ((len, size), v) in e.len.iter().zip(EXTRA).zip(fields) {
        len.store(put_bytes(&e.bytes[at..at + size], &v) as u32, SeqCst);
        at += size;
    }
}

fn extra(pid: u32) -> Option<&'static Extra> {
    let t = table()?;
    let i = t.slots.iter().position(|s| s.pid.load(SeqCst) == pid)?;
    Some(&t.extra[i])
}

impl Extra {
    fn field(&self, k: usize) -> Vec<u8> {
        let at: usize = EXTRA[..k].iter().sum();
        let n = (self.len[k].load(SeqCst) as usize).min(EXTRA[k]);
        let b = &self.bytes[at..at + n];
        b.iter().map(|b| b.load(SeqCst)).collect()
    }
}

/// The credentials of process `pid`.
pub fn cred_of(pid: u32) -> Option<crate::Cred> {
    Some(crate::Cred::load(&extra(pid)?.field(CRED)))
}

/// The paths, limits and environment of process `pid`.
pub fn files(pid: u32) -> Option<Files> {
    let e = extra(pid)?;
    let [exe, cwd, root, limits, environ] = std::array::from_fn(|k| e.field(k));
    Some(Files {
        exe,
        cwd,
        root,
        limits,
        environ,
    })
}

fn fill_ids(s: &Slot, c: &crate::Cred) {
    s.uid.store(c.uid[1], SeqCst);
    s.ruid.store(c.uid[0], SeqCst);
    s.suid.store(c.uid[2], SeqCst);
    s.gid.store(c.gid[1], SeqCst);
}

fn fill(s: &Slot, p: &Process) {
    let c = p.cred.leader();
    fill_ids(s, &c);
    s.threads
        .store(p.threads.load(SeqCst).max(1) as u32, SeqCst);
    let comm = p.comm.lock().unwrap().clone();
    let mut c16 = [0u8; 16];
    c16[..comm.len().min(15)].copy_from_slice(&comm[..comm.len().min(15)]);
    put_bytes(&s.comm, &c16);
    let n = put_bytes(&s.cmdline, &p.cmdline.lock().unwrap());
    s.cmdline_len.store(n as u32, SeqCst);
    let seccomp = match crate::seccomp::mode() {
        1 => STRICT,
        2 => FILTERED,
        _ => 0,
    };
    s.state.fetch_and(!(NNP | FILTERED | STRICT), SeqCst);
    s.state
        .fetch_or(seccomp | if c.caps.nnp { NNP } else { 0 }, SeqCst);
}

/// oom_score_adj of a process (its children start with it).
pub fn set_oom(pid: u32, v: i32) {
    if let Some(s) = slot(pid) {
        s.oom.store(v as u32, SeqCst);
    }
}

/// coredump_filter of a process (its children start with it).
pub fn set_coredump(pid: u32, v: u32) {
    if let Some(s) = slot(pid) {
        s.coredump.store(v, SeqCst);
    }
}

pub const JOB_STOPPED: u32 = 1;
pub const JOB_CONTINUED: u32 = 2;

/// Publishes a stop (`kind` JOB_STOPPED, by `sig`) or continue for the parent's wait4.
pub fn set_job(kind: u32, sig: u32) {
    if let Some(s) = my_slot() {
        let seq = (s.job.load(SeqCst) >> 16).wrapping_add(1) & 0xffff;
        s.job.store(seq << 16 | kind << 8 | sig, SeqCst);
    }
}

impl Info {
    /// With what `status` shows of another process besides its row.
    pub fn whole(mut self) -> Info {
        if let Some(e) = extra(self.pid) {
            self.cred = Some(crate::Cred::load(&e.field(CRED)));
            self.sigs = std::array::from_fn(|k| e.sigs[k].load(SeqCst));
        }
        self
    }

    pub fn stopped(&self) -> bool {
        self.job >> 8 & 0xff == JOB_STOPPED
    }

    pub fn zombie(&self) -> bool {
        self.state & EXITED != 0
    }

    pub fn nice(&self) -> i32 {
        (self.sched & 0xff) as i32 - 20
    }

    /// The state letter of /proc/<pid>/stat and its name in status.
    fn run_state(&self) -> (char, &'static str) {
        if self.zombie() {
            ('Z', "zombie")
        } else if self.stopped() {
            ('T', "stopped")
        } else if self.state & SLEEPING != 0 {
            ('S', "sleeping")
        } else {
            ('R', "running")
        }
    }
}

/// Live rows, ordered by pid.
pub fn list() -> Vec<Info> {
    let Some(t) = table() else { return Vec::new() };
    let mut v: Vec<Info> = t.slots.iter().filter_map(|s| s.live(t.slots)).collect();
    v.sort_by_key(|i| i.pid);
    // a parent that ended and has not moved its children yet: init
    let live: std::collections::BTreeSet<u32> =
        v.iter().filter(|i| !i.zombie()).map(|i| i.pid).collect();
    for i in &mut v {
        if i.ppid > 1 && !live.contains(&i.ppid) {
            i.ppid = 1;
        }
    }
    v
}

/// The row of `pid`, if it runs.
pub fn get(pid: u32) -> Option<Info> {
    let mut i = raw_get(pid)?;
    if i.ppid > 1 && !slot(i.ppid).is_some_and(Slot::running) {
        i.ppid = 1; // orphan: reparented to init
    }
    Some(i)
}

fn raw_get(pid: u32) -> Option<Info> {
    slot(pid)?.live(table()?.slots)
}

/// pgid of `pid`'s row even after the process exited (rows of dead processes are
/// freed lazily); the newest row wins if a stale one has the same pid.
pub fn pgid_of(pid: u32) -> Option<u32> {
    table()?
        .slots
        .iter()
        .filter(|s| s.pid.load(SeqCst) == pid)
        .max_by_key(|s| s.start_ns.load(SeqCst))
        .map(|s| s.pgid.load(SeqCst))
}

/// getppid(): the parent (maybe one that adopted us), or init while nobody has.
pub fn ppid(p: &Process) -> u32 {
    let Some(s) = my_slot() else { return p.ppid };
    let pp = s.ppid.load(SeqCst);
    if pp > 1 && !slot(pp).is_some_and(Slot::running) {
        1
    } else {
        pp
    }
}

/// (pgid, sid) of this process.
pub fn my_ids(p: &Process) -> (u32, u32) {
    my_slot().map_or((p.pid, p.pid), |s| {
        (s.pgid.load(SeqCst), s.sid.load(SeqCst))
    })
}

/// No member of this process's group has a parent in another group of the same session,
/// so nobody could continue it: Linux ignores SIGTSTP/SIGTTIN/SIGTTOU there.
pub fn pgrp_orphaned(p: &Process) -> bool {
    orphaned(&list(), my_ids(p).0, 0)
}

/// The same for group `pgid` among `all`, without the ending process `dead`.
fn orphaned(all: &[Info], pgid: u32, dead: u32) -> bool {
    let minds = |m: &Info, i: &Info| m.pid == i.ppid && m.pgid != pgid && m.sid == i.sid;
    let left = |i: &&Info| i.pid != dead && !i.zombie();
    !(all.iter().filter(left)).any(|i| i.pgid == pgid && all.iter().any(|m| minds(m, i)))
}

/// The groups that the end of process `dead` may orphan: its own if its parent is in another one
/// of the session, and those of its children. To ask before `orphan`.
pub fn minded(dead: u32) -> Vec<u32> {
    let Some(t) = table() else { return Vec::new() };
    // most containers never have a stopped process, and `list` asks Windows about each one
    let stopped = |s: &Slot| s.job.load(SeqCst) >> 8 & 0xff == JOB_STOPPED;
    match t.slots.iter().any(stopped) {
        true => minded_by(&list(), dead),
        false => Vec::new(),
    }
}

fn minded_by(all: &[Info], dead: u32) -> Vec<u32> {
    let Some(me) = all.iter().find(|i| i.pid == dead) else {
        return Vec::new();
    };
    let beside = |i: &&Info| i.pgid != me.pgid && i.sid == me.sid;
    let mut groups: Vec<_> = (all.iter().filter(beside))
        .filter_map(|i| match i {
            i if i.pid == me.ppid => Some(me.pgid),
            i if i.ppid == dead => Some(i.pgid),
            _ => None,
        })
        .collect();
    groups.sort_unstable();
    groups.dedup();
    groups
}

/// The other members of those `groups` that are orphaned now that `dead` ends and have a stopped
/// member: nobody is left to continue it, so they get SIGHUP and SIGCONT.
pub fn abandoned(groups: Vec<u32>, dead: u32) -> Vec<u32> {
    match groups[..] {
        [] => groups,
        _ => abandoned_of(&list(), &groups, dead),
    }
}

fn abandoned_of(all: &[Info], groups: &[u32], dead: u32) -> Vec<u32> {
    let of = |g: u32| (all.iter()).filter(move |i| i.pgid == g && i.pid != dead && !i.zombie());
    (groups.iter())
        .filter(|&&g| of(g).any(Info::stopped) && orphaned(all, g, dead))
        .flat_map(|&g| of(g).map(|i| i.pid))
        .collect()
}

/// setpgid(pid, pgid) after the caller checked permissions.
pub fn set_pgid(pid: u32, pgid: u32) -> bool {
    let Some(t) = table() else { return false };
    match t.slots.iter().find(|s| s.pid.load(SeqCst) == pid) {
        Some(s) => {
            s.pgid.store(pgid, SeqCst);
            true
        }
        None => false,
    }
}

/// setsid(): this process leads a new session and group.
pub fn set_sid(p: &Process) {
    if let Some(s) = my_slot() {
        s.pgid.store(p.pid, SeqCst);
        s.sid.store(p.pid, SeqCst);
    }
}

/// /proc/<pid>/stat for a row (fields as Linux 6.x; times in 100 Hz ticks).
/// (resident bytes, vsize) of a row; others' vsize = their committed bytes.
fn mem(i: &Info, vsize: u64) -> (u64, u64) {
    let (rss, _, commit) = crate::rusage::mem_of(i.winpid);
    (rss, vsize.max(commit).max(rss))
}

pub fn stat_line(i: &Info, vsize: u64) -> String {
    let (ut, st) = cpu_ticks(i.winpid);
    let start = i.start_ns / 10_000_000;
    let (rss, vsize) = mem(i, vsize);
    // tty_nr /dev/pts/0 (136,0) and its foreground group only with a real console
    let (tty, tpgid) = if crate::tty::on_console() {
        (34816, i.pgid as i64)
    } else {
        (0, -1)
    };
    format!(
        "{} ({}) {} {} {} {} {tty} {tpgid} 4194560 0 0 0 0 {ut} {st} 0 0 {} {} {} 0 {start} {vsize} {} \
         18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        i.pid,
        String::from_utf8_lossy(&i.comm),
        i.run_state().0,
        i.ppid,
        i.pgid,
        i.sid,
        20 + i.nice(),
        i.nice(),
        i.threads.max(1),
        rss / 4096,
    )
}

/// /proc/<pid>/statm: size resident shared text lib data dt, in pages.
pub fn statm(i: &Info, vsize: u64) -> String {
    let (rss, vsize) = mem(i, vsize);
    let commit = crate::rusage::mem_of(i.winpid).2;
    format!(
        "{} {} 0 0 0 {} 0\n",
        vsize / 4096,
        rss / 4096,
        commit / 4096
    )
}

pub fn status(i: &Info, vsize: u64, locked: u64) -> String {
    let (rss, vsize) = mem(i, vsize);
    let (_, peak, commit) = crate::rusage::mem_of(i.winpid);
    let c = i.cred.clone().unwrap_or_default();
    let (k, u, g) = (c.caps, c.uid, c.gid);
    let groups: String = c.groups.iter().map(|g| format!("{g} ")).collect();
    let kb = |b: u64| b / 1024;
    // another process: its published bits (the caller's own `state` is its thread's)
    let (nnp, seccomp) = match i.winpid == std::process::id() {
        true => (k.nnp, crate::seccomp::mode()),
        false if i.state & FILTERED != 0 => (i.state & NNP != 0, 2),
        false => (i.state & NNP != 0, (i.state & STRICT != 0) as u8),
    };
    format!(
        "Name:\t{}\nUmask:\t0022\nState:\t{} ({})\nTgid:\t{tgid}\nNgid:\t0\nPid:\t{pid}\nPPid:\t{}\n\
         TracerPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\nGroups:\t{groups}\n\
         VmPeak:\t{:8} kB\nVmSize:\t{:8} kB\nVmLck:\t{:8} kB\nVmPin:\t       0 kB\nVmHWM:\t{:8} kB\n\
         VmRSS:\t{:8} kB\nRssAnon:\t{:8} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\n\
         VmData:\t{:8} kB\nVmStk:\t     132 kB\nVmExe:\t       0 kB\nVmLib:\t       0 kB\n\
         VmPTE:\t       0 kB\nVmSwap:\t       0 kB\n\
         Threads:\t{}\nSigQ:\t0/63438\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\n\
         SigBlk:\t{:016x}\nSigIgn:\t{:016x}\nSigCgt:\t{:016x}\n\
         CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\n\
         NoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nCpus_allowed_list:\t0-{}\n\
         voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n",
        String::from_utf8_lossy(&i.comm)
            .replace('\\', "\\\\")
            .replace('\n', "\\n"),
        i.run_state().0,
        i.run_state().1,
        i.ppid,
        crate::ptrace::tracer_of(i.pid),
        u[0],
        u[1],
        u[2],
        c.fs_id(false),
        g[0],
        g[1],
        g[2],
        c.fs_id(true),
        kb(vsize.max(peak)),
        kb(vsize),
        kb(locked),
        kb(peak),
        kb(rss),
        kb(rss),
        kb(commit),
        i.threads.max(1),
        i.sigs[0],
        i.sigs[1],
        i.sigs[2],
        k.inh,
        k.perm,
        k.eff,
        k.bnd,
        k.amb,
        nnp as u8,
        seccomp,
        // shortcut: not the count of the program's own filters, until something reads it
        (seccomp == 2) as u8,
        std::thread::available_parallelism().map_or(0, |n| n.get() - 1),
        pid = i.pid,
        tgid = if i.tgid == 0 { i.pid } else { i.tgid },
    )
}

fn cpu_ticks(winpid: u32) -> (u64, u64) {
    let z = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    let Some(h) = peer::open(winpid, peer::LOOK) else {
        return (0, 0);
    };
    // SAFETY: a live handle; out-pointers are locals.
    unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) };
    let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) / 100_000;
    (t(u), t(k))
}

#[cfg(test)]
mod tests {
    #[test]
    fn stat_line_has_52_fields() {
        let i = super::Info {
            pid: 7,
            ppid: 1,
            pgid: 7,
            sid: 1,
            comm: b"sh".to_vec(),
            ..Default::default()
        };
        let s = super::stat_line(&i, 4096);
        assert!(s.starts_with("7 (sh) R 1 7 1 "));
        assert_eq!(s.split_whitespace().count(), 52);
    }

    /// The real table, mailbox and pty of one process, and rows of others made by hand. One test
    /// for all: a process has one row for good.
    #[test]
    fn what_others_see() {
        use super::*;
        use crate::signal::{SIGCONT, bit, set_mask};
        use engine_abi::errno::ENOTTY;
        use std::sync::Arc;
        const HUP: usize = 1;
        const USR1: usize = 10;
        const USR2: usize = 12;
        const CONT: usize = SIGCONT as usize;
        let host = format!("others-{}", std::process::id());
        let dir = std::env::temp_dir().join(format!("winlinux-test-{host}"));
        let new = || {
            let store = engine_vfs::Store::new(&dir).unwrap();
            // never opened: no file is asked for
            let layer = engine_vfs::layer::Layer::open_later(&dir.join("none"));
            let ov = engine_vfs::Overlay::new(store, layer, Vec::new());
            Process::new(ov, &host, false).unwrap()
        };
        let p = Arc::new(new());
        crate::TID.set(p.pid);
        let seen = |pid| get(pid).unwrap().whole();

        // what it has when it begins, and a child that has not run yet
        set_mask(bit(USR1 as u32));
        p.sig.lock().unwrap().actions[USR2].handler = 1;
        register(&p);
        register_child(&p, 4242);
        for pid in [p.pid, 4242] {
            assert_eq!(seen(pid).sigs, [bit(10), bit(12), 0], "{pid}");
            assert_eq!(seen(pid).cred.unwrap().caps, p.cred.leader().caps, "{pid}");
        }

        // every call that changes it
        let at = p.mem.map(0, 4096, 3, false, false, "").unwrap();
        let put = |v: &[u32]| {
            crate::guest::write(
                &p.mem,
                at,
                &v.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let act = |sig: usize, handler: u32| {
            put(&[handler, 0, 0, 0, 0, 0, 0, 0]);
            let a = [sig as u64, at, 0, 8, 0, 0];
            crate::sigcalls::sys_rt_sigaction(&p, a).unwrap();
        };
        act(USR2, 0);
        act(HUP, 0x1000);
        act(CONT, 0x1000);
        set_mask(0);
        let caught = bit(HUP as u32) | bit(SIGCONT);
        assert_eq!(seen(p.pid).sigs, [0, 0, caught]);
        put(&[7, 8]);
        crate::cred::sys_setgroups(&p, [2, at, 0, 0, 0, 0]).unwrap();
        crate::cred::sys_setfsuid(&p, 122, [5, 0, 0, 0, 0, 0]).unwrap();
        crate::procctl::sys_prctl(&p, [24, 10, 0, 0, 0, 0]).unwrap(); // PR_CAPBSET_DROP
        put(&[0x2008_0522, 0, 1 << 5, 1 << 5 | 1 << 10, 0, 0, 0, 0]);
        crate::cred::sys_capget(&p, 126, [at, at + 8, 0, 0, 0, 0]).unwrap();
        let c = seen(p.pid).cred.unwrap();
        assert_eq!((c.groups, c.fs[0], c.uid), (vec![7, 8], Some(5), [0; 3]));
        assert_eq!((c.caps.eff, c.caps.perm), (1 << 5, 1 << 5 | 1 << 10));
        assert_eq!(c.caps.bnd & 1 << 10, 0);
        let text = status(&seen(p.pid), 0, 0);
        assert!(text.contains("\nUid:\t0\t0\t0\t5\n"), "{text}");

        // TIOCNOTTY: a member of the session changes nothing, its leader ends it
        let (sid, notty) = (my_slot().unwrap(), 0x5422);
        crate::sigbox::serve(&p, crate::sigbox::open(&p));
        let slave = {
            let master = crate::pty::Pty::create(&p.hostname).unwrap();
            put(&[0]);
            assert_eq!(crate::pty::ioctl(&p, &master, 0x4004_5431, at), Some(Ok(0))); // unlocked
            let give_up = |t| crate::pty::ioctl(&p, t, notty, 0).unwrap();
            let slave = crate::pty::open_slave(&p, 1, false).unwrap();
            assert_eq!(crate::pty::ctty_of(&p.hostname, 1), Some(1));
            assert_eq!(give_up(&master), Err(ENOTTY));
            let other = crate::pty::Pty::attach(&p.hostname, 1, false, false).unwrap();
            sid.sid.store(77, SeqCst); // another session
            assert_eq!(give_up(&other), Err(ENOTTY));
            sid.sid.store(1, SeqCst);
            let mut member = new();
            member.pid = 60;
            assert_eq!(crate::pty::ioctl(&member, &other, notty, 0), Some(Ok(0)));
            assert_eq!(crate::pty::ctty_of(&p.hostname, 1), Some(1));
            assert_eq!(p.pending_set(), 0);
            assert_eq!(give_up(&slave), Ok(0));
            assert_eq!(crate::pty::ctty_of(&p.hostname, 1), None);
            for _ in 0..200 {
                if p.pending_set() == caught {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(p.pending_set(), caught, "SIGHUP and SIGCONT");
            slave
        };
        drop(slave);

        // a shell and its job, whose second process is stopped, in a session of their own
        let me = std::process::id();
        let t = table().unwrap();
        let mine = t.mine.load(SeqCst);
        for (pid, ppid, pgid) in [(50, 1, 50), (51, 50, 51), (52, 51, 51)] {
            claim(t, &p, me, pid, ppid, (pgid, 50));
        }
        t.mine.store(mine, SeqCst);
        assert!(minded(50).is_empty(), "nothing is stopped");
        slot(52).unwrap().job.store(JOB_STOPPED << 8 | 19, SeqCst);
        let groups = minded(51);
        assert_eq!(orphan(51), Some(1));
        assert_eq!(abandoned(groups, 51), [52]);

        drop(p);
        _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_end_abandons_stopped_groups() {
        use super::{JOB_STOPPED, abandoned_of, minded_by};
        // (pid, parent, group, session, stopped)
        let row = |(pid, ppid, pgid, sid, stop): (u32, u32, u32, u32, bool)| super::Info {
            pid,
            ppid,
            pgid,
            sid,
            job: if stop { JOB_STOPPED << 8 } else { 0 },
            ..Default::default()
        };
        // a shell (10) of its own session with a job (11), which has a stopped member (12)
        let before = [
            (1, 0, 1, 1, false),
            (10, 1, 10, 10, false),
            (11, 10, 11, 10, false),
            (12, 11, 11, 10, true),
        ];
        let all = before.map(row);
        assert_eq!(minded_by(&all, 10), [11]);
        assert_eq!(minded_by(&all, 11), [11]);
        assert!(minded_by(&all, 12).is_empty());
        // the job's first process ends: 12 goes to init, in another session
        let mut after = before;
        after[3].1 = 1;
        assert_eq!(abandoned_of(&after.map(row), &[11], 11), [12]);
        after[3].4 = false; // not stopped
        assert!(abandoned_of(&after.map(row), &[11], 11).is_empty());
        // the shell ends
        let mut after = before;
        after[2].1 = 1;
        assert_eq!(abandoned_of(&after.map(row), &[11], 10), [11, 12]);
        // another process of the job still has the shell for a parent
        let mut after = before.to_vec();
        after[3].1 = 1;
        after.push((13, 10, 11, 10, false));
        let all: Vec<_> = after.into_iter().map(row).collect();
        assert!(abandoned_of(&all, &[11], 11).is_empty());
        // the session of init itself: whoever loses the shell still has init
        let mut after = before.map(|r| (r.0, r.1, r.2, 1, r.4));
        after[2].1 = 1;
        assert!(abandoned_of(&after.map(row), &[11], 10).is_empty());
    }
}
