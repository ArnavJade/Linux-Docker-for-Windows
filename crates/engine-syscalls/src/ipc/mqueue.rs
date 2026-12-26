//! POSIX message queues (A15). The names are in one named section per container; each queue
//! is a section of its own, so Windows keeps it while somebody has it open, also after
//! mq_unlink. The directory's mutex guards them all; blocked calls wait in the futex table
//! (futex_shared.rs) under keys of their own.
//! shortcuts: RLIMIT_MSGQUEUE is counted per container and given back at mq_unlink; a fork
//! child gets a copy of the read position, Linux shares it; there is no /dev/mqueue.
use crate::guest::{copy, path as gpath, read_val, write, write_val};
use crate::sysvipc::{Locked, Shared, block, wake};
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::WaitSet;
use crate::{Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{Stat, Timespec};
use engine_vfs::named::{CreateFileMappingW, OpenFileMappingW};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const QUEUES: usize = 256; // fs.mqueue.queues_max
const NAME_MAX: usize = 255;
const PRIO_MAX: u32 = 32768;
/// fs.mqueue.msg_max and msgsize_max (also the defaults), then the CAP_SYS_RESOURCE limits.
const MAX: (i64, i64) = (10, 8192);
const HARD_MAX: (i64, i64) = (65536, 16 << 20);
const RLIMIT_MSGQUEUE: u64 = 12;
/// The size of a queue's file: what stat and SEEK_END say.
pub(crate) const FILENT_SIZE: u64 = 80;
const CAP_FOWNER: u32 = 3;
const CAP_SYS_RESOURCE: u32 = 24;
pub const SI_MESGQ: i32 = -3;
const SIGEV_SIGNAL: u32 = 0;
const SIGEV_THREAD: u32 = 2;
/// Last byte of the cookie that glibc's notification thread reads.
const WOKENUP: u8 = 1;
const REMOVED: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct Name {
    /// 0 = a free entry.
    id: u32,
    /// Real uid and bytes of the creator, for RLIMIT_MSGQUEUE.
    uid: u32,
    bytes: u64,
    /// The handle in init that keeps the queue while it has a name.
    kept: u64,
    len: u32,
    name: [u8; NAME_MAX],
}

#[repr(C)]
struct Dir {
    generation: u32,
    names: [Name; QUEUES],
}

/// Start of a queue's section. Then `maxmsg` u32 slot numbers (the first `count` hold
/// messages, the next one to receive last; the rest are free) and the slots, each
/// {priority u32, length u32, bytes}.
#[repr(C)]
struct Head {
    id: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    maxmsg: u32,
    msgsize: u32,
    count: u32,
    unlinked: u32,
    time: u64,
    // the process that asked for a notification; winpid 0 = nobody
    pid: u32,
    winpid: u32,
    how: u32,
    signo: u32,
    value: u64,
    /// Counts registrations.
    serial: u32,
    name_len: u32,
    name: [u8; NAME_MAX],
}

fn slots_at(maxmsg: u32) -> usize {
    (size_of::<Head>() + maxmsg as usize * 4).next_multiple_of(8)
}

fn stride(msgsize: u32) -> usize {
    8 + (msgsize as usize).next_multiple_of(8)
}

static DIR: OnceLock<Option<Shared>> = OnceLock::new();

fn dir(p: &Process) -> R<&'static Shared> {
    let n = size_of::<Dir>();
    DIR.get_or_init(|| crate::sysvipc::open(&p.hostname, "mqueue", n, n))
        .as_ref()
        .ok_or(ENOMEM)
}

/// What a descriptor holds: its queue's section, mapped.
pub struct Mq {
    h: usize,
    view: usize,
    dir: &'static Shared,
}

impl Drop for Mq {
    fn drop(&mut self) {
        // SAFETY: our view and handle; nothing borrows them any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as _,
            });
            CloseHandle(self.h as _);
        }
    }
}

/// A queue, locked across processes until drop.
struct Q<'a> {
    h: &'a mut Head,
    order: &'a mut [u32],
    slots: usize,
    _locked: Locked,
}

impl Q<'_> {
    /// (priority, length) and the bytes of slot `i`.
    fn slot(&mut self, i: u32) -> (&mut [u32; 2], &mut [u8]) {
        assert!(i < self.h.maxmsg);
        let at = self.slots + i as usize * stride(self.h.msgsize);
        // SAFETY: slot `i` lies in the section (its size is from maxmsg and msgsize); ours
        // while we hold the mutex.
        unsafe {
            (
                &mut *(at as *mut [u32; 2]),
                std::slice::from_raw_parts_mut((at + 8) as *mut u8, self.h.msgsize as usize),
            )
        }
    }

    /// Behind the messages of its priority and before those of lower ones.
    fn insert(&mut self, prio: u32, data: &[u8]) {
        let n = self.h.count as usize;
        let free = self.order[n];
        let at = (0..n)
            .find(|&k| self.slot(self.order[k]).0[0] >= prio)
            .unwrap_or(n);
        self.order.copy_within(at..n, at + 1);
        self.order[at] = free;
        let (head, body) = self.slot(free);
        *head = [prio, data.len() as u32];
        body[..data.len()].copy_from_slice(data);
        self.h.count += 1;
    }

    fn take(&mut self) -> Option<(u32, Vec<u8>)> {
        let n = (self.h.count as usize).checked_sub(1)?;
        let (head, body) = self.slot(self.order[n]);
        let m = (head[0], body[..head[1] as usize].to_vec());
        self.h.count -= 1;
        Some(m)
    }
}

/// Futex keys, far from those of sysvipc. `what`: 0 receivers, 1 senders, 2 poll/epoll.
fn key(id: u32, what: u64) -> u64 {
    1 << 62 | 1 << 60 | (id as u64) << 8 | what << 3
}

fn now() -> u64 {
    crate::vfs::now_secs() as u64
}

fn section_name(p: &Process, id: u32) -> Vec<u16> {
    let host = String::from_utf8_lossy(&p.hostname);
    engine_vfs::sandbox::wide(format!("Local\\winlinux-mq-{host}-{id}"))
}

impl Mq {
    fn map(h: HANDLE, dir: &'static Shared) -> Option<Mq> {
        if h.is_null() {
            return None;
        }
        // SAFETY: maps the whole section; the handle is closed here or by drop.
        unsafe {
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0);
            if v.Value.is_null() {
                CloseHandle(h);
                return None;
            }
            Some(Mq {
                h: h as usize,
                view: v.Value as usize,
                dir,
            })
        }
    }

    fn open(p: &Process, dir: &'static Shared, id: u32) -> Option<Mq> {
        let name = section_name(p, id);
        // SAFETY: opens a section by name; `map` owns the handle.
        Mq::map(
            unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, name.as_ptr()) },
            dir,
        )
    }

    /// The descriptor that fork or SCM_RIGHTS handed over as handle `h`.
    pub(crate) fn attach(p: &Process, h: u64) -> Option<Mq> {
        Mq::map(h as HANDLE, dir(p).ok()?)
    }

    pub(crate) fn handle(&self) -> u64 {
        self.h as u64
    }

    fn lock(&self) -> Q<'_> {
        let _locked = self.dir.lock();
        // SAFETY: the view starts with a Head and `maxmsg` u32 (never changed after
        // creation); ours while we hold the mutex, which no caller takes twice.
        unsafe {
            let h = &mut *(self.view as *mut Head);
            let order = std::slice::from_raw_parts_mut(
                (self.view + size_of::<Head>()) as *mut u32,
                h.maxmsg as usize,
            );
            let slots = self.view + slots_at(h.maxmsg);
            Q {
                h,
                order,
                slots,
                _locked,
            }
        }
    }

    pub(crate) fn poll(&self, events: u32) -> u32 {
        use crate::events::{EPOLLIN, EPOLLOUT};
        let q = self.lock();
        let mut r = 0;
        if q.h.count > 0 {
            r |= EPOLLIN;
        }
        if q.h.count < q.h.maxmsg {
            r |= EPOLLOUT;
        }
        r & events
    }

    /// Wake `set` when a message comes or goes, in whatever process.
    pub(crate) fn watch(&self, f: &Arc<OpenFile>, set: &mut WaitSet) {
        let id = self.lock().h.id;
        set.on(&f.waiters);
        let host = crate::sysvipc::host();
        match crate::futex_shared::table(host).and_then(|t| t.enter(key(id, 2))) {
            Some(e) => set.futex(e),
            None => set.within(Duration::from_millis(5)),
        }
    }

    pub(crate) fn path(&self) -> Vec<u8> {
        let q = self.lock();
        [b"/", &q.h.name[..q.h.name_len as usize]].concat()
    }

    pub(crate) fn stat(&self, s: &mut Stat) {
        let q = self.lock();
        s.st_mode = S_IFREG | q.h.mode;
        (s.st_uid, s.st_gid) = (q.h.uid, q.h.gid);
        s.st_ino = q.h.id as u64;
        s.st_nlink = (q.h.unlinked == 0) as u64;
        s.st_size = FILENT_SIZE as i64;
        let t = q.h.time as i64;
        (s.st_atime, s.st_mtime, s.st_ctime) = (t, t, t);
    }

    /// What read() of the descriptor gives: the bytes queued and who wants a notification.
    pub(crate) fn text(&self) -> String {
        let mut q = self.lock();
        let bytes: u32 = (0..q.h.count as usize)
            .map(|k| {
                let i = q.order[k];
                q.slot(i).0[1]
            })
            .sum();
        let h = &q.h;
        let (how, signo, pid) = match h.winpid != 0 && crate::proctab::alive(h.winpid) {
            true if h.how == SIGEV_SIGNAL => (h.how, h.signo, h.pid),
            true => (h.how, 0, h.pid),
            false => (0, 0, 0),
        };
        format!("QSIZE:{bytes:<10} NOTIFY:{how:<5} SIGNO:{signo:<5} NOTIFY_PID:{pid:<6}\n")
    }

    /// A descriptor of this queue was closed: the notification of this process goes.
    pub(crate) fn closed(&self) {
        let id = {
            let q = self.lock();
            if q.h.winpid != std::process::id() {
                return;
            }
            q.h.winpid = 0;
            q.h.id
        };
        removed(id);
    }
}

/// A SIGEV_THREAD registration of this process: where its cookie goes.
struct Thread {
    mq: Arc<OpenFile>,
    id: u32,
    serial: u32,
    sock: Arc<OpenFile>,
    cookie: [u8; 32],
}

/// Taken before a queue's lock, never while holding one.
static THREADS: Mutex<Vec<Thread>> = Mutex::new(Vec::new());

impl Thread {
    fn send(&self, what: u8) {
        if let FileKind::Netlink(n) = &self.sock.kind {
            let mut c = self.cookie;
            c[31] = what;
            n.push(c.to_vec());
            self.sock.waiters.notify();
        }
    }
}

fn removed(id: u32) {
    let gone: Vec<Thread> = THREADS
        .lock()
        .unwrap()
        .extract_if(.., |t| t.id == id)
        .collect();
    gone.iter().for_each(|t| t.send(REMOVED));
}

/// Some process sent a message that fired one of our SIGEV_THREAD registrations.
pub fn fired() {
    let me = std::process::id();
    THREADS.lock().unwrap().retain(|t| {
        let FileKind::Mq(m) = &t.mq.kind else {
            return false;
        };
        let live = {
            let q = m.lock();
            q.h.winpid == me && q.h.serial == t.serial
        };
        if !live {
            t.send(WOKENUP);
        }
        live
    });
}

struct Note {
    how: u32,
    signo: u32,
    value: u64,
    pid: u32,
}

/// A message came to an empty queue with nobody waiting in mq_receive.
fn deliver(p: &Process, n: Note) {
    let me = n.pid == p.pid;
    if n.how == SIGEV_THREAD {
        if me {
            fired();
        } else {
            let _ = crate::sigbox::queue_fired(&p.hostname, n.pid);
        }
    } else if n.how == SIGEV_SIGNAL && n.signo != 0 {
        let uid = p.cred.lock().unwrap().uid[0];
        if !me {
            let info = crate::signal::SigInfo {
                code: SI_MESGQ,
                uid,
                value: n.value,
                ..crate::signal::SigInfo::user(n.signo, p.pid)
            };
            let _ = crate::sigbox::post_info(&p.hostname, n.pid, info);
            return;
        }
        // the container's init only gets signals it has a handler for, or blocks
        let ignored = p.pid == 1
            && p.sig.lock().unwrap().actions[n.signo as usize].handler == 0
            && !p.blocked_everywhere(n.signo);
        if !ignored {
            let mut info = crate::signal::SigInfo::user(n.signo, p.pid);
            (info.code, info.uid, info.value) = (SI_MESGQ, uid, n.value);
            p.raise(info);
        }
    }
}

/// The name as the kernel gets it (libc has removed the leading slash).
fn name_arg(p: &Process, addr: u64) -> R<Vec<u8>> {
    let n = gpath(&p.mem, addr)?;
    if n.is_empty() {
        return Err(ENOENT);
    }
    if n.contains(&b'/') || n == b"." || n == b".." {
        return Err(EACCES);
    }
    if n.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(n)
}

fn find(d: &Dir, name: &[u8]) -> Option<usize> {
    d.names
        .iter()
        .position(|n| n.id != 0 && &n.name[..n.len as usize] == name)
}

/// The directory's table; `dir` must be locked.
///
/// # Safety
/// The caller holds the directory's mutex while it uses the result.
unsafe fn table<'a>(dir: &Shared) -> &'a mut Dir {
    // SAFETY: the section holds a Dir of plain integers, and we are alone in it.
    unsafe { &mut *(dir.view as *mut Dir) }
}

fn create(p: &Process, d: &mut Dir, name: &[u8], mode: u32, attr: Option<[i64; 8]>) -> R<Mq> {
    let c = p.cred.lock().unwrap().clone();
    let i = d.names.iter().position(|n| n.id == 0).ok_or(ENOSPC)?;
    let (maxmsg, msgsize) = attr.map_or(MAX, |a| (a[1], a[2]));
    let max = if c.cap(CAP_SYS_RESOURCE) {
        HARD_MAX
    } else {
        MAX
    };
    if !(1..=max.0).contains(&maxmsg) || !(1..=max.1).contains(&msgsize) {
        return Err(EINVAL);
    }
    // the kernel charges two 48 byte headers per message
    let bytes = maxmsg as u64 * (msgsize as u64 + 96);
    let mine = d.names.iter().filter(|n| n.id != 0 && n.uid == c.uid[0]);
    let used: u64 = mine.map(|n| n.bytes).sum();
    if used.saturating_add(bytes) > crate::rlimit::get(RLIMIT_MSGQUEUE)?.rlim_cur {
        return Err(EMFILE);
    }
    d.generation = d.generation % 0xff_ffff + 1;
    let id = d.generation;
    let (maxmsg, msgsize) = (maxmsg as u32, msgsize as u32);
    let size = (slots_at(maxmsg) + maxmsg as usize * stride(msgsize)) as u64;
    // SAFETY: a new named pagefile section of this container; `Mq::map` owns the handle.
    let h = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            engine_vfs::sandbox::private(),
            PAGE_READWRITE,
            (size >> 32) as u32,
            size as u32,
            section_name(p, id).as_ptr(),
        )
    };
    let mq = Mq::map(h, dir(p)?).ok_or(ENOMEM)?;
    let mut kept = crate::sysvipc::keep(h) as u64;
    if kept == 0 {
        // we are init: a second handle of our own holds the queue while it has a name
        let mut there: HANDLE = std::ptr::null_mut();
        // SAFETY: duplicates our own handle.
        unsafe {
            let me = GetCurrentProcess();
            DuplicateHandle(me, h, me, &mut there, 0, 0, DUPLICATE_SAME_ACCESS);
        }
        kept = there as u64;
    }
    let (uid, gid) = p.owner();
    // SAFETY: the new section is zeroed, large enough, and nobody else knows its id yet.
    unsafe {
        let head = &mut *(mq.view as *mut Head);
        (head.id, head.uid, head.gid) = (id, uid, gid);
        head.mode = mode & 0o777 & !p.umask.load(SeqCst);
        (head.maxmsg, head.msgsize, head.time) = (maxmsg, msgsize, now());
        head.name_len = name.len() as u32;
        head.name[..name.len()].copy_from_slice(name);
        let order = (mq.view + size_of::<Head>()) as *mut u32;
        (0..maxmsg).for_each(|k| *order.add(k as usize) = k);
    }
    let n = &mut d.names[i];
    (n.id, n.uid, n.bytes, n.kept) = (id, c.uid[0], bytes, kept);
    n.len = name.len() as u32;
    n.name[..name.len()].copy_from_slice(name);
    Ok(mq)
}

fn mq_open(p: &Process, a: [u64; 6]) -> R<u64> {
    let oflag = a[1] as u32;
    let attr: Option<[i64; 8]> = (a[3] != 0).then(|| read_val(&p.mem, a[3])).transpose()?;
    let name = name_arg(p, a[0])?;
    let dir = dir(p)?;
    // the fd is secured first: EMFILE must not leave a new queue behind
    let mut fds = p.fds.lock().unwrap();
    if (0..crate::rlimit::nofile()).all(|i| fds.fds.get(i).is_some_and(Option::is_some)) {
        return Err(EMFILE);
    }
    let mq = {
        let _locked = dir.lock();
        // SAFETY: locked above.
        let d = unsafe { table(dir) };
        match find(d, &name) {
            Some(i) => {
                if oflag & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                    return Err(EEXIST);
                }
                if oflag & O_ACCMODE == O_ACCMODE {
                    return Err(EINVAL);
                }
                let mq = Mq::open(p, dir, d.names[i].id).ok_or(ENOENT)?;
                // SAFETY: the view starts with a Head; the directory is locked.
                let h = unsafe { &*(mq.view as *const Head) };
                let inode = engine_vfs::inode::Inode {
                    mode: S_IFREG | h.mode,
                    uid: h.uid,
                    gid: h.gid,
                    ..Default::default()
                };
                let want = crate::perm::open_mask(oflag & O_ACCMODE);
                p.cred.lock().unwrap().may(&inode, want)?;
                mq
            }
            None if oflag & O_CREAT == 0 => return Err(ENOENT),
            None => create(p, d, &name, a[2] as u32, attr)?,
        }
    };
    let f = OpenFile::new(FileKind::Mq(mq), oflag & (O_ACCMODE | O_NONBLOCK));
    Ok(fds.insert(f, true)? as u64) // always close-on-exec, as on Linux
}

fn mq_unlink(p: &Process, a: [u64; 6]) -> R<u64> {
    let name = name_arg(p, a[0])?;
    let c = p.cred.lock().unwrap().clone();
    let dir = dir(p)?;
    let _locked = dir.lock();
    // SAFETY: locked above.
    let d = unsafe { table(dir) };
    let i = find(d, &name).ok_or(ENOENT)?;
    if let Some(mq) = Mq::open(p, dir, d.names[i].id) {
        // SAFETY: the view starts with a Head; the directory is locked.
        let h = unsafe { &mut *(mq.view as *mut Head) };
        // the mqueue root is sticky and root's (libc turns EPERM into EACCES)
        if c.uid[1] != h.uid && c.uid[1] != 0 && !c.cap(CAP_FOWNER) {
            return Err(EPERM);
        }
        h.unlinked = 1;
    }
    crate::sysvipc::unkeep(d.names[i].kept as usize);
    d.names[i].id = 0;
    Ok(0)
}

/// The queue of a descriptor.
fn queue(f: &OpenFile) -> R<&Mq> {
    match &f.kind {
        FileKind::Mq(m) => Ok(m),
        _ => Err(EBADF),
    }
}

/// An absolute CLOCK_REALTIME timeout (0 = none) as the time to give up.
fn deadline(p: &Process, addr: u64) -> R<Option<Instant>> {
    let left = if addr == 0 {
        None
    } else {
        let t: Timespec = read_val(&p.mem, addr)?;
        if t.tv_sec < 0 || !(0..1_000_000_000).contains(&t.tv_nsec) {
            return Err(EINVAL);
        }
        let at = Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Some(at.saturating_sub(now.unwrap_or_default()))
    };
    Ok(crate::signal::deadline(left))
}

fn mq_timedsend(p: &Process, a: [u64; 6]) -> R<u64> {
    let [fd, ptr, len, prio, timeout, _] = a;
    let deadline = deadline(p, timeout)?;
    let prio = prio as u32;
    if prio >= PRIO_MAX {
        return Err(EINVAL);
    }
    let f = p.fd(fd)?;
    let m = queue(&f)?;
    if !f.writable() {
        return Err(EBADF);
    }
    let (id, msgsize) = {
        let q = m.lock();
        (q.h.id, q.h.msgsize)
    };
    if len > msgsize as u64 {
        return Err(EMSGSIZE);
    }
    let data = copy(&p.mem, ptr, len as usize)?;
    let note = block(p, deadline, ETIMEDOUT, || {
        let mut q = m.lock();
        if q.h.count == q.h.maxmsg {
            return Err(if f.nonblock() {
                Err(EAGAIN)
            } else {
                Ok(key(id, 1))
            });
        }
        q.insert(prio, &data);
        q.h.time = now();
        let h = &mut q.h;
        let table = crate::futex_shared::table(&p.hostname);
        if h.count != 1 || h.winpid == 0 || table.is_some_and(|t| t.waited(key(id, 0))) {
            return Ok(None);
        }
        let alive = crate::proctab::alive(h.winpid);
        h.winpid = 0; // a notification is sent once
        Ok(alive.then_some(Note {
            how: h.how,
            signo: h.signo,
            value: h.value,
            pid: h.pid,
        }))
    })?;
    f.edge(0);
    wake(p, [key(id, 0), key(id, 2)]);
    if let Some(n) = note {
        deliver(p, n);
    }
    Ok(0)
}

fn mq_timedreceive(p: &Process, a: [u64; 6]) -> R<u64> {
    let [fd, ptr, len, prio_ptr, timeout, _] = a;
    let deadline = deadline(p, timeout)?;
    let f = p.fd(fd)?;
    let m = queue(&f)?;
    if !f.readable() {
        return Err(EBADF);
    }
    let (id, msgsize) = {
        let q = m.lock();
        (q.h.id, q.h.msgsize)
    };
    if len < msgsize as u64 {
        return Err(EMSGSIZE);
    }
    let (prio, data) = block(p, deadline, ETIMEDOUT, || {
        let mut q = m.lock();
        q.take().ok_or_else(|| {
            if f.nonblock() {
                Err(EAGAIN)
            } else {
                Ok(key(id, 0))
            }
        })
    })?;
    f.edge(1);
    wake(p, [key(id, 1), key(id, 2)]);
    if prio_ptr != 0 {
        write_val(&p.mem, prio_ptr, &prio)?;
    }
    write(&p.mem, ptr, &data)?;
    Ok(data.len() as u64)
}

fn mq_notify(p: &Process, a: [u64; 6]) -> R<u64> {
    // struct sigevent: sigev_value, then sigev_signo and sigev_notify
    let sev: Option<[u64; 2]> = (a[1] != 0).then(|| read_val(&p.mem, a[1])).transpose()?;
    let sev = sev.map(|s| (s[0], s[1] as u32, (s[1] >> 32) as u32));
    let mut thread = None;
    if let Some((value, signo, how)) = sev {
        if how > SIGEV_THREAD || how == SIGEV_SIGNAL && signo > 64 {
            return Err(EINVAL);
        }
        if how == SIGEV_THREAD {
            // glibc: signo is its netlink socket, value points to the cookie it wants back
            let cookie: [u8; 32] = read_val(&p.mem, value)?;
            let sock = p.fd(signo as u64)?;
            match sock.kind {
                FileKind::Netlink(_) => thread = Some((sock, cookie)),
                FileKind::Unix(_) | FileKind::Socket(_) => return Err(EINVAL),
                _ => return Err(ENOTSOCK),
            }
        }
    }
    let f = p.fd(a[0])?;
    let m = queue(&f)?;
    let me = std::process::id();
    let Some((value, signo, how)) = sev else {
        m.closed(); // the same: give up our registration, if we have it
        return Ok(0);
    };
    let mut threads = THREADS.lock().unwrap();
    let mut q = m.lock();
    let h = &mut q.h;
    if h.winpid != 0 && crate::proctab::alive(h.winpid) {
        return Err(EBUSY);
    }
    (h.pid, h.winpid, h.how, h.signo, h.value) = (p.pid, me, how, signo, value);
    h.serial = h.serial.wrapping_add(1);
    if let Some((sock, cookie)) = thread {
        let (id, serial) = (h.id, h.serial);
        threads.push(Thread {
            mq: f.clone(),
            id,
            serial,
            sock,
            cookie,
        });
    }
    Ok(0)
}

fn mq_getsetattr(p: &Process, a: [u64; 6]) -> R<u64> {
    let new: Option<[i64; 8]> = (a[1] != 0).then(|| read_val(&p.mem, a[1])).transpose()?;
    if new.is_some_and(|n| n[0] & !(O_NONBLOCK as i64) != 0) {
        return Err(EINVAL);
    }
    let f = p.fd(a[0])?;
    let m = queue(&f)?;
    let flags = (f.flags.load(SeqCst) & O_NONBLOCK) as i64;
    let old = {
        let q = m.lock();
        let h = &q.h;
        let (max, size, cur) = (h.maxmsg as i64, h.msgsize as i64, h.count as i64);
        [flags, max, size, cur, 0, 0, 0, 0]
    };
    if let Some(n) = new {
        if n[0] == 0 {
            f.flags.fetch_and(!O_NONBLOCK, SeqCst);
        } else {
            f.flags.fetch_or(O_NONBLOCK, SeqCst);
        }
    }
    if a[2] != 0 {
        write_val(&p.mem, a[2], &old)?;
    }
    Ok(0)
}

/// Syscalls 240 to 245.
pub fn call(p: &Process, nr: u64, a: [u64; 6]) -> R<u64> {
    match nr {
        240 => mq_open(p, a),
        241 => mq_unlink(p, a),
        242 => mq_timedsend(p, a),
        243 => mq_timedreceive(p, a),
        244 => mq_notify(p, a),
        _ => mq_getsetattr(p, a),
    }
}
