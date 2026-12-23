//! fork/vfork/clone (without CLONE_THREAD) as a new Windows process.
//!
//! The parent spawns `winlinux.exe __fork <handle>` and streams a snapshot over an
//! inherited pipe: mount spec, process state, FD table (pipe handles are
//! DuplicateHandle'd into the child, F30), CPU state, rewriter state, and every VMA with its
//! non-zero pages. The child maps everything at the same addresses (patched code
//! and stubs included, so no re-rewriting) and resumes with rax = 0.
use crate::pipe::{self, Handle};
use crate::vfs::{Dev, FdEntry, FileKind, OpenFile, Stdio, Target, join};
use crate::{Exit, Process, R};
use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::ThreadCtx;
use engine_cpu::cpu::XSAVE_SIZE;
use engine_cpu::mem::{self, PAGE, Vma};
use engine_cpu::section::{Object, View};
use engine_vfs::Overlay;
use std::io::{BufReader, BufWriter, Read, Write};
use std::ops::Range;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const MAGIC: &[u8; 8] = b"WLFORK02";
/// clone flag: the parent waits for the exec or the exit.
pub const CLONE_VFORK: u64 = 0x4000;
pub const CLONE_PIDFD: u64 = 0x1000;
pub const CLONE_VM: u64 = 0x100;
pub const CLONE_THREAD: u64 = 0x10000;
pub const CLONE_SETTLS: u64 = 0x80000;
pub const CLONE_PARENT_SETTID: u64 = 0x100000;
pub const CLONE_CHILD_SETTID: u64 = 0x1000000;
pub const CLONE_PARENT: u64 = 0x8000;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_SIGHAND: u64 = 0x800;
/// clone3 only: the child starts without signal handlers.
pub const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
/// CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET.
pub const NAMESPACES: u64 = 0x2_0000 | 0x7e00_0000;

/// What clone and clone3 refuse whatever they make (Linux: copy_process).
pub fn check_flags(p: &Process, flags: u64, tls: u64) -> R<()> {
    let has = |f: u64| flags & f != 0;
    if has(CLONE_THREAD) && !has(CLONE_SIGHAND)
        || has(CLONE_SIGHAND) && !has(CLONE_VM)
        || has(CLONE_FS) && has(0x2_0000 | 0x1000_0000) // NEWNS, NEWUSER
        || has(CLONE_THREAD) && has(0x1000_0000 | 0x2000_0000) // NEWUSER, NEWPID
        || has(CLONE_PARENT) && p.pid == 1
    {
        return Err(EINVAL);
    }
    // new namespaces need CAP_SYS_ADMIN; a base address must be one of user space
    if has(NAMESPACES) || has(CLONE_SETTLS) && tls >= 0x7fff_ffff_f000 {
        return Err(EPERM);
    }
    Ok(())
}
const SA_NOCLDWAIT: u64 = 2;

/// Windows exit code of a child process killed by Linux signal `sig`.
pub const SIGNALED: u32 = 0x4000_0000;

struct W<T: Write>(T);
impl<T: Write> W<T> {
    fn u64(&mut self, v: u64) -> std::io::Result<()> {
        self.0.write_all(&v.to_le_bytes())
    }
    fn bytes(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.u64(b.len() as u64)?;
        self.0.write_all(b)
    }
}

struct Rd<T: Read>(T);
impl<T: Read> Rd<T> {
    fn u64(&mut self) -> std::io::Result<u64> {
        let mut b = [0; 8];
        self.0.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn bytes(&mut self) -> std::io::Result<Vec<u8>> {
        let n = self.u64()? as usize;
        if n > 1 << 34 {
            return Err(std::io::Error::other("corrupt fork snapshot"));
        }
        let mut v = vec![0; n];
        self.0.read_exact(&mut v)?;
        Ok(v)
    }
}

/// io::Write over a raw pipe handle.
struct PipeW(Handle);
impl Write for PipeW {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        pipe::write_uninterruptible(self.0.0, b)
            .map_err(|e| std::io::Error::other(format!("errno {e}")))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct PipeR(Handle);
impl Read for PipeR {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        pipe::read(self.0.0, b, false).map_err(|e| std::io::Error::other(format!("errno {e}")))
    }
}

/// Serializes one open file description for another process. `child` = the fork
/// child's pid (Winsock sockets then travel via WSADuplicateSocketW); `put_h`
/// turns one of our handles into the value the receiver will pass to `get_h`
/// (fork: a duplicate in the child; SCM_RIGHTS: a duplicate in ourselves).
fn encode_file<T: Write>(
    o: &mut W<T>,
    f: &OpenFile,
    child: Option<u32>,
    put_h: &dyn Fn(u64) -> u64,
) -> std::io::Result<()> {
    o.u64(f.flags.load(Ordering::Relaxed) as u64)?;
    o.u64(*f.pos.lock().unwrap())?;
    match &f.kind {
        FileKind::Host { comps, node, .. } | FileKind::Empty { comps, node } => {
            o.u64(0)?;
            // The path is metadata only (readlink, copy-up on metadata calls); the
            // data is the duplicated handle, so unlinked/renamed files stay the same file.
            o.bytes(&join(comps))?;
            o.u64(node.layer as u64)?;
            o.u64(node.ino)?;
            o.bytes(&node.inode.encode())?;
            // 0 nothing, 1 a file, 2 bytes in the database (and what holds them there)
            let (host, h) = match &f.kind {
                FileKind::Host { file, .. } => match (file.opened(), file.hold()) {
                    (Some(f), _) => (1, f.as_raw_handle() as u64),
                    (None, Some(h)) => (2, h.0 as u64),
                    (None, None) => (3, 0),
                },
                _ => (0, 0),
            };
            o.u64(host)?;
            o.u64(if h != 0 { put_h(h) } else { 0 })?;
            // the offset is shared with the receiver, as on Linux
            let sh = matches!(f.kind, FileKind::Host { .. })
                .then(|| f.pos.share())
                .flatten();
            let (sec, mtx) = sh.map_or((0, 0), |(s, m)| (put_h(s as u64), put_h(m as u64)));
            o.u64(sec)?;
            o.u64(mtx)?;
            // OFD/flock locks belong to the description, which the receiver shares
            o.u64(f.lock.share(child))?;
            o.u64(f.seals.as_ref().map_or(0, |s| put_h(s.handle())))?;
        }
        FileKind::Dir { comps, .. } => {
            o.u64(1)?;
            o.bytes(&join(comps))?;
        }
        FileKind::Mem { data, path } => {
            o.u64(2)?;
            o.bytes(data)?;
            o.bytes(path)?;
        }
        FileKind::Dev(d) => {
            o.u64(3)?;
            o.u64(*d as u64)?;
        }
        FileKind::Stdio(s) => {
            o.u64(4)?;
            o.u64(*s as u64)?;
        }
        FileKind::Pipe(h) => {
            o.u64(5)?;
            o.bytes(&h.encode(put_h))?;
            o.bytes(&f.fifo.get().map_or(Vec::new(), |(c, _)| join(c)))?;
        }
        FileKind::Unix(u) => {
            o.u64(6)?;
            o.bytes(&u.to_bytes(put_h))?;
        }
        FileKind::Socket(sk) => match child {
            Some(child) => match sk.duplicate_for(child) {
                Some(info) => {
                    o.u64(7)?;
                    o.u64(sk.ty as u64)?;
                    o.u64(sk.family as u64)?;
                    o.bytes(&info)?;
                    o.u64(sk.guest_port() as u64)?;
                    o.bytes(&sk.options_to_bytes())?;
                }
                None => o.u64(99)?,
            },
            None => {
                o.u64(8)?;
                o.u64(sk.ty as u64)?;
                o.u64(sk.family as u64)?;
                o.u64(put_h(sk.s() as u64))?;
                o.u64(sk.guest_port() as u64)?;
                o.bytes(&sk.options_to_bytes())?;
            }
        },
        // shortcut: epoll/eventfd/timerfd/signalfd are copied, not shared, with the
        // child (later changes on one side are invisible to the other) and timerfds
        // arrive disarmed; share via a section if a workload needs it. Copying keeps
        // the fd numbers taken, which postgres relies on (ClosePostmasterPorts).
        FileKind::Epoll(ep) => {
            o.u64(9)?;
            let m = ep.interest.lock().unwrap();
            let live: Vec<_> = m
                .iter()
                .filter(|(_, i)| i.file.strong_count() > 0)
                .collect();
            o.u64(live.len() as u64)?;
            for (fd, i) in live {
                o.u64(*fd as u64)?;
                o.u64(i.events as u64)?;
                o.u64(i.data)?;
            }
        }
        FileKind::EventFd(e) => {
            o.u64(10)?;
            o.u64(e.semaphore as u64)?;
            for h in e.handles() {
                o.u64(put_h(h))?;
            }
        }
        FileKind::SignalFd(m) => {
            o.u64(11)?;
            o.u64(m.load(Ordering::Relaxed))?;
        }
        FileKind::PidFd(pf) => {
            o.u64(13)?;
            o.u64(pf.pid as u64)?;
            o.u64(put_h(pf.h.0 as u64))?;
        }
        FileKind::TimerFd(t) => {
            o.u64(12)?;
            o.u64(t.clock as u64)?;
        }
        // shortcut: the child gets the same watches and an empty queue (copy, not shared)
        FileKind::Inotify(n) => {
            o.u64(14)?;
            let (next, ws) = n.snapshot();
            o.u64(next as u64)?;
            o.u64(ws.len() as u64)?;
            for (wd, key, mask) in ws {
                o.u64(wd as u64)?;
                o.u64(key)?;
                o.u64(mask as u64)?;
            }
        }
        // the receiver attaches to the same named pty (pty.rs) with its own token
        FileKind::Pty(t) => {
            o.u64(15)?;
            o.u64(t.n as u64)?;
            o.u64(t.master as u64)?;
            o.u64(t.ctty as u64)?;
        }
        FileKind::Netlink(_) => o.u64(99)?,
        FileKind::Mq(m) => {
            o.u64(16)?;
            o.u64(put_h(m.handle()))?;
        }
    }
    Ok(())
}

/// An inherited epoll and its interest list as (fd, events, data), resolved
/// against the child's fd table once that is built.
type EpollPend = Vec<(Arc<OpenFile>, Vec<(i32, u32, u64)>)>;

/// Inverse of `encode_file`; None = the file could not be recreated (the fd is
/// dropped). `get_h` returns 0 for a handle that could not be obtained.
fn decode_file<T: Read>(
    i: &mut Rd<T>,
    p: &Process,
    get_h: &dyn Fn(u64) -> u64,
    pend: &mut EpollPend,
) -> Result<Option<Arc<OpenFile>>, String> {
    let e = |e: std::io::Error| format!("file snapshot: {e}");
    let flags = i.u64().map_err(e)? as u32;
    let pos = i.u64().map_err(e)?;
    let kind = i.u64().map_err(e)?;
    let reopen = |path: &[u8]| -> Option<Arc<OpenFile>> {
        let fl = flags & !(O_CREAT | O_EXCL | O_TRUNC);
        match p.vfs.resolve(&[], path, true, &|| p.proc_info()).ok()? {
            Target::Ov { comps, node } => p.vfs.open_node(comps, node, fl).ok(),
            Target::Virt { path, node } => p.vfs.open_virt(path, node, fl).ok(),
            Target::OvMissing { .. } => None,
        }
    };
    let f = match kind {
        0 => {
            let path = i.bytes().map_err(e)?;
            let (layer, ino) = (i.u64().map_err(e)? as usize, i.u64().map_err(e)?);
            let inode = engine_vfs::inode::Inode::decode(&i.bytes().map_err(e)?);
            let host = i.u64().map_err(e)?;
            let h = get_h(i.u64().map_err(e)?);
            let (sec, mtx) = (get_h(i.u64().map_err(e)?), get_h(i.u64().map_err(e)?));
            let comps: Vec<Vec<u8>> = engine_vfs::overlay::split(&path).collect();
            let fl = flags & !(O_CREAT | O_EXCL | O_TRUNC);
            let f = match inode.filter(|_| matches!(host, 0 | 3) || h != 0) {
                Some(inode) => {
                    let node = engine_vfs::Node {
                        layer,
                        ino,
                        inode,
                        dirs: Vec::new(),
                    };
                    let write = !matches!(fl & O_ACCMODE, O_RDONLY);
                    let file = match host {
                        // SAFETY: `h` is a file handle duplicated into this process for us.
                        1 => Some(unsafe { std::fs::File::from_raw_handle(h as _) }.into()),
                        2 => {
                            let hold = engine_vfs::sandbox::Owned(h as _);
                            Some(p.vfs.ov.held_body(&node, write, hold))
                        }
                        // of an image: it is always there
                        3 => p.vfs.ov.open_body(&node, false).ok().flatten(),
                        _ => None,
                    };
                    if let Some(file) = file {
                        let quota = p.vfs.ov.quota(&node).cloned();
                        let kind = FileKind::Host {
                            file,
                            node,
                            comps,
                            quota,
                        };
                        Some(OpenFile::new(kind, fl))
                    } else {
                        Some(OpenFile::new(FileKind::Empty { node, comps }, fl))
                    }
                }
                None => None,
            };
            // shortcut: a handle that could not be duplicated (SCM_RIGHTS sender already
            // gone) falls back to re-opening by path; an unlinked file is then lost.
            let mut f = f.or_else(|| reopen(&path));
            let desc = i.u64().map_err(e)?;
            // the sender's section: its file may be closed by now
            let seals = crate::memfd::Seals::from_handle(get_h(i.u64().map_err(e)?));
            if let Some(f) = f.as_mut().and_then(Arc::get_mut)
                && seals.is_some()
            {
                f.seals = seals;
            }
            if let Some(f) = &f {
                f.lock.adopt(desc);
            }
            if sec != 0 && mtx != 0 {
                match &f {
                    Some(f) => f.pos.adopt(sec as usize, mtx as usize),
                    None => crate::fpos::Pos::new(0).adopt(sec as usize, mtx as usize),
                }
            }
            f
        }
        1 => reopen(&i.bytes().map_err(e)?),
        2 => {
            let data = i.bytes().map_err(e)?;
            let path = i.bytes().map_err(e)?;
            Some(OpenFile::new(FileKind::Mem { data, path }, flags))
        }
        3 => {
            let d = [Dev::Null, Dev::Zero, Dev::Full, Dev::Random, Dev::Tty]
                [i.u64().map_err(e)? as usize % 5];
            Some(OpenFile::new(FileKind::Dev(d), flags))
        }
        4 => {
            let s = [Stdio::In, Stdio::Out, Stdio::Err][i.u64().map_err(e)? as usize % 3];
            Some(OpenFile::new(FileKind::Stdio(s), flags))
        }
        5 => {
            let pipe = crate::ring::Pipe::decode(&i.bytes().map_err(e)?, get_h);
            let name = i.bytes().map_err(e)?;
            pipe.map(|pipe| {
                let f = OpenFile::new(FileKind::Pipe(pipe), flags);
                if !name.is_empty()
                    && let Ok(Target::Ov { comps, node }) =
                        p.vfs.resolve(&[], &name, true, &|| p.proc_info())
                {
                    let _ = f.fifo.set((comps, node));
                }
                f
            })
        }
        6 => crate::unix::Unix::from_bytes(&i.bytes().map_err(e)?, p, get_h)
            .map(|u| OpenFile::new(FileKind::Unix(u), flags)),
        7 => {
            let ty = i.u64().map_err(e)? as u32;
            let fam = i.u64().map_err(e)? as u16;
            let info = i.bytes().map_err(e)?;
            let port = i.u64().map_err(e)? as u16;
            let opts = i.bytes().map_err(e)?;
            crate::net::Sock::from_duplicate(&info, ty, fam).map(|s| {
                s.set_options(&opts);
                OpenFile::new(FileKind::Socket(s.with_guest_port(port)), flags)
            })
        }
        8 => {
            let ty = i.u64().map_err(e)? as u32;
            let fam = i.u64().map_err(e)? as u16;
            let h = get_h(i.u64().map_err(e)?);
            let port = i.u64().map_err(e)? as u16;
            let opts = i.bytes().map_err(e)?;
            (h != 0).then(|| {
                let s =
                    crate::net::Sock::wrap(h as _, ty, fam, crate::tcp::NEW).with_guest_port(port);
                s.set_options(&opts);
                OpenFile::new(FileKind::Socket(s), flags)
            })
        }
        9 => {
            let n = i.u64().map_err(e)?;
            let mut list = Vec::new();
            for _ in 0..n {
                let fd = i.u64().map_err(e)? as i32;
                let ev = i.u64().map_err(e)? as u32;
                list.push((fd, ev, i.u64().map_err(e)?));
            }
            let f = OpenFile::new(FileKind::Epoll(Default::default()), flags);
            pend.push((f.clone(), list));
            Some(f)
        }
        10 => {
            let semaphore = i.u64().map_err(e)? != 0;
            let mut hs = [0; 4];
            for h in &mut hs {
                *h = get_h(i.u64().map_err(e)?);
            }
            let hs = hs.map(|h| crate::pipe::Handle(h as _));
            crate::eventfd::EventFd::from_handles(hs, semaphore)
                .ok()
                .map(|ev| OpenFile::new(FileKind::EventFd(ev), flags))
        }
        11 => Some(OpenFile::new(
            FileKind::SignalFd(i.u64().map_err(e)?.into()),
            flags,
        )),
        12 => Some(OpenFile::new(
            FileKind::TimerFd(crate::timer::TimerFd::new(i.u64().map_err(e)? as u32)),
            flags,
        )),
        13 => {
            let pid = i.u64().map_err(e)? as u32;
            let h = get_h(i.u64().map_err(e)?);
            Some(OpenFile::new(
                FileKind::PidFd(crate::pidfd::PidFd {
                    pid,
                    h: Handle(h as _),
                }),
                flags,
            ))
        }
        14 => {
            crate::inotify::set_host(&p.hostname);
            let next = i.u64().map_err(e)? as i32;
            let mut ws = Vec::new();
            for _ in 0..i.u64().map_err(e)? {
                let wd = i.u64().map_err(e)? as i32;
                let key = i.u64().map_err(e)?;
                ws.push((wd, key, i.u64().map_err(e)? as u32));
            }
            let n = crate::inotify::Inotify::restore(next, ws);
            Some(OpenFile::new(FileKind::Inotify(n), flags))
        }
        15 => {
            let n = i.u64().map_err(e)? as u32;
            let master = i.u64().map_err(e)? != 0;
            let ctty = i.u64().map_err(e)? != 0;
            crate::pty::Pty::attach(&p.hostname, n, master, false)
                .ok()
                .map(|mut t| {
                    t.ctty = ctty;
                    OpenFile::new(FileKind::Pty(t), flags)
                })
        }
        16 => {
            let h = get_h(i.u64().map_err(e)?);
            crate::mqueue::Mq::attach(p, h).map(|m| OpenFile::new(FileKind::Mq(m), flags))
        }
        99 => None,
        _ => return Err("bad file kind in snapshot".into()),
    };
    if let Some(f) = &f {
        f.pos.restore(pos);
    }
    Ok(f)
}

/// SCM_RIGHTS payload: the files, with handles translated by `put_h`.
pub(crate) fn files_to_bytes(files: &[Arc<OpenFile>], put_h: &dyn Fn(u64) -> u64) -> Vec<u8> {
    let mut o = W(Vec::new());
    for f in files {
        encode_file(&mut o, f, None, put_h).expect("writing to a Vec cannot fail");
    }
    o.0
}

/// Inverse of `files_to_bytes` (stops at the first corrupt entry).
pub(crate) fn files_from_bytes(
    b: &[u8],
    p: &Process,
    get_h: &dyn Fn(u64) -> u64,
) -> Vec<Option<Arc<OpenFile>>> {
    let mut i = Rd(b);
    let mut out = Vec::new();
    // shortcut: an epoll passed over SCM_RIGHTS arrives with an empty interest list
    let mut pend = Vec::new();
    while !i.0.is_empty() {
        match decode_file(&mut i, p, get_h, &mut pend) {
            Ok(f) => out.push(f),
            Err(_) => break,
        }
    }
    out
}

/// Parent side of fork: returns the child's pid.
pub fn fork(
    p: &Arc<Process>,
    ctx: &ThreadCtx,
    flags: u64,
    newsp: u64,
    ptid: u64,
    ctid: u64,
    tls: u64,
    pidfd: u64,
) -> R<u32> {
    crate::rlimit::check_nproc(p)?;
    let (mut ch, w) = match take_spare() {
        // shortcut: what a range grew by since is taken when the child maps it, without a retry
        Some(sp) if covers(&sp.0.low, &p.mem.outside()) => sp,
        _ => new_child(p)
            .inspect_err(|e| eprintln!("winlinux: fork: {e}"))
            .map_err(|_| EAGAIN)?,
    };
    if spares_wanted() {
        // the next fork of this process finds a child already started and mounted
        let p = p.clone();
        std::thread::spawn(move || {
            // a failed spare (e.g. job pids limit, ERROR_NOT_ENOUGH_QUOTA) is silent:
            // the next fork just spawns its own child and reports there
            if let Ok(sp) = new_child(&p) {
                *SPARE.lock().unwrap() = Some(sp);
            }
        });
    }
    crate::timing("fork parent: child ready");
    let pid = ch.pid;
    ch.exit_sig = (flags & 0xff) as u32;
    ch.by = crate::current_tid();
    ch.pgid.store(crate::proctab::my_ids(p).0, Ordering::SeqCst);
    let ch = Arc::new(ch);
    // CLONE_PARENT: the child is our parent's, not ours.
    let sibling = Some(crate::proctab::ppid(p)).filter(|&pp| flags & CLONE_PARENT != 0 && pp != 0);
    let mut out = W(BufWriter::with_capacity(1 << 20, w));
    let child_h = ch.h.0 as usize;
    // The child's mailbox and proctab row exist before fork() returns (B-G11).
    crate::sigbox::precreate(p, pid, child_h);
    match sibling {
        Some(pp) => crate::proctab::register_sibling(p, pid, pp),
        None => crate::proctab::register_child(p, pid),
    }
    crate::sysvshm::forked(p, pid);
    // Linux ignores a bad pointer here. With CLONE_VM the child shares this memory and
    // must see the id, so it is written before the copy; without, after it.
    let settid = || {
        if flags & CLONE_PARENT_SETTID != 0 {
            let _ = crate::guest::write_val(&p.mem, ptid, &pid);
        }
    };
    if flags & CLONE_VM != 0 {
        settid();
    }
    if let Err(e) = write_snapshot(p, ctx, &mut out, (pid, child_h), flags, newsp, ctid, tls) {
        // The child died while reading: say how (exit code / NTSTATUS) for diagnosis.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut st = 0u32;
        // SAFETY: live process handle owned by `ch`; out-pointer is a local.
        unsafe { windows_sys::Win32::System::Threading::GetExitCodeProcess(ch.h.0, &mut st) };
        eprintln!("winlinux: fork: snapshot failed: {e}; child exit {st:x}");
        ch.terminate(1);
        crate::proctab::set_exited(pid, 1);
        crate::proctab::free(pid);
        return Err(EAGAIN);
    }
    drop(out);
    crate::timing("fork parent: snapshot sent");
    if flags & CLONE_VM == 0 {
        settid();
    }
    // Insert before watching, so an instant exit (auto-reap) finds its entry.
    if sibling.is_none() {
        p.children.m.lock().unwrap().insert(pid, ch.clone());
    }
    if flags & CLONE_PIDFD != 0 {
        // CLONE_PIDFD: a close-on-exec pidfd for the child, stored at `pidfd`.
        let fd = crate::pidfd::PidFd::open(p, pid).and_then(|pf| {
            p.fds
                .lock()
                .unwrap()
                .insert(OpenFile::new(FileKind::PidFd(pf), O_RDWR), true)
        });
        if let Err(e) = fd.and_then(|fd| crate::guest::write_val(&p.mem, pidfd, &fd)) {
            watch_child(p, ch);
            return Err(e);
        }
    }
    match sibling {
        None => watch_child(p, ch),
        Some(pp) => crate::sigbox::notify_adopt(p, pp),
    }
    // a traced thread first tells of the child (`trace_forked`)
    if flags & CLONE_VFORK != 0 && !crate::ptrace::forked() {
        vfork_wait(p, pid);
    }
    Ok(pid)
}

/// CLONE_VFORK: the parent goes on once the child has exec'd or ended.
/// shortcut: the memory is a copy all the same (see `Loan`), and this looks every millisecond.
pub fn vfork_wait(p: &Process, pid: u32) {
    use crate::proctab::{EXECED, EXITED, get};
    while get(pid).is_some_and(|i| i.state & (EXITED | EXECED) == 0) && !p.zapped() {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// A started `__fork` child that already has the snapshot header (and so has
/// mounted the container) and waits for the body. Process creation of
/// winlinux.exe costs ~100 ms before `main`: a spare takes it off fork()'s path.
/// One per process; it exits silently at EOF when this process ends unused.
static SPARE: std::sync::Mutex<Option<(Child, PipeW)>> = std::sync::Mutex::new(None);

/// Spares are only kept by processes that fork (the first fork starts one).
/// `WINLINUX_NO_SPARE=1` turns them off (debugging, tight --pids-limit).
fn spares_wanted() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("WINLINUX_NO_SPARE").is_none_or(|v| v != "1"))
}

fn take_spare() -> Option<(Child, PipeW)> {
    use windows_sys::Win32::{
        Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject as wait,
    };
    let (c, w) = SPARE.lock().unwrap().take()?;
    // SAFETY: live process handle owned by `c`.
    let running = unsafe { wait(c.h.0, 0) } == WAIT_TIMEOUT;
    running.then_some((c, w))
}

/// Every range of `now` starts where one of `sent` does.
fn covers(sent: &[(u64, u64)], now: &[(u64, u64)]) -> bool {
    now.iter().all(|n| sent.iter().any(|s| s.0 == n.0))
}

/// `start_child`, again if the host happens to have put its own memory where the guest
/// has some at a fixed address (F79): each process gets another random layout.
fn new_child(p: &Process) -> Result<(Child, PipeW), String> {
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};
    for _ in 0..10 {
        let (c, w) = start_child(p)?;
        let Some(ready) = &c.ready else {
            return Ok((c, w));
        };
        // SAFETY: two live handles owned by `c`; a child signals the first or exits.
        if unsafe { WaitForMultipleObjects(2, [ready.0, c.h.0].as_ptr(), 0, INFINITE) } == 0 {
            return Ok((c, w));
        }
    }
    Err("no child could take the parent's fixed address ranges".into())
}

/// Spawns `winlinux.exe __fork <h>` and sends it the snapshot header.
/// In a sandbox the supervisor does it for us (broker.rs).
fn start_child(p: &Process) -> Result<(Child, PipeW), String> {
    let (r, w) = pipe::pipe().map_err(|e| format!("pipe: errno {e}"))?;
    let (pid, h) = if engine_vfs::sandbox::active() {
        use windows_sys::Win32::System::Console::*;
        // SAFETY: trivially safe queries.
        let std = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
            .map(|n| unsafe { GetStdHandle(n) });
        engine_vfs::broker::fork(r.0, std).map_err(|e| format!("spawn failed: errno {e}"))?
    } else {
        // SAFETY: r is our own handle. It is the only guest-side handle the child
        // inherits; every fd handle is duplicated into it explicitly (F30).
        unsafe {
            windows_sys::Win32::Foundation::SetHandleInformation(
                r.0,
                windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT,
                windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT,
            )
        };
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let child = std::process::Command::new(exe)
            .arg("__fork")
            .arg(r.raw().to_string())
            .spawn()
            .map_err(|e| format!("spawn failed: {e}"))?;
        (child.id(), child.into_raw_handle() as _)
    };
    let low = p.mem.outside();
    // SAFETY: unnamed manual-reset event; a null handle is found by the wait.
    let ready = (!low.is_empty()).then(|| unsafe {
        Handle(windows_sys::Win32::System::Threading::CreateEventW(
            std::ptr::null(),
            1,
            0,
            std::ptr::null(),
        ))
    });
    let child = Child {
        pid,
        h: Handle(h),
        ready,
        low,
        code: Default::default(),
        pgid: Default::default(),
        job_seen: Default::default(),
        exit_sig: crate::signal::SIGCHLD,
        by: 0,
    };
    drop(r);
    let mut o = W(PipeW(w));
    let hdr = (|| -> std::io::Result<()> {
        o.0.write_all(MAGIC)?;
        o.u64(engine_cpu::cpu::syscall_entry_stub())?;
        o.u64(p.mount_args.len() as u64)?;
        for a in &p.mount_args {
            o.bytes(a.as_bytes())?;
        }
        o.u64(child.low.len() as u64)?;
        for &(lo, hi) in &child.low {
            o.u64(lo)?;
            o.u64(hi)?;
        }
        if let Some(r) = &child.ready {
            o.u64(dup_into(child.h.0 as usize, r.raw()))?;
        }
        Ok(())
    })();
    if hdr.is_err() {
        child.terminate(1);
        return Err("child closed the snapshot pipe".into());
    }
    Ok((child, o.0))
}

fn write_snapshot<T: Write>(
    p: &Process,
    ctx: &ThreadCtx,
    o: &mut W<T>,
    (child, child_h): (u32, usize),
    flags: u64,
    newsp: u64,
    ctid: u64,
    tls: u64,
) -> std::io::Result<()> {
    // (the header - magic, stub, mount args - was sent by start_child)
    // process
    o.u64(p.strace as u64)?;
    let (tracer, options, seized) = crate::ptrace::child_of(flags);
    for v in [tracer, options, seized as u32] {
        o.u64(v as u64)?;
    }
    o.bytes(&p.hostname)?;
    o.u64(p.pid as u64)?;
    for dir in [&p.cwd, &p.root] {
        let comps = dir.lock().unwrap().clone();
        o.u64(comps.len() as u64)?;
        for c in &comps {
            o.bytes(c)?;
        }
    }
    o.bytes(&p.exe.lock().unwrap())?;
    o.bytes(&p.cmdline.lock().unwrap())?;
    o.bytes(&p.comm_of(crate::current_tid()))?;
    o.u64(p.umask.load(Ordering::Relaxed) as u64)?;
    {
        let c = p.cred.lock().unwrap();
        for v in c.uid.iter().chain(&c.gid) {
            o.u64(*v as u64)?;
        }
        o.u64(c.groups.len() as u64)?;
        for g in &c.groups {
            o.u64(*g as u64)?;
        }
        let k = c.caps;
        for v in [
            k.eff,
            k.perm,
            k.inh,
            k.bnd,
            k.amb,
            k.sec as u64,
            k.nnp as u64,
            k.container,
        ] {
            o.u64(v)?;
        }
        for v in c.fs {
            o.u64(v.map_or(u64::MAX, u64::from))?;
        }
    }
    o.bytes(&crate::rlimit::save())?;
    o.bytes(&crate::seccomp::save())?;
    o.u64(p.attrs.dumpable.load(Ordering::SeqCst) as u64)?;
    o.u64(p.attrs.persona.load(Ordering::SeqCst) as u64)?;
    o.u64(p.attrs.auxv.load(Ordering::SeqCst))?;
    o.bytes(&p.environ.lock().unwrap())?;
    {
        let s = p.sig.lock().unwrap();
        for a in &s.actions {
            // SIG_IGN stays
            let clear = flags & CLONE_CLEAR_SIGHAND != 0 && a.handler > 1;
            for v in [a.handler, a.flags, a.restorer, a.mask] {
                o.u64(if clear { 0 } else { v })?;
            }
        }
        o.u64(crate::signal::mask())?;
        // a vfork child only execs: no debugger for each of those
        let watch = flags & CLONE_VFORK == 0
            && (s.actions.iter().enumerate()).any(|(sig, a)| crate::signal::wants_watch(sig, a));
        o.u64(watch as u64)?;
        // with CLONE_VM (and not vfork) the child would share the alternate stack
        let (sp, size, fl) = match flags & (CLONE_VM | CLONE_VFORK) {
            CLONE_VM => crate::signal::NO_ALTSTACK,
            _ => crate::signal::ALTSTACK.get(),
        };
        for v in [sp, size, fl as u64] {
            o.u64(v)?;
        }
    }
    // files (shared open file descriptions are sent once)
    let fds: Vec<(i32, FdEntry)> = {
        let t = p.fds.lock().unwrap();
        t.fds
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.clone().map(|e| (i as i32, e)))
            .collect()
    };
    let mut files: Vec<Arc<OpenFile>> = Vec::new();
    let mut idx = Vec::new();
    for (_, e) in &fds {
        let i = files
            .iter()
            .position(|f| Arc::ptr_eq(f, &e.file))
            .unwrap_or_else(|| {
                files.push(e.file.clone());
                files.len() - 1
            });
        idx.push(i);
    }
    o.u64(files.len() as u64)?;
    for f in &files {
        encode_file(o, f, Some(child), &|h| dup_into(child_h, h))?;
    }
    o.u64(fds.len() as u64)?;
    for ((fd, e), i) in fds.iter().zip(idx) {
        o.u64(*fd as u64)?;
        o.u64(i as u64)?;
        o.u64(e.cloexec as u64)?;
    }
    // cpu
    let sites = engine_cpu::cpu::ud2_sites();
    o.u64(sites.len() as u64)?;
    for s in sites {
        o.u64(s)?;
    }
    let mut regs = ctx.regs.clone();
    regs.rax = 0;
    regs.r11 = regs.rflags;
    if newsp != 0 {
        regs.rsp = newsp;
    }
    if flags & CLONE_SETTLS != 0 {
        regs.fs_base = tls;
    }
    for v in regs_to_array(&regs) {
        o.u64(v)?;
    }
    o.0.write_all(&ctx.xsave)?;
    o.u64(ctx.a64.is_some() as u64)?;
    if let Some(a) = &ctx.a64 {
        let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
        for v in a.regs.for_child(newsp, tls).save() {
            o.u64(v)?;
        }
    }
    o.u64(if flags & CLONE_CHILD_SETTID != 0 {
        ctid
    } else {
        0
    })?;
    // memory, with the map frozen against other threads' munmap/mprotect (B-G3).
    // shortcut: threads still running guest code can tear the copy (D8), until they are
    // suspended for the snapshot.
    // what the child gives back of its memory (`Loan`)
    let loan = match flags & (CLONE_VM | CLONE_VFORK) == CLONE_VM | CLONE_VFORK {
        true if p.threads.load(Ordering::SeqCst) <= 1 => Loan::ALL,
        shared => shared as u64,
    };
    o.u64(ctx.regs.rsp)?;
    o.u64(loan)?;
    p.mem
        .frozen(|map| snapshot_memory(o, child_h, loan != 0, map))?;
    o.0.flush()
}

/// Runs of memory from this size on do not go through the pipe: the child reads them from
/// us with several threads (`Pull`), while we wait.
const DIRECT: usize = 256 << 10;

fn snapshot_memory<T: Write>(
    o: &mut W<T>,
    child_h: usize,
    lend: bool,
    map: mem::Frozen,
) -> std::io::Result<()> {
    let (views, vmas) = (map.views, map.vmas);
    o.u64(map.brk.0)?;
    o.u64(map.brk.1)?;
    o.u64(map.arena)?;
    o.u64(crate::memory::BARRIER.load(Ordering::SeqCst) as u64)?;
    // MAP_SHARED views and what is shown of images: the child maps the same at the same bases.
    // shortcut: what a debugger wrote into code that is shown stays with the parent.
    let mut objs: Vec<&Arc<Object>> = Vec::new();
    for (_, v) in &views {
        if !objs.iter().any(|o| Arc::ptr_eq(o, &v.obj)) {
            objs.push(&v.obj);
        }
    }
    o.u64(objs.len() as u64)?;
    for v in &objs {
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // SAFETY: duplicating our own section or file handle into the (suspended-on-pipe) child.
        unsafe {
            use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
            use windows_sys::Win32::System::Threading::GetCurrentProcess;
            DuplicateHandle(
                GetCurrentProcess(),
                v.handle as _,
                child_h as _,
                &mut h,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );
        }
        let flags = [v.write, v.exec, v.image].map(u64::from);
        for x in [h as u64, v.ino, v.size].into_iter().chain(flags) {
            o.u64(x)?;
        }
    }
    o.u64(views.len() as u64)?;
    for (base, v) in &views {
        let i = objs.iter().position(|o| Arc::ptr_eq(o, &v.obj));
        for x in [*base, v.size, v.offset, i.unwrap_or(0) as u64] {
            o.u64(x)?;
        }
    }
    let mut done = None;
    // our process for reading, and what the child sets when it has read everything
    for h in {
        use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows_sys::Win32::System::Threading::*;
        // SAFETY: handles of our own or of the child, which we hold; checked below.
        unsafe {
            let ev = Handle(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()));
            let me = GetCurrentProcess();
            let (mut p, mut e) = (std::ptr::null_mut(), std::ptr::null_mut());
            let access = match lend {
                true => PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                false => PROCESS_VM_READ,
            };
            let ok = DuplicateHandle(me, me, child_h as _, &mut p, access, 0, 0) != 0
                && DuplicateHandle(me, ev.0, child_h as _, &mut e, 0, 0, DUPLICATE_SAME_ACCESS)
                    != 0;
            if ok {
                done = Some(ev);
            }
            [p as u64, e as u64]
        }
    } {
        o.u64(h)?;
    }
    let mut direct = false;
    let images = views.iter().filter(|(_, v)| v.obj.image);
    // the child has these pages already: shown from an image, or never touched
    let images = images.map(|(b, v)| *b..b + v.size);
    let mut there: Vec<_> = images.chain(map.untouched).collect();
    there.sort_by_key(|r| r.start);
    o.u64(vmas.len() as u64)?;
    for (start, v) in vmas {
        o.u64(start)?;
        o.u64(v.end)?;
        o.u64(v.prot as u64)?;
        o.bytes(v.name.as_bytes())?;
        o.u64((v.flags & !mem::LOCKED) as u64)?;
        o.u64(v.shm as u64)?;
        for x in [v.file.dev, v.file.ino, v.file.offset] {
            o.u64(x)?;
        }
        o.u64(v.shared as u64)?;
        if v.shared {
            continue; // the child maps the view itself
        }
        if v.prot == PROT_NONE || v.flags & (mem::GUARD | mem::WIPEONFORK | mem::DONTFORK) != 0 {
            o.u64(0)?;
            continue;
        }
        // SAFETY: a non-PROT_NONE VMA is host-readable (win_prot never produces write-only or
        // execute-only pages), but for what is in `there`; the map is frozen by the caller.
        let mem =
            unsafe { std::slice::from_raw_parts(start as *const u8, (v.end - start) as usize) };
        let inside = there.iter().filter(|r| r.end > start && r.start < v.end);
        let skip = inside.map(|r| {
            let at = |a: u64| a.saturating_sub(start) as usize;
            at(r.start)..at(r.end)
        });
        let runs = nonzero_runs(mem, &skip.collect::<Vec<_>>());
        o.u64(runs.len() as u64)?;
        for (a, b) in runs {
            let own = b - a < DIRECT || done.is_none();
            for x in [a, b - a, own as usize] {
                o.u64(x as u64)?;
            }
            if own {
                o.0.write_all(&mem[a..b])?;
            }
            direct |= !own;
        }
    }
    o.0.flush()?;
    if let Some(ev) = done.filter(|_| direct) {
        use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};
        let hs = [ev.0, child_h as _];
        // SAFETY: two live handles.
        if unsafe { WaitForMultipleObjects(2, hs.as_ptr(), 0, INFINITE) } != 0 {
            return Err(std::io::Error::other("the child ended"));
        }
    }
    Ok(())
}

/// Page-granular [start, end) runs of pages that are not all zero, nor in `skip`: ranges,
/// ascending.
fn nonzero_runs(mem: &[u8], skip: &[Range<usize>]) -> Vec<(usize, usize)> {
    const ZERO: [u8; PAGE as usize] = [0; PAGE as usize];
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut from = 0;
    for r in skip.iter().chain([&(mem.len()..mem.len())]) {
        let to = r.start.min(mem.len());
        let part = mem.get(from..to).unwrap_or_default();
        for (i, pg) in part.chunks(PAGE as usize).enumerate() {
            if *pg == ZERO {
                continue;
            }
            let a = from + i * PAGE as usize;
            let b = a + pg.len();
            match runs.last_mut() {
                Some(r) if r.1 == a => r.1 = b,
                _ => runs.push((a, b)),
            }
        }
        from = r.end;
    }
    runs
}

fn regs_to_array(r: &engine_cpu::GuestRegs) -> [u64; 20] {
    [
        r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10, r.r11, r.r12,
        r.r13, r.r14, r.r15, r.rip, r.rflags, r.fs_base, r.gs_base,
    ]
}

/// A child of CLONE_VM | CLONE_VFORK runs in its parent's memory, while the calling thread
/// waits. Here it has a copy, so when it ends without an execve it puts what it has changed
/// into the parent: posix_spawn of glibc learns in this way that a program was not started.
/// shortcut: nothing is given back at an execve; of a parent with more threads only what lies
/// on the stack just above the calling frame. Upgrade when a program needs more of vfork.
pub struct Loan {
    parent: Handle,
    /// Parent with other threads: this piece of the stack as it was, and where it is.
    was: Option<(u64, Vec<u8>)>,
}

impl Loan {
    const ALL: u64 = 2;
    const STACK: u64 = 64 << 10;

    /// `sp`: the stack pointer of the thread that waits.
    fn new(p: &Process, parent: Handle, sp: u64, all: bool) -> Loan {
        let stack = || {
            let (_, v) = p.mem.vma_at(sp).filter(|(_, v)| !v.shared)?;
            let mut b = vec![0; (v.end - sp).min(Self::STACK) as usize];
            crate::guest::read(&p.mem, sp, &mut b).ok()?;
            Some((sp, b))
        };
        let was = if all {
            None
        } else {
            stack().or(Some((sp, vec![])))
        };
        Loan { parent, was }
    }

    pub fn give_back(self, p: &Process) {
        if let Some((at, was)) = &self.was {
            // byte for byte: the parent's other threads may have changed what is beside it
            let mut now = vec![0; was.len()];
            if crate::guest::read(&p.mem, *at, &mut now).is_ok() {
                self.put(*at, &now, was, 1);
            }
            return;
        }
        const PIECE: u64 = 1 << 20;
        let (mut own, mut its) = (vec![0u8; PIECE as usize], vec![0u8; PIECE as usize]);
        for (start, v) in p.mem.vmas() {
            let gone = mem::GUARD | mem::WIPEONFORK | mem::DONTFORK;
            if v.shared || v.prot & PROT_WRITE == 0 || v.flags & gone != 0 {
                continue;
            }
            for at in (start..v.end).step_by(PIECE as usize) {
                let n = (v.end - at).min(PIECE) as usize;
                if self.get(at, &mut its[..n])
                    && crate::guest::read(&p.mem, at, &mut own[..n]).is_ok()
                {
                    self.put(at, &own[..n], &its[..n], PAGE as usize);
                }
            }
        }
    }

    fn get(&self, at: u64, b: &mut [u8]) -> bool {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        let (to, n) = (b.as_mut_ptr().cast(), std::ptr::null_mut());
        // SAFETY: `b` is writable for its length; the OS checks the source.
        unsafe { ReadProcessMemory(self.parent.0, at as _, to, b.len(), n) != 0 }
    }

    /// Writes the runs of `unit` bytes of `now` that differ from `was` to `at` in the parent.
    fn put(&self, at: u64, now: &[u8], was: &[u8], unit: usize) {
        use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        for (lo, hi) in changed(now, was, unit) {
            let b = &now[lo..hi];
            let (to, from) = ((at + lo as u64) as _, b.as_ptr().cast());
            // SAFETY: `b` is readable; the OS checks the destination, memory of the guest
            // whose thread waits for us.
            unsafe { WriteProcessMemory(self.parent.0, to, from, b.len(), std::ptr::null_mut()) };
        }
    }
}

/// [start, end) runs of `unit` bytes in which `a` and `b`, of one length, differ.
fn changed(a: &[u8], b: &[u8], unit: usize) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (i, (x, y)) in a.chunks(unit).zip(b.chunks(unit)).enumerate() {
        if x == y {
            continue;
        }
        let (lo, hi) = (i * unit, i * unit + x.len());
        match runs.last_mut() {
            Some(r) if r.1 == lo => r.1 = hi,
            _ => runs.push((lo, hi)),
        }
    }
    runs
}

/// The parent's side of `DIRECT` runs: its process, and an event it waits for.
struct Pull {
    parent: Handle,
    done: Handle,
    runs: Vec<(u64, usize)>,
}

impl Pull {
    /// Copies all runs to the same addresses here, then lets the parent go on. Gives the
    /// handle of the parent back.
    fn run(self) -> Result<Handle, String> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::SetEvent;
        const PIECE: usize = 4 << 20;
        let pieces = self.runs.iter().flat_map(|&(at, len)| {
            let piece = move |o: usize| (at + o as u64, PIECE.min(len - o));
            (0..len).step_by(PIECE).map(piece)
        });
        let pieces: Vec<_> = pieces.collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicBool::new(false);
        let parent = self.parent.0 as usize;
        let work = || {
            while let Some(&(at, len)) = pieces.get(next.fetch_add(1, Ordering::SeqCst)) {
                let p = at as *mut std::ffi::c_void;
                // SAFETY: the caller has just mapped the range writable, and no guest
                // thread runs yet; the parent keeps its side as it is until `done`.
                let ok =
                    unsafe { ReadProcessMemory(parent as _, p, p, len, std::ptr::null_mut()) != 0 };
                failed.fetch_or(!ok, Ordering::SeqCst);
            }
        };
        std::thread::scope(|s| {
            for _ in 1..pieces.len().min(4) {
                s.spawn(work);
            }
            work();
        });
        // SAFETY: our own event handle.
        unsafe { SetEvent(self.done.0) };
        match failed.into_inner() {
            true => Err("fork: cannot read the parent's memory".into()),
            false => Ok(self.parent),
        }
    }
}

/// Child side: reads the snapshot from inherited pipe `handle`, mounts the rootfs via
/// `mount(mount_args)`, rebuilds the process and runs it to completion.
pub fn child_main(
    handle: u64,
    mount: impl FnOnce(&[String]) -> Result<Overlay, String>,
) -> Result<Exit, String> {
    crate::timing("fork child: main");
    // EOF in the header or right after it = a spare whose parent ended: nothing to say
    let e = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            std::process::exit(0);
        }
        format!("fork snapshot: {e}")
    };
    let mut i = Rd(BufReader::with_capacity(
        1 << 20,
        PipeR(Handle(handle as _)),
    ));
    let mut magic = [0; 8];
    i.0.read_exact(&mut magic).map_err(e)?;
    if &magic != MAGIC {
        return Err("bad fork snapshot".into());
    }
    engine_cpu::cpu::set_entry_stub_address(i.u64().map_err(e)?);
    let n = i.u64().map_err(e)?;
    let mut args = Vec::new();
    for _ in 0..n {
        args.push(String::from_utf8_lossy(&i.bytes().map_err(e)?).into_owned());
    }
    let mut low = Vec::new();
    for _ in 0..i.u64().map_err(e)? {
        low.push((i.u64().map_err(e)?, i.u64().map_err(e)?));
    }
    if !low.is_empty() {
        let ready = Handle(i.u64().map_err(e)? as _);
        if !engine_cpu::mem::reserve_early(&low) {
            std::process::exit(75); // the parent starts another child
        }
        // SAFETY: an event handle the parent duplicated into this process.
        unsafe { windows_sys::Win32::System::Threading::SetEvent(ready.0) };
    }
    crate::timing("fork child: snapshot header read");
    let ov = mount(&args)?;
    crate::timing("fork child: container mounted");
    let strace = i.u64().map_err(e)? != 0;
    let e = |e: std::io::Error| format!("fork snapshot: {e}");
    let mut trace = || i.u64().map(|v| v as u32).map_err(e);
    crate::ptrace::inherit((trace()?, trace()?, trace()? != 0));
    let hostname = String::from_utf8_lossy(&i.bytes().map_err(e)?).into_owned();
    let mut p = Process::new(ov, &hostname, strace)?;
    p.mount_args = args;
    p.ppid = i.u64().map_err(e)? as u32;
    p.pid = std::process::id();
    for dir in [&p.cwd, &p.root] {
        for _ in 0..i.u64().map_err(e)? {
            let c = i.bytes().map_err(e)?;
            dir.lock().unwrap().push(c);
        }
    }
    *p.exe.lock().unwrap() = i.bytes().map_err(e)?;
    *p.cmdline.lock().unwrap() = i.bytes().map_err(e)?;
    *p.comm.lock().unwrap() = i.bytes().map_err(e)?;
    p.umask.store(i.u64().map_err(e)? as u32, Ordering::Relaxed);
    {
        let mut c = p.cred.lock().unwrap();
        for k in 0..6 {
            let v = i.u64().map_err(e)? as u32;
            if k < 3 {
                c.uid[k] = v
            } else {
                c.gid[k - 3] = v
            }
        }
        let n = i.u64().map_err(e)?.min(65536);
        c.groups = (0..n)
            .map(|_| i.u64().map(|g| g as u32))
            .collect::<Result<_, _>>()
            .map_err(e)?;
        let mut v = [0u64; 8];
        for x in &mut v {
            *x = i.u64().map_err(e)?;
        }
        let [eff, perm, inh, bnd, amb, sec, nnp, container] = v;
        c.caps = crate::Caps {
            eff,
            perm,
            inh,
            bnd,
            amb,
            sec: sec as u32,
            nnp: nnp != 0,
            container,
        };
        for f in &mut c.fs {
            *f = u32::try_from(i.u64().map_err(e)?).ok();
        }
    }
    crate::rlimit::load(&i.bytes().map_err(e)?);
    crate::seccomp::load(&i.bytes().map_err(e)?);
    p.attrs
        .dumpable
        .store(i.u64().map_err(e)? != 0, Ordering::SeqCst);
    p.attrs
        .persona
        .store(i.u64().map_err(e)? as u32, Ordering::SeqCst);
    p.attrs.auxv.store(i.u64().map_err(e)?, Ordering::SeqCst);
    *p.environ.lock().unwrap() = i.bytes().map_err(e)?;
    {
        let mut s = p.sig.lock().unwrap();
        for a in s.actions.iter_mut() {
            *a = KSigaction {
                handler: i.u64().map_err(e)?,
                flags: i.u64().map_err(e)?,
                restorer: i.u64().map_err(e)?,
                mask: i.u64().map_err(e)?,
            };
        }
        crate::signal::init_thread(i.u64().map_err(e)?);
        if i.u64().map_err(e)? != 0 {
            crate::watch_faults();
        }
        let [sp, size, fl] = [i.u64(), i.u64(), i.u64()];
        let alt = (sp.map_err(e)?, size.map_err(e)?, fl.map_err(e)? as i32);
        crate::signal::ALTSTACK.set(alt);
    }
    // files
    let n = i.u64().map_err(e)?;
    let mut files: Vec<Option<Arc<OpenFile>>> = Vec::new();
    let mut pend = Vec::new();
    for _ in 0..n {
        files.push(decode_file(&mut i, &p, &|h| h, &mut pend)?);
    }
    {
        let mut t = p.fds.lock().unwrap();
        *t = Default::default();
        let n = i.u64().map_err(e)?;
        for _ in 0..n {
            let fd = i.u64().map_err(e)? as i32;
            let k = i.u64().map_err(e)? as usize;
            let cloexec = i.u64().map_err(e)? != 0;
            if let Some(Some(f)) = files.get(k) {
                t.set(
                    fd,
                    FdEntry {
                        file: f.clone(),
                        cloexec,
                    },
                );
            }
        }
        for (ep, list) in pend {
            let FileKind::Epoll(e) = &ep.kind else {
                continue;
            };
            for (fd, events, data) in list {
                let Some(Some(t)) = t.fds.get(fd as usize) else {
                    continue;
                };
                e.insert(fd, &t.file, events, data);
            }
        }
    }
    drop(files);
    // cpu
    let n = i.u64().map_err(e)?;
    for _ in 0..n {
        engine_cpu::cpu::register_ud2_site(i.u64().map_err(e)?);
    }
    let mut ctx = ThreadCtx::new();
    let mut r = [0u64; 20];
    for v in r.iter_mut() {
        *v = i.u64().map_err(e)?;
    }
    let g = &mut ctx.regs;
    [
        g.rax, g.rbx, g.rcx, g.rdx, g.rsi, g.rdi, g.rbp, g.rsp, g.r8, g.r9, g.r10, g.r11, g.r12,
        g.r13, g.r14, g.r15, g.rip, g.rflags, g.fs_base, g.gs_base,
    ] = r;
    let mut xs = vec![0u8; XSAVE_SIZE];
    i.0.read_exact(&mut xs).map_err(e)?;
    ctx.xsave.copy_from_slice(&xs);
    if i.u64().map_err(e)? != 0 {
        let mut s = [0; engine_cpu::a64::SAVED];
        for v in s.iter_mut() {
            *v = i.u64().map_err(e)?;
        }
        engine_cpu::a64::activate();
        let regs = engine_cpu::a64::Regs::restore(&s);
        ctx.a64 = Some(engine_cpu::a64::State::new(regs));
    }
    let ctid = i.u64().map_err(e)?;
    // memory
    let (sp, loan) = (i.u64().map_err(e)?, i.u64().map_err(e)?);
    let (bb, bc) = (i.u64().map_err(e)?, i.u64().map_err(e)?);
    let arena = i.u64().map_err(e)?;
    if arena != p.mem.arena().0 {
        return Err(format!(
            "fork: child arena at {:#x}, parent at {arena:#x}",
            p.mem.arena().0
        ));
    }
    p.mem.set_brk_state(bb, bc);
    crate::memory::BARRIER.store(i.u64().map_err(e)? != 0, Ordering::SeqCst);
    let n = i.u64().map_err(e)?;
    let mut objs = Vec::new();
    for _ in 0..n {
        let mut x = [0u64; 6];
        for v in x.iter_mut() {
            *v = i.u64().map_err(e)?;
        }
        objs.push(Arc::new(Object {
            handle: x[0] as usize,
            ino: x[1],
            size: x[2],
            write: x[3] != 0,
            exec: x[4] != 0,
            image: x[5] != 0,
        }));
    }
    let n = i.u64().map_err(e)?;
    for _ in 0..n {
        let mut x = [0u64; 4];
        for v in x.iter_mut() {
            *v = i.u64().map_err(e)?;
        }
        let view = View {
            size: x[1],
            offset: x[2],
            obj: objs
                .get(x[3] as usize)
                .ok_or("fork: no such object")?
                .clone(),
            mapped: 0,
        };
        p.mem
            .restore_view(x[0], &view)
            .map_err(|en| format!("fork: map shared view {:#x}: errno {en}", x[0]))?;
    }
    let mut pull = Pull {
        parent: Handle(i.u64().map_err(e)? as _),
        done: Handle(i.u64().map_err(e)? as _),
        runs: Vec::new(),
    };
    let mut finish = Vec::new();
    let n = i.u64().map_err(e)?;
    for _ in 0..n {
        let (start, end, prot) = (
            i.u64().map_err(e)?,
            i.u64().map_err(e)?,
            i.u64().map_err(e)? as u32,
        );
        let name = String::from_utf8_lossy(&i.bytes().map_err(e)?).into_owned();
        let len = end - start;
        let (flags, shm) = (i.u64().map_err(e)? as u32, i.u64().map_err(e)? as i32);
        let file = mem::FileId {
            dev: i.u64().map_err(e)?,
            ino: i.u64().map_err(e)?,
            offset: i.u64().map_err(e)?,
        };
        if i.u64().map_err(e)? != 0 {
            let v = Vma {
                end,
                prot,
                name,
                shared: true,
                shm,
                file,
                ..Default::default()
            };
            p.mem
                .restore_vma(start, v)
                .map_err(|en| format!("fork: shared vma {start:#x}: errno {en}"))?;
            p.mem.restore_flags(start, end, flags);
            continue;
        }
        let initial = if prot == PROT_NONE {
            PROT_NONE
        } else {
            PROT_READ | PROT_WRITE
        };
        p.mem
            .map(start, len, initial, true, false, &name)
            .map_err(|en| format!("fork: map {start:#x}+{len:#x}: errno {en}"))?;
        p.mem.set_file(start, end, file);
        let runs = i.u64().map_err(e)?;
        for _ in 0..runs {
            let (off, n) = (i.u64().map_err(e)?, i.u64().map_err(e)?);
            if off.checked_add(n).is_none_or(|end| end > len) {
                return Err("fork: run outside VMA".into());
            }
            if i.u64().map_err(e)? == 0 {
                if !p.mem.check(start + off, n, PROT_WRITE) {
                    return Err("fork: no memory".into());
                }
                pull.runs.push((start + off, n as usize));
                continue;
            }
            let mut data = vec![0; n as usize];
            i.0.read_exact(&mut data).map_err(e)?;
            crate::guest::write(&p.mem, start + off, &data)
                .map_err(|en| format!("fork: write: errno {en}"))?;
        }
        finish.push((start, end, prot, initial, flags));
    }
    let parent = pull.run()?;
    if loan != 0 && !parent.0.is_null() {
        *p.loan.lock().unwrap() = Some(Loan::new(&p, parent, sp, loan == Loan::ALL));
    }
    for (start, end, prot, initial, flags) in finish {
        let len = end - start;
        if prot != initial {
            p.mem
                .protect(start, len, prot)
                .map_err(|en| format!("fork: protect: errno {en}"))?;
        }
        if flags != 0 {
            p.mem.restore_flags(start, end, flags);
        }
        if flags & mem::GROWSDOWN != 0 {
            crate::watch_faults();
        }
        if prot & PROT_EXEC != 0 {
            // SAFETY: flushing our own freshly written code range.
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache(
                    windows_sys::Win32::System::Threading::GetCurrentProcess(),
                    start as _,
                    len as usize,
                )
            };
        }
    }
    crate::sysvshm::inherited(&p);
    if ctid != 0 {
        let _ = crate::guest::write_val(&p.mem, ctid, &p.pid);
    }
    p.hard_exit = exit_win;
    let p = Arc::new(p);
    crate::rlimit::start(&p);
    crate::timing("fork child: snapshot restored, running");
    Ok(p.run(ctx))
}

/// Duplicates our handle `h` into process `target`; 0 on failure (the child then
/// sees the fd closed).
fn dup_into(target: usize, h: u64) -> u64 {
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut out = std::ptr::null_mut();
    // SAFETY: duplicating one of our own handles into a process handle we hold.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h as _,
            target as _,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    out as u64
}

fn exit_win(e: Exit) -> ! {
    std::process::exit(e.win_code() as i32)
}

/// One forked (or adopted) child. A child adopted after it ended has no handle. Its process handle closes only when the last `Arc` drops, so a
/// waiter or watcher holding the entry can never see the handle value reused (B-G7);
/// Windows also keeps the pid reserved while it is open (zombie semantics).
pub struct Child {
    pub pid: u32,
    pub(crate) h: Handle,
    /// Set by the child once it has taken `low`, our ranges outside the arena (if any).
    ready: Option<Handle>,
    low: Vec<(u64, u64)>,
    /// Windows exit code, set (under the table lock) by the watcher at exit.
    code: std::sync::OnceLock<u32>,
    /// Last known process group, for wait(-pgid) after the child's row is gone.
    pgid: std::sync::atomic::AtomicU32,
    /// Last job-control event (proctab `job`) reported by wait.
    job_seen: std::sync::atomic::AtomicU32,
    /// The signal its end sends us (clone's exit signal), and the thread that made it.
    exit_sig: u32,
    by: u32,
}

impl Child {
    /// wait's __WCLONE, __WALL and __WNOTHREAD: a child whose end is not told by SIGCHLD
    /// (until it calls execve) is only for a wait that asks for it.
    fn eligible(&self, opts: u64) -> bool {
        let clone = self.exit_sig != crate::signal::SIGCHLD
            && crate::proctab::get(self.pid).is_none_or(|i| i.state & crate::proctab::EXECED == 0);
        (opts & WALL != 0 || clone == (opts & WCLONE != 0))
            && (opts & WNOTHREAD == 0 || self.by == crate::current_tid())
    }
    fn dead(&self) -> bool {
        use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::*};
        // SAFETY: live process handle owned by this entry.
        unsafe { WaitForSingleObject(self.h.0, 0) == WAIT_OBJECT_0 }
    }
    fn terminate(&self, code: u32) {
        // SAFETY: live process handle owned by this entry.
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(self.h.0, code) };
    }
}

/// The children of this process: exited-but-unreaped entries are zombies. Waiters
/// sleep on `w` (never on a child handle), so any number of children can be waited
/// for at once (no 64-handle limit).
#[derive(Default)]
pub struct Children {
    m: std::sync::Mutex<std::collections::BTreeMap<u32, Arc<Child>>>,
    w: Arc<crate::waiter::Waiters>,
}

impl Children {
    /// Wakes blocked waiters (a child stopped or continued).
    pub fn wake(&self) {
        self.w.notify();
    }

    pub fn get(&self, pid: u32) -> Option<Arc<Child>> {
        self.m.lock().unwrap().get(&pid).cloned()
    }
}

pub const WNOTHREAD: u64 = 0x2000_0000;
pub const WALL: u64 = 0x4000_0000;
pub const WCLONE: u64 = 0x8000_0000;

/// Which children a wait4/waitid call is about.
#[derive(Clone, Copy)]
pub enum Sel {
    Any,
    Pid(u32),
    Pgrp(u32),
}

/// wait4/waitid: returns (pid, Linux wait status), or (0, 0) for WNOHANG with
/// nothing ready. `nowait` (WNOWAIT) reports the child without reaping it;
/// `exited` = false (waitid without WEXITED) reports nothing. Blocking waits
/// return EINTR when a signal is pending (bash `trap ... TERM; wait $child`).
/// `jobs`: WUNTRACED/WSTOPPED (2) and WCONTINUED (8) also report a stopped
/// (status sig << 8 | 0x7f) or continued (0xffff) child once per event.
/// `jobs` also carries the __W* options (`Child::eligible`).
pub fn wait(
    p: &Arc<Process>,
    sel: Sel,
    nohang: bool,
    nowait: bool,
    exited: bool,
    jobs: u64,
) -> R<(u32, i32)> {
    let c = &p.children;
    let _reg = c.w.join();
    loop {
        crate::ptrace::adopt(p);
        let hit = |tid, tgid| match sel {
            Sel::Any => true,
            Sel::Pid(pid) => tid == pid,
            Sel::Pgrp(g) => crate::proctab::get(tgid).is_some_and(|i| i.pgid == g),
        };
        let mut any = match crate::ptrace::news(p, hit, nowait, exited) {
            Ok(told) => return Ok(told),
            Err(any) => any,
        };
        let mut m = c.m.lock().unwrap();
        let mut done = None;
        // dead, but its watcher has not come round yet: a pidfd already says so
        let mut ending = false;
        for ch in m.values() {
            let hit = match sel {
                Sel::Any => true,
                Sel::Pid(pid) => ch.pid == pid,
                Sel::Pgrp(g) => {
                    if ch.code.get().is_none()
                        && let Some(i) = crate::proctab::get(ch.pid)
                    {
                        ch.pgid.store(i.pgid, Ordering::Relaxed);
                    }
                    ch.pgid.load(Ordering::Relaxed) == g
                }
            };
            let hit = hit && ch.eligible(jobs);
            // a zombie is nothing to wait for without WEXITED
            any |= hit && (exited || ch.code.get().is_none());
            if hit
                && exited
                && let Some(&code) = ch.code.get()
                && !crate::ptrace::threads_left(p, ch.pid)
            {
                done = Some((ch.pid, code));
                break;
            }
            ending |= hit && exited && ch.dead();
            if hit
                && !crate::ptrace::is_tracee(ch.pid)
                && jobs & 0xa != 0
                && ch.code.get().is_none()
                && let Some(i) = crate::proctab::get(ch.pid)
                && i.job != ch.job_seen.load(Ordering::Relaxed)
            {
                let (kind, sig) = (i.job >> 8 & 0xff, (i.job & 0xff) as i32);
                let st = match kind {
                    crate::proctab::JOB_STOPPED if jobs & 2 != 0 => sig << 8 | 0x7f,
                    crate::proctab::JOB_CONTINUED if jobs & 8 != 0 => 0xffff,
                    _ => continue,
                };
                if !nowait {
                    ch.job_seen.store(i.job, Ordering::Relaxed);
                }
                return Ok((ch.pid, st));
            }
        }
        if let Some((pid, code)) = done {
            if !nowait {
                // drops the handle once the watcher is done too
                if let Some(ch) = m.remove(&pid) {
                    crate::rusage::reaped(ch.h.0);
                    crate::proctab::free(pid);
                }
                crate::ptrace::forget(pid);
            }
            return Ok((pid, wait_status(code)));
        }
        if !any {
            drop(m);
            // an orphan whose notice is still on the way
            if adopt(p) {
                continue;
            }
            return Err(ECHILD);
        }
        if nohang && !ending {
            return Ok((0, 0));
        }
        if p.signal_pending() && !ending {
            return Err(EINTR);
        }
        drop(m);
        crate::waiter::sleep(&[], None);
    }
}

/// Starts the watcher of `ch`, one thread that waits for it to end.
/// shortcut: one small host thread per live child, until thread-pool waits
/// (RegisterWaitForSingleObject) are needed for thousands of children.
fn watch_child(p: &Arc<Process>, ch: Arc<Child>) {
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    let weak = Arc::downgrade(p);
    let _ = std::thread::Builder::new()
        .name(format!("reaper-{}", ch.pid))
        .stack_size(64 << 10)
        .spawn(move || {
            let mut code = 0u32;
            // SAFETY: ch keeps the process handle open for the whole wait.
            unsafe {
                WaitForSingleObject(ch.h.0, INFINITE);
                GetExitCodeProcess(ch.h.0, &mut code);
            }
            if let Some(p) = weak.upgrade() {
                child_ended(&p, &ch, code);
            }
        });
}

/// A child ended: hands its children on, records the status, wakes waiters, auto-reaps
/// when SIGCHLD is SIG_IGN or SA_NOCLDWAIT, and raises SIGCHLD.
fn child_ended(p: &Arc<Process>, ch: &Child, code: u32) {
    let uid = crate::proctab::get(ch.pid).map_or(0, |i| i.ruid);
    if let Some(g) = crate::proctab::pgid_of(ch.pid) {
        ch.pgid.store(g, Ordering::Relaxed);
    }
    // before the status is published: whoever reaps the child finds its orphans moved
    crate::proctab::set_exited(ch.pid, code);
    if let Some(to) = crate::proctab::orphan(ch.pid) {
        if to == p.pid {
            adopt(p);
        } else {
            crate::sigbox::notify_adopt(p, to);
        }
    }
    let reap = {
        let a = p.sig.lock().unwrap().actions[crate::signal::SIGCHLD as usize];
        ch.exit_sig == crate::signal::SIGCHLD && (a.handler == 1 || a.flags & SA_NOCLDWAIT != 0)
    };
    crate::futex_shared::died(&p.hostname);
    crate::sysvipc::gone(p, ch.pid);
    {
        let mut m = p.children.m.lock().unwrap();
        let _ = ch.code.set(code);
        if reap {
            m.remove(&ch.pid);
            crate::proctab::free(ch.pid);
        }
    }
    let st = wait_status(code);
    let (si_code, status) = chld_code(st);
    // Linux order (F44): SIGCHLD is pending before a waiter can reap the child,
    // else it lands late and interrupts the parent's next blocking call.
    // Always generated: `raise` drops it when ignored and unblocked, but a blocked
    // SIGCHLD must reach sigtimedwait/signalfd (tini, s6).
    if ch.exit_sig != 0 {
        p.raise(crate::signal::SigInfo {
            code: si_code,
            status,
            uid,
            ..crate::signal::SigInfo::user(ch.exit_sig, ch.pid)
        });
    }
    let _g = p.children.m.lock().unwrap();
    p.children.wake();
}

/// Takes the processes reparented to us (we are a subreaper, init, or the parent of a
/// CLONE_PARENT clone) as children. True if there were any.
pub fn adopt(p: &Arc<Process>) -> bool {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let rows = crate::proctab::take_orphans(p.pid);
    for i in &rows {
        let h = if i.zombie() {
            std::ptr::null_mut()
        } else {
            let access =
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
            // SAFETY: plain OpenProcess on a winpid from the process table.
            unsafe { OpenProcess(access, 0, i.winpid) }
        };
        let gone = h.is_null();
        let ch = Arc::new(Child {
            pid: i.pid,
            h: Handle(h),
            ready: None,
            low: Vec::new(),
            code: Default::default(),
            pgid: i.pgid.into(),
            job_seen: i.job.into(),
            exit_sig: crate::signal::SIGCHLD,
            by: 0,
        });
        p.children.m.lock().unwrap().insert(i.pid, ch.clone());
        if gone {
            child_ended(p, &ch, i.status);
        } else {
            watch_child(p, ch);
        }
    }
    !rows.is_empty()
}

/// Wait status -> (si_code CLD_EXITED / KILLED / DUMPED, si_status).
pub fn chld_code(st: i32) -> (i32, i32) {
    match st {
        _ if st & 0x7f == 0 => (1, (st >> 8) & 0xff),
        _ if st & 0x80 != 0 => (3, st & 0x7f),
        _ => (2, st & 0x7f),
    }
}

/// Windows exit code of a winlinux child -> Linux wait(2) status.
pub fn wait_status(code: u32) -> i32 {
    if code & 0xffff_ff00 == SIGNALED {
        (code & 0xff) as i32
    } else if code >= 0xC000_0000 {
        11 // host crash: report SIGSEGV
    } else {
        ((code & 0xff) << 8) as i32
    }
}

/// kill(2) for a child pid; ESRCH for unknown pids (we never touch foreign processes).
pub fn kill_child(p: &Process, pid: u32, sig: u64) -> R<()> {
    let ch = p.children.get(pid).ok_or(ESRCH)?;
    if sig != 0 {
        // Fallback for a child whose signal mailbox (sigbox.rs) could not be created:
        // every signal kills it.
        ch.terminate(SIGNALED | sig as u32);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn runs_leave_out_zeros_and_skipped_pages() {
        let mut m = vec![0u8; 9 * 4096];
        for page in [0, 1, 3, 5, 6, 8] {
            m[page * 4096 + 7] = 1;
        }
        let p = |a: usize, b: usize| (a * 4096, b * 4096);
        let runs = |s: &[_]| super::nonzero_runs(&m, s);
        assert_eq!(runs(&[]), [p(0, 2), p(3, 4), p(5, 7), p(8, 9)]);
        let skip = [0..4096, 4 * 4096..6 * 4096, 8 * 4096..20 * 4096];
        assert_eq!(runs(&skip), [p(1, 2), p(3, 4), p(6, 7)]);
    }

    #[test]
    fn changed_runs() {
        let (a, b) = ([1, 2, 3, 4, 5, 6, 7], [1, 0, 0, 4, 5, 6, 0]);
        assert_eq!(super::changed(&a, &b, 1), [(1, 3), (6, 7)]);
        assert_eq!(super::changed(&a, &b, 4), [(0, 7)]); // the last piece is short
        assert_eq!(super::changed(&a, &a, 4), []);
    }
}
