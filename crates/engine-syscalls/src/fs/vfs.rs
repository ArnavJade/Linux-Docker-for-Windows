//! Container VFS seen by syscalls: overlay rootfs + virtual /dev, /proc, /sys,
//! open file descriptions and the FD table.
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{Stat, Statx, StatxTimestamp};
use engine_cpu::cpu::copy_guest;
use engine_vfs::inode::Inode;
use engine_vfs::overlay::{Comps, Resolved, dtype};
use engine_vfs::{Node, Overlay};
use std::os::windows::fs::FileExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub type R<T> = Result<T, i32>;

/// (name, inode, d_type) as getdents64 reports it.
pub type DirEnt = (Vec<u8>, u64, u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dev {
    Null,
    Zero,
    Full,
    Random,
    Tty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdio {
    In,
    Out,
    Err,
}

/// The descriptor behind a /proc/<pid>/fd link: (pid, or 0 for our own; fd).
pub type FdRef = (u32, i32);

/// A virtual (synthesized) filesystem object.
#[derive(Clone, Debug)]
pub enum VNode {
    Dir(Vec<(Vec<u8>, u8)>),
    File(Vec<u8>),
    Symlink(Vec<u8>),
    Dev(Dev),
    /// /proc/self/fd/N: reads as a symlink to `path`, opens as the fd's open file.
    FdLink(FdRef, Vec<u8>),
    /// /dev/ptmx (opens a new pty master) and /dev/pts/N, N >= 1 (pty.rs).
    Ptmx,
    Pts(u32),
}

pub enum FileKind {
    /// Overlay regular file backed by a host file (blob read-only, or upper read-write).
    Host {
        file: engine_vfs::body::Body,
        node: Node,
        comps: Comps,
        /// Size limit of the filesystem it is in.
        quota: Option<Arc<engine_vfs::quota::Quota>>,
    },
    /// Overlay regular file with no data (empty, read-only).
    Empty {
        node: Node,
        comps: Comps,
    },
    /// Directory: overlay (comps) or virtual listing; entries snapshotted on first getdents.
    Dir {
        comps: Comps,
        node: Option<Node>,
        virt: Option<Vec<(Vec<u8>, u8)>>,
        snap: Mutex<Option<Vec<DirEnt>>>,
    },
    /// Snapshot of a virtual file (/proc/...).
    Mem {
        data: Vec<u8>,
        path: Vec<u8>,
    },
    Dev(Dev),
    /// The winlinux process's own std handle (inherited by forked children).
    Stdio(Stdio),
    /// An end of a pipe or FIFO.
    Pipe(crate::ring::Pipe),
    Epoll(crate::events::Epoll),
    EventFd(crate::eventfd::EventFd),
    TimerFd(crate::timer::TimerFd),
    /// signalfd: the signal mask it reads.
    SignalFd(std::sync::atomic::AtomicU64),
    /// pidfd: names a process (pidfd.rs).
    PidFd(crate::pidfd::PidFd),
    Inotify(crate::inotify::Inotify),
    /// AF_UNIX socket (software, over named pipes; see unix.rs).
    Unix(crate::unix::Unix),
    /// AF_INET/AF_INET6 socket on Winsock.
    Socket(crate::net::Sock),
    /// AF_NETLINK (NETLINK_ROUTE) socket, synthesized (netlink.rs).
    Netlink(crate::netlink::Netlink),
    /// AF_PACKET (packet.rs).
    Packet(Box<crate::packet::Packet>),
    /// POSIX message queue (mqueue.rs).
    Mq(crate::mqueue::Mq),
    /// io_uring (uring.rs).
    Uring(crate::uring::Uring),
    /// One end of a software pseudo-terminal (pty.rs).
    Pty(crate::pty::Pty),
}

/// Win32 std handle for a Stdio stream.
pub fn std_handle(s: Stdio) -> windows_sys::Win32::Foundation::HANDLE {
    use windows_sys::Win32::System::Console::*;
    let id = match s {
        Stdio::In => STD_INPUT_HANDLE,
        Stdio::Out => STD_OUTPUT_HANDLE,
        Stdio::Err => STD_ERROR_HANDLE,
    };
    // SAFETY: trivially safe query.
    unsafe { GetStdHandle(id) }
}

pub struct OpenFile {
    pub kind: FileKind,
    /// O_ACCMODE | O_APPEND | O_NONBLOCK ...
    pub flags: AtomicU32,
    pub pos: crate::fpos::Pos,
    /// [read side, write side]: bumped when the guest consumed input or found the file
    /// full, which arms EPOLLET interests again (see `edge`).
    edges: [AtomicU32; 2],
    /// Where the file is since a directory above it was renamed (moves.rs).
    pub(crate) moved: Mutex<Option<Comps>>,
    /// Threads waiting for a change that only this process makes.
    pub waiters: Arc<crate::waiter::Waiters>,
    /// Inode of the directory the file was opened in, once inotify asked (io_event).
    parent_key: std::sync::OnceLock<u64>,
    /// Our own shutdown(SHUT_RD) of this socket.
    pub rd_shut: std::sync::atomic::AtomicBool,
    /// Who gets SIGIO (sigsend.rs).
    pub sigio: crate::sigsend::Sigio,
    /// Seals of a memfd (memfd.rs).
    pub seals: Option<crate::memfd::Seals>,
    /// The name a FIFO was opened by: fstat and fchmod act on that inode.
    pub fifo: std::sync::OnceLock<(Vec<Vec<u8>>, engine_vfs::Node)>,
    /// Identity for OFD/flock locks (locks.rs).
    pub lock: crate::locks::Desc,
    /// F_SETLEASE: 0 none, 1 read, 2 write.
    pub lease: std::sync::atomic::AtomicU8,
    /// atime was looked at by a read, the set-id bits by a write.
    atime_done: std::sync::atomic::AtomicBool,
    privs_done: std::sync::atomic::AtomicBool,
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        use crate::inotify::*;
        if self.is_path() {
            return;
        }
        let (comps, key, dir, w) = match &self.kind {
            FileKind::Host { node, comps, .. } => (comps, node.st_ino(), false, self.writable()),
            FileKind::Empty { node, comps } => (comps, node.st_ino(), false, false),
            FileKind::Dir {
                node: Some(n),
                comps,
                ..
            } => (comps, n.st_ino(), true, false),
            _ => return,
        };
        let moved = self.moved.lock().unwrap().take();
        event_at(
            if w { IN_CLOSE_WRITE } else { IN_CLOSE_NOWRITE },
            moved.as_ref().unwrap_or(comps),
            key,
            dir,
        );
        // the handle goes first: only then may this be the last close of an unlinked file
        if let FileKind::Host { file, node, .. } =
            std::mem::replace(&mut self.kind, FileKind::Dev(Dev::Null))
        {
            drop(file);
            if process().is_some_and(|p| p.vfs.ov.release(&node)) {
                emit_self(IN_DELETE_SELF, node.st_ino());
            }
        }
    }
}

impl OpenFile {
    pub fn new(kind: FileKind, flags: u32) -> Arc<OpenFile> {
        Arc::new(OpenFile {
            flags: AtomicU32::new(flags),
            pos: crate::fpos::Pos::new(0),
            edges: Default::default(),
            moved: Default::default(),
            waiters: Default::default(),
            parent_key: Default::default(),
            rd_shut: Default::default(),
            sigio: Default::default(),
            fifo: Default::default(),
            seals: crate::memfd::Seals::of(&kind),
            kind,
            lock: Default::default(),
            atime_done: Default::default(),
            privs_done: Default::default(),
            lease: Default::default(),
        })
    }
    /// Its path in the container, if it has one.
    pub fn comps(&self) -> Option<Comps> {
        match &self.kind {
            FileKind::Host { comps, .. }
            | FileKind::Empty { comps, .. }
            | FileKind::Dir { comps, .. } => {
                let moved = self.moved.lock().unwrap().clone();
                Some(moved.unwrap_or_else(|| comps.clone()))
            }
            _ => None,
        }
    }
    pub fn edges(&self) -> [u32; 2] {
        [0, 1].map(|i| self.edges[i].load(Ordering::SeqCst))
    }
    /// What comes next on the read (0) or write (1) side is a new edge for EPOLLET.
    pub fn edge(&self, side: usize) {
        self.edges[side].fetch_add(1, Ordering::SeqCst);
        self.waiters.notify();
    }
    fn acc(&self) -> u32 {
        self.flags.load(Ordering::Relaxed) & O_ACCMODE
    }
    /// Opened with O_PATH: it names a file, its data and metadata are out of reach.
    pub fn is_path(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_PATH != 0
    }
    pub fn readable(&self) -> bool {
        matches!(self.acc(), O_RDONLY | O_RDWR) && !self.is_path()
    }
    pub fn writable(&self) -> bool {
        matches!(self.acc(), O_WRONLY | O_RDWR) && !self.is_path()
    }
    pub fn nonblock(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & O_NONBLOCK != 0 || crate::uring::at_once()
    }

    /// Positional read (`off` = None uses and advances the file position).
    pub fn read(&self, buf: &mut [u8], off: Option<u64>) -> R<usize> {
        if !self.readable() {
            return Err(EBADF);
        }
        if let FileKind::Socket(s) = &self.kind {
            return s.recv(buf, 0, self.nonblock(), None); // no pos lock: full duplex
        }
        // Only seekable files take the position lock: a stream read may block
        // forever, and fork's snapshot needs `pos` of every file (F32 deadlock).
        let mut pos = self.seekable().then(|| self.pos.lock().unwrap());
        let at = off.unwrap_or(pos.as_deref().copied().unwrap_or(0));
        let n = match &self.kind {
            FileKind::Host {
                file, node, comps, ..
            } => {
                let small = |b: &[u8]| {
                    let b = &b[(at as usize).min(b.len())..];
                    let n = buf.len().min(b.len());
                    // SAFETY: both are `n` bytes long, `buf` may be guest memory.
                    let ok = unsafe { copy_guest(buf.as_mut_ptr(), b.as_ptr(), n) };
                    if ok { Ok(n) } else { Err(EFAULT) }
                };
                let n = match file.small(small)? {
                    Some(n) => n?,
                    None => file
                        .file()?
                        .seek_read(buf, at)
                        .map_err(|e| engine_vfs::overlay::io_errno(&e))?,
                };
                // shortcut: once per description, not after its own later writes
                if self.flags.load(Ordering::Relaxed) & O_NOATIME == 0
                    && !self.atime_done.swap(true, Ordering::Relaxed)
                    && let Some(p) = crate::inotify::process()
                {
                    p.vfs.ov.accessed(node);
                }
                if n > 0 {
                    let mask = crate::inotify::IN_ACCESS;
                    crate::inotify::io_event(mask, comps, node.st_ino(), &self.parent_key);
                }
                n
            }
            FileKind::Empty { .. } => 0,
            FileKind::Mem { path, .. } if crate::procself::mem_of(path).is_some() => {
                let pid = crate::procself::mem_of(path).unwrap();
                let p = crate::inotify::process().ok_or(EIO)?;
                match crate::procself::read_mem(&p, pid, at, buf) {
                    Ok(0) if !buf.is_empty() => return Err(EIO),
                    Ok(n) => n,
                    Err(_) => 0, // the process has ended
                }
            }
            FileKind::Mem { path, .. } if path.ends_with(b"/pagemap") => {
                let p = crate::inotify::process().ok_or(EIO)?;
                crate::procself::pagemap(&p, path, at, buf)?
            }
            FileKind::Mem { data, .. } => {
                let s = (at as usize).min(data.len());
                let n = buf.len().min(data.len() - s);
                buf[..n].copy_from_slice(&data[s..s + n]);
                n
            }
            FileKind::Dev(Dev::Null) => 0,
            FileKind::Dev(Dev::Zero | Dev::Full) => {
                buf.fill(0);
                buf.len()
            }
            FileKind::Dev(Dev::Random) => {
                getrandom(buf);
                buf.len()
            }
            // Raw ReadFile, never Rust's buffered stdin: bytes buffered here would be
            // lost to forked children sharing the same stdin.
            FileKind::Stdio(_) | FileKind::Dev(Dev::Tty) => {
                let h = std_handle(Stdio::In);
                let n = crate::pipe::read_std(h, buf, self.nonblock())?;
                if crate::tty::is_console(h) {
                    if n == 0 && !buf.is_empty() && crate::tty::empty_read_interrupted() {
                        return Err(EINTR);
                    }
                    crate::tty::fix_input(buf, n)
                } else {
                    n
                }
            }
            FileKind::Pipe(h) => h.read(buf, self.nonblock())?,
            FileKind::Unix(u) => u.recv(None, buf, 0, self.nonblock())?.n,
            FileKind::Netlink(n) => {
                if !self.nonblock() {
                    n.wait(&self.waiters)?;
                }
                n.recv(buf, false)?.0
            }
            FileKind::Packet(k) => k.read(self.nonblock(), buf)?,
            FileKind::EventFd(e) => {
                if buf.len() < 8 {
                    return Err(EINVAL);
                }
                buf[..8].copy_from_slice(&e.read(self.nonblock())?.to_le_bytes());
                self.edge(1); // as every write, for those who wait for room
                return Ok(8);
            }
            FileKind::TimerFd(t) => {
                if buf.len() < 8 {
                    return Err(EINVAL);
                }
                buf[..8].copy_from_slice(&t.read(self.nonblock(), &self.waiters)?.to_le_bytes());
                return Ok(8);
            }
            FileKind::SignalFd(mask) => {
                if buf.len() < 128 {
                    return Err(EINVAL);
                }
                let mut n = 0;
                loop {
                    let set = mask.load(Ordering::Relaxed);
                    while n + 128 <= buf.len() {
                        let Some(i) = crate::signal::take_bound(set) else {
                            break;
                        };
                        buf[n..n + 128].copy_from_slice(&i.signalfd_bytes());
                        n += 128;
                    }
                    if n > 0 {
                        return Ok(n);
                    }
                    if self.nonblock() {
                        return Err(EAGAIN);
                    }
                    if crate::signal::interrupted() {
                        return Err(EINTR);
                    }
                    crate::waiter::sleep(&[], None);
                }
            }
            FileKind::Inotify(i) => return i.read(buf, self.nonblock()),
            FileKind::Pty(t) => t.read(buf, self.nonblock())?,
            FileKind::Mq(m) => {
                let text = m.text();
                let left = text.as_bytes().get(at as usize..).unwrap_or_default();
                let n = left.len().min(buf.len());
                buf[..n].copy_from_slice(&left[..n]);
                n
            }
            FileKind::Epoll(_) | FileKind::Socket(_) | FileKind::PidFd(_) | FileKind::Uring(_) => {
                return Err(EINVAL);
            }
            FileKind::Dir { .. } => return Err(EISDIR),
        };
        if let (None, Some(p)) = (off, pos.as_deref_mut()) {
            *p = at + n as u64;
        }
        Ok(n)
    }

    /// Files with a meaningful position (everything else is a stream).
    pub fn seekable(&self) -> bool {
        matches!(
            self.kind,
            FileKind::Host { .. }
                | FileKind::Empty { .. }
                | FileKind::Mem { .. }
                | FileKind::Dir { .. }
                | FileKind::Mq(_)
                | FileKind::Dev(Dev::Null | Dev::Zero | Dev::Full | Dev::Random)
        )
    }

    pub fn write(&self, buf: &[u8], off: Option<u64>) -> R<usize> {
        if !self.writable() {
            return Err(EBADF);
        }
        if let FileKind::Socket(s) = &self.kind {
            return s.send(buf, 0, self.nonblock(), None);
        }
        let n = match &self.kind {
            FileKind::Host {
                file,
                node,
                comps,
                quota,
            } => {
                let mut pos = self.pos.lock().unwrap();
                // Linux: pwrite on an O_APPEND fd appends too (and leaves the position alone).
                let append = self.flags.load(Ordering::Relaxed) & O_APPEND != 0;
                // u64::MAX = FILE_WRITE_TO_END_OF_FILE: the kernel appends atomically, so
                // concurrent appenders (other processes too) never overwrite each other.
                let at = if append {
                    u64::MAX
                } else {
                    off.unwrap_or(*pos)
                };
                let mut buf = buf;
                if let Some(s) = &self.seals {
                    let size = file.size();
                    let from = if append { size } else { at };
                    buf = &buf[..s.clip(from, buf.len(), size)?];
                }
                if crate::rlimit::fsize() != u64::MAX {
                    // regular files only: write what fits, EFBIG + SIGXFSZ when nothing does
                    let end = if at == u64::MAX { file.size() } else { at };
                    let room = crate::rlimit::fsize().saturating_sub(end);
                    if room == 0 && !buf.is_empty() {
                        crate::rlimit::check_fsize(u64::MAX)?;
                    }
                    buf = &buf[..buf.len().min(room as usize)];
                }
                if let Some(q) = quota
                    && !buf.is_empty()
                {
                    let len = file.size();
                    let from = if append { len } else { at };
                    let n = q.write(len, from, buf.len() as u64)?;
                    buf = &buf[..n as usize];
                }
                // shortcut: looked at before the first write only; a chmod +s after it
                // survives the later writes of this description
                if !buf.is_empty()
                    && !self.privs_done.swap(true, Ordering::Relaxed)
                    && let Some(p) = crate::inotify::process()
                {
                    crate::files::drop_privs(&p, comps, node)?;
                }
                let n = if file.opened().is_none() && buf.len() <= engine_vfs::body::MAX {
                    let mut own = vec![0; buf.len()]; // `buf` may be guest memory
                    // SAFETY: both are as long as `buf`.
                    if !unsafe { copy_guest(own.as_mut_ptr(), buf.as_ptr(), buf.len()) } {
                        return Err(EFAULT);
                    }
                    file.write_at(&own, at)?
                } else {
                    file.write_at(buf, at)?
                };
                if append && off.is_none() {
                    *pos = file.size();
                } else if off.is_none() {
                    *pos = at + n as u64;
                }
                if n > 0 {
                    crate::inotify::io_event(
                        crate::inotify::IN_MODIFY,
                        comps,
                        node.st_ino(),
                        &self.parent_key,
                    );
                }
                return Ok(n);
            }
            FileKind::Stdio(s) => crate::pipe::write_std(std_handle(*s), buf)?,
            FileKind::Dev(Dev::Tty) => crate::pipe::write_std(std_handle(Stdio::Err), buf)?,
            FileKind::Pipe(h) => h.write(buf, self.nonblock())?,
            FileKind::Unix(u) => u.send(None, buf, &[], None, self.nonblock())?,
            FileKind::Netlink(n) => {
                let r = n.send(buf)?;
                self.waiters.notify();
                r
            }
            FileKind::Pty(t) => t.write(buf, self.nonblock())?,
            FileKind::EventFd(e) => {
                let v: [u8; 8] = buf.get(..8).and_then(|b| b.try_into().ok()).ok_or(EINVAL)?;
                e.write(u64::from_le_bytes(v), self.nonblock())?;
                self.edge(0); // every write is an edge on Linux, read or not (mio's waker)
                8
            }
            FileKind::Epoll(_)
            | FileKind::Socket(_)
            | FileKind::Packet(_)
            | FileKind::TimerFd(_)
            | FileKind::PidFd(_)
            | FileKind::Inotify(_)
            | FileKind::Mq(_)
            | FileKind::Uring(_)
            | FileKind::SignalFd(_) => return Err(EINVAL),
            FileKind::Dev(Dev::Full) => return Err(ENOSPC),
            FileKind::Dev(_) => buf.len(),
            FileKind::Dir { .. } => return Err(EISDIR),
            FileKind::Empty { .. } => return Err(EBADF),
            FileKind::Mem { path, .. } => {
                let mut pos = self.pos.lock().unwrap();
                let n = crate::procself::write(path, buf, off.unwrap_or(*pos))?;
                if off.is_none() {
                    *pos += n as u64;
                }
                n
            }
        };
        Ok(n)
    }

    /// read/write bytes of this kind are moved by the OS alone (it probes the buffer and
    /// fails cleanly on a fault) or by `copy_guest`, so guest memory may be passed through unbounced.
    pub fn direct_io(&self, write: bool) -> bool {
        match &self.kind {
            FileKind::Host { .. }
            | FileKind::Pipe(_)
            | FileKind::Socket(_)
            | FileKind::Empty { .. }
            | FileKind::Dev(Dev::Null) => true,
            // writes go to WriteFile / are discarded; reads fix up console input or
            // fill in host code
            FileKind::Stdio(_) | FileKind::Dev(Dev::Tty | Dev::Zero | Dev::Random | Dev::Full) => {
                write
            }
            _ => false,
        }
    }

    pub fn size(&self) -> u64 {
        match &self.kind {
            FileKind::Host { file, .. } => file.size(),
            FileKind::Mem { data, .. } => data.len() as u64,
            FileKind::Pipe(h) => h.len() as u64,
            FileKind::Unix(u) => u.available(),
            FileKind::Socket(s) => s.available(),
            FileKind::Mq(_) => crate::mqueue::FILENT_SIZE,
            _ => 0,
        }
    }

    pub fn is_tty(&self) -> bool {
        use std::io::IsTerminal;
        match &self.kind {
            FileKind::Stdio(Stdio::In) => std::io::stdin().is_terminal(),
            FileKind::Stdio(Stdio::Out) => std::io::stdout().is_terminal(),
            FileKind::Stdio(Stdio::Err) => std::io::stderr().is_terminal(),
            FileKind::Dev(Dev::Tty) | FileKind::Pty(_) => true,
            _ => false,
        }
    }
}

pub fn getrandom(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(1 << 20) {
        // SAFETY: BCryptGenRandom writes exactly chunk.len() bytes.
        unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
                std::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
    }
}

#[derive(Clone)]
pub struct FdEntry {
    pub file: Arc<OpenFile>,
    pub cloexec: bool,
}

#[derive(Default)]
pub struct FdTable {
    pub fds: Vec<Option<FdEntry>>,
    /// Every slot below this one is taken, so that dup of a million fds is not quadratic.
    low: usize,
}

impl FdTable {
    pub fn get(&self, fd: i32) -> R<Arc<OpenFile>> {
        usize::try_from(fd)
            .ok()
            .and_then(|i| self.fds.get(i))
            .and_then(|e| e.as_ref())
            .map(|e| e.file.clone())
            .ok_or(EBADF)
    }
    pub fn insert_from(&mut self, min: usize, e: FdEntry) -> R<i32> {
        let lim = crate::rlimit::nofile();
        if min >= lim {
            return Err(EINVAL); // F_DUPFD at/above RLIMIT_NOFILE
        }
        let i = (min.max(self.low)..)
            .find(|&i| self.fds.get(i).is_none_or(|e| e.is_none()))
            .unwrap();
        if i >= lim {
            return Err(EMFILE);
        }
        if self.fds.len() <= i {
            self.fds.resize(i + 1, None);
        }
        self.fds[i] = Some(e);
        if min <= self.low {
            self.low = i + 1;
        }
        Ok(i as i32)
    }
    pub fn insert(&mut self, file: Arc<OpenFile>, cloexec: bool) -> R<i32> {
        self.insert_from(0, FdEntry { file, cloexec })
    }
    pub fn set(&mut self, fd: i32, e: FdEntry) {
        let i = fd as usize;
        if self.fds.len() <= i {
            self.fds.resize(i + 1, None);
        }
        if let Some(old) = self.fds[i].replace(e) {
            crate::locks::fd_closed(&old.file);
        }
    }
    /// Frees slot `i`.
    pub fn take(&mut self, i: usize) -> Option<FdEntry> {
        let e = self.fds.get_mut(i)?.take()?;
        self.low = self.low.min(i);
        Some(e)
    }
    pub fn close(&mut self, fd: i32) -> R<()> {
        let e = usize::try_from(fd).ok().and_then(|i| self.take(i));
        crate::locks::fd_closed(&e.ok_or(EBADF)?.file);
        Ok(())
    }
}

/// Result of resolving a guest path.
pub enum Target {
    Ov { comps: Comps, node: Node },
    OvMissing { parent: Comps, name: Vec<u8> },
    Virt { path: Vec<u8>, node: VNode },
}

/// What /proc/<pid>/task/<tid> shows of a thread.
pub struct Thread {
    pub tid: u32,
    /// `proctab` state bits
    pub state: u32,
    /// Its signal mask
    pub blocked: u64,
    /// Its own name, empty if it goes by that of the process
    pub comm: Vec<u8>,
}

pub struct ProcInfo {
    pub exe: Vec<u8>,
    pub hostname: Vec<u8>,
    pub fd_paths: Vec<(i32, Vec<u8>)>,
    pub tids: std::collections::BTreeMap<u32, Thread>,
    pub mem: Arc<engine_cpu::GuestMemory>,
    pub cwd: Vec<u8>,
    pub mounts: Vec<engine_vfs::overlay::Mounted>,
    /// This process's /proc/<pid>/stat|status row and its mapped size.
    pub me: crate::proctab::Info,
    pub vsize: u64,
}

pub struct Vfs {
    pub ov: Overlay,
}

pub fn join(c: &[Vec<u8>]) -> Vec<u8> {
    if c.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for x in c {
        out.push(b'/');
        out.extend_from_slice(x);
    }
    out
}

const MOUNTS: [&[u8]; 2] = [b"proc", b"sys"];
/// Synthetic entries of /dev; everything else in /dev is the container overlay's real,
/// writable directory (Docker's tmpfs /dev).
const DEV_NODES: [&[u8]; 13] = [
    b"null", b"zero", b"full", b"random", b"urandom", b"tty", b"console", b"stdin", b"stdout",
    b"stderr", b"fd", b"pts", b"ptmx",
];

impl Vfs {
    fn is_mount(c: &[Vec<u8>]) -> bool {
        match c {
            [m] => MOUNTS.contains(&m.as_slice()),
            [d, n] => d == b"dev" && DEV_NODES.contains(&n.as_slice()),
            _ => false,
        }
    }

    /// Resolves `path` relative to canonical `base` (cwd or dirfd directory).
    pub fn resolve(
        &self,
        base: &[Vec<u8>],
        path: &[u8],
        follow: bool,
        pi: &dyn Fn() -> ProcInfo,
    ) -> R<Target> {
        self.resolve_as(&[], base, path, follow, pi, &|_, _| Ok(()), 0)
    }

    /// `resolve` below the chroot `root`, with a search-permission check on every
    /// overlay directory walked.
    pub fn resolve_as(
        &self,
        root: &[Vec<u8>],
        base: &[Vec<u8>],
        path: &[u8],
        follow: bool,
        pi: &dyn Fn() -> ProcInfo,
        may: &dyn Fn(&engine_vfs::inode::Inode, Option<&engine_vfs::inode::Inode>) -> R<()>,
        resolve: u64,
    ) -> R<Target> {
        use engine_vfs::overlay::{
            RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS,
        };
        let scoped = resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) != 0;
        // a link with a relative target (/proc/self, /proc/mounts) is an ordinary one, all
        // others count as magic links
        let virt_link = |to: &[u8]| {
            let plain = !to.starts_with(b"/") && !to.contains(&b'[');
            if resolve & RESOLVE_NO_SYMLINKS != 0 {
                Err(ELOOP)
            } else if plain {
                Ok(())
            } else if resolve & RESOLVE_NO_MAGICLINKS != 0 {
                Err(ELOOP)
            } else if scoped {
                Err(EXDEV)
            } else {
                Ok(())
            }
        };
        let mut path = path.to_vec();
        let mut base = base.to_vec();
        let mut root = root;
        for _ in 0..8 {
            match self
                .ov
                .resolve_as(root, &base, &path, follow, &Self::is_mount, may, resolve)?
            {
                Resolved::Found { comps, node } => return Ok(Target::Ov { comps, node }),
                Resolved::Missing { parent, name, .. } => {
                    return Ok(Target::OvMissing { parent, name });
                }
                Resolved::Mount { at, mut rest } => {
                    // /proc/self/x is /proc/<pid>/x, whoever reads it later
                    if at == [b"proc"] && rest.len() > 1 {
                        let pid = crate::inotify::process().map(|p| p.pid);
                        if let Some(to) = pid.and_then(|p| self_link(&rest[0], p)) {
                            virt_link(b"")?;
                            rest.splice(..1, engine_vfs::overlay::split(&to));
                        }
                    }
                    let full: Vec<u8> = join(&[at.clone(), rest.clone()].concat());
                    let inner = [&at[1..], &rest[..]].concat();
                    if scoped && rest.iter().any(|c| c == b"..") {
                        return Err(EXDEV);
                    }
                    let info = pi();
                    let node = match rest.iter().any(|c| c == b"." || c == b"..") {
                        false => virt_lookup(&at[0], &inner, &info),
                        true => Err(ENOENT),
                    };
                    let (full, node) = match node {
                        Ok(n) => (full, n),
                        Err(_) => match virt_walk(&at, &rest, &info)? {
                            Walk::Node(inner, n) => (join(&[&at[..1], &inner].concat()), n),
                            Walk::Elsewhere { to, link } => {
                                if let Some(link) = link {
                                    virt_link(&link)?;
                                }
                                path = to;
                                base = Vec::new();
                                root = &[];
                                continue;
                            }
                        },
                    };
                    match node {
                        // Symlinks inside virtual mounts (/proc/self/exe, /dev/stdout) restart
                        // resolution from the root when followed.
                        VNode::Symlink(t) if follow || path.ends_with(b"/") => {
                            virt_link(&t)?;
                            if t.contains(&b'[') {
                                // a namespace: a file of its own
                                let node = VNode::File(Vec::new());
                                return Ok(Target::Virt { path: t, node });
                            }
                            path = target_of(&full, &t);
                            base = Vec::new();
                            root = &[]; // these targets are container-wide paths
                        }
                        n => {
                            if follow && matches!(n, VNode::FdLink(..)) {
                                virt_link(b"/")?;
                            }
                            return Ok(Target::Virt {
                                path: full,
                                node: n,
                            });
                        }
                    }
                }
            }
        }
        Err(ELOOP)
    }

    pub fn stat_node(&self, n: &Node) -> Stat {
        let i = &n.inode;
        let (size, holes, [a, m, c]) = self.ov.measure(n);
        Stat {
            st_dev: Overlay::device(n),
            st_ino: n.st_ino(),
            // 1 = not counted, as overlayfs says of a merged directory: a wrong count
            // would make `find` skip subdirectories
            st_nlink: if i.is_dir() { 1 } else { i.nlink.max(1) as u64 },
            st_mode: i.mode,
            st_uid: i.uid,
            st_gid: i.gid,
            st_rdev: i.rdev,
            st_size: if i.is_dir() { 4096 } else { size as i64 },
            st_blksize: 4096,
            st_blocks: match i.kind() {
                S_IFDIR => 8,
                S_IFLNK => 0, // short links live in the inode
                _ => blocks(size - holes),
            },
            st_atime: a.0,
            st_atime_nsec: a.1 as i64,
            st_mtime: m.0,
            st_mtime_nsec: m.1 as i64,
            st_ctime: c.0,
            st_ctime_nsec: c.1 as i64,
            ..Default::default()
        }
    }

    /// A new regular file owned by `owner` (the creator's euid, egid).
    pub fn create_file(
        &self,
        parent: &[Vec<u8>],
        name: &[u8],
        mode: u32,
        umask: u32,
        owner: (u32, u32),
    ) -> R<Node> {
        let now = now_secs();
        let n = self.ov.create_to_open(
            parent,
            name,
            Inode {
                mode: S_IFREG | (mode & 0o7777),
                umask,
                uid: owner.0,
                gid: owner.1,
                nlink: 1,
                mtime: now,
                ..Default::default()
            },
        )?;
        crate::inotify::created(parent, name, false);
        Ok(n)
    }

    /// Opens an overlay node as a file description.
    pub fn open_node(&self, comps: Comps, node: Node, flags: u32) -> R<Arc<OpenFile>> {
        use crate::inotify::*;
        let (key, dir) = (node.st_ino(), node.inode.is_dir());
        let f = self.open_node_raw(comps, node, flags)?;
        if flags & O_PATH == 0
            && let FileKind::Host { comps, .. }
            | FileKind::Empty { comps, .. }
            | FileKind::Dir { comps, .. } = &f.kind
        {
            event_at(IN_OPEN, comps, key, dir);
            if flags & O_TRUNC != 0 {
                event_at(IN_MODIFY, comps, key, false);
            }
        }
        Ok(f)
    }

    pub(crate) fn open_node_raw(&self, comps: Comps, node: Node, flags: u32) -> R<Arc<OpenFile>> {
        let acc = flags & O_ACCMODE;
        if node.inode.is_dir() {
            check_dir_flags(flags)?;
            return Ok(OpenFile::new(
                FileKind::Dir {
                    comps,
                    node: Some(node),
                    virt: None,
                    snap: Mutex::new(None),
                },
                flags,
            ));
        }
        if flags & O_DIRECTORY != 0 {
            return Err(ENOTDIR);
        }
        if flags & O_PATH != 0 {
            // a name only: nothing is opened (no FIFO wait, no device)
            return Ok(OpenFile::new(FileKind::Empty { node, comps }, flags));
        }
        if !node.inode.is_reg() {
            return match node.inode.kind() {
                S_IFCHR => {
                    let (major, minor) = (node.inode.rdev >> 8 & 0xfff, node.inode.rdev & 0xff);
                    let d = match (major, minor) {
                        (1, 3) => Dev::Null,
                        (1, 5) => Dev::Zero,
                        (1, 7) => Dev::Full,
                        (1, 8 | 9) => Dev::Random,
                        (5, 0) if crate::tty::on_console() => Dev::Tty,
                        (5, 0) => return Err(ENXIO),
                        // Docker's device cgroup refuses all others
                        _ => return Err(EPERM),
                    };
                    Ok(OpenFile::new(FileKind::Dev(d), flags))
                }
                S_IFBLK => Err(EPERM),
                S_IFIFO => {
                    let (vol, ino) = self.ov.identity(&node);
                    let side = [acc != O_WRONLY, acc != O_RDONLY];
                    let nb = flags & O_NONBLOCK != 0;
                    let h = crate::ring::open(crate::inotify::host(), vol, ino, side, nb)?;
                    let f = OpenFile::new(FileKind::Pipe(h), flags);
                    let _ = f.fifo.set((comps, node));
                    Ok(f)
                }
                _ => Err(ENXIO),
            };
        }
        let write = acc != O_RDONLY || flags & O_TRUNC != 0;
        let node = if write && !Overlay::is_upper(&node) {
            self.ov.copy_up(&comps)?
        } else {
            node
        };
        let Some(file) = self.ov.open_body(&node, write)? else {
            return Ok(OpenFile::new(FileKind::Empty { node, comps }, flags));
        };
        let quota = self.ov.quota(&node).cloned();
        if flags & O_TRUNC != 0 {
            if let Some(q) = &quota {
                q.resize(file.size(), 0)?;
            }
            if !file.resize(0)? {
                let file = file.file()?;
                file.set_len(0).map_err(|e| crate::memory::len_errno(&e))?;
                let _ = file.set_modified(std::time::SystemTime::now());
            }
            if let Some(p) = crate::inotify::process() {
                crate::files::drop_privs(&p, &comps, &node)?;
            }
        }
        let kind = FileKind::Host {
            file,
            node,
            comps,
            quota,
        };
        Ok(OpenFile::new(kind, flags))
    }

    pub fn open_virt(&self, path: Vec<u8>, node: VNode, flags: u32) -> R<Arc<OpenFile>> {
        Ok(match node {
            VNode::Dir(list) => {
                check_dir_flags(flags)?;
                let comps = engine_vfs::overlay::split(&path).collect();
                OpenFile::new(
                    FileKind::Dir {
                        comps,
                        node: None,
                        virt: Some(list),
                        snap: Mutex::new(None),
                    },
                    flags,
                )
            }
            VNode::File(data) => OpenFile::new(FileKind::Mem { data, path }, flags),
            // no controlling terminal (no console): Linux open("/dev/tty") = ENXIO
            VNode::Dev(Dev::Tty) if !crate::tty::on_console() => return Err(ENXIO),
            VNode::Dev(d) => OpenFile::new(FileKind::Dev(d), flags),
            VNode::Symlink(_) | VNode::FdLink(..) => return Err(ELOOP),
            // ptys need the container name: Process::open_virt opens them
            VNode::Ptmx | VNode::Pts(_) => return Err(ENXIO),
        })
    }

    /// Directory entries for getdents64 (".", ".." first).
    pub fn dir_entries(&self, f: &OpenFile) -> R<Vec<DirEnt>> {
        let FileKind::Dir {
            node,
            virt,
            snap,
            comps,
        } = &f.kind
        else {
            return Err(ENOTDIR);
        };
        let mut s = snap.lock().unwrap();
        if s.is_none() {
            let (mut dot, mut dotdot) = (1, 1);
            if let Some(n) = node {
                let at = f.comps().unwrap_or_default();
                let up = &at[..at.len().saturating_sub(1)];
                dot = n.st_ino();
                dotdot = self.ov.walk(up).map_or(dot, |n| n.st_ino());
            }
            let mut v = vec![(b".".to_vec(), dot, 4u8), (b"..".to_vec(), dotdot, 4u8)];
            if let Some(n) = node {
                for (name, c) in self.ov.readdir(n)? {
                    v.push((name, c.st_ino(), dtype(c.inode.mode)));
                }
            }
            if comps.len() == 1 && comps[0] == b"dev" {
                // the synthetic device entries overlay the real /dev directory
                if let VNode::Dir(list) = dev_dir() {
                    for (k, (name, t)) in list.iter().enumerate() {
                        if !v.iter().any(|e| e.0 == *name) {
                            v.push((name.clone(), 0x1000 + k as u64, *t));
                        }
                    }
                }
            }
            if let Some(list) = virt {
                for (k, (name, t)) in list.iter().enumerate() {
                    v.push((name.clone(), 0x1000 + k as u64, *t));
                }
            }
            *s = Some(v);
        }
        Ok(s.clone().unwrap())
    }
}

/// A directory is only opened for reading, and never created, cut or read directly.
fn check_dir_flags(flags: u32) -> R<()> {
    if flags & (O_ACCMODE | O_CREAT | O_TRUNC) != 0 {
        return Err(EISDIR);
    }
    if flags & O_DIRECT != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

/// st_blocks: 512-byte units of whole 4 KiB pages, as ext4 and tmpfs allocate, for `data` bytes
/// that are not in holes.
/// shortcut: holes smaller than 64 KiB count, and those of files that are not sparse (sparse.rs).
pub fn blocks(data: u64) -> i64 {
    (data.div_ceil(4096) * 8) as i64
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn virt_stat(path: &[u8], n: &VNode) -> Stat {
    use crate::procself;
    let (mode, size, rdev) = match n {
        VNode::Dir(_) => (S_IFDIR | 0o555, 0, 0),
        // a file of /proc has no size
        VNode::File(_) if path.starts_with(b"/proc/") => (S_IFREG | procself::mode(path), 0, 0),
        VNode::File(d) => (S_IFREG | 0o444, d.len() as i64, 0),
        VNode::Symlink(t) | VNode::FdLink(_, t) => (S_IFLNK | 0o777, t.len() as i64, 0),
        VNode::Dev(d) => {
            let (maj, min) = match d {
                Dev::Null => (1, 3),
                Dev::Zero => (1, 5),
                Dev::Full => (1, 7),
                Dev::Random => (1, 9),
                Dev::Tty => (5, 0),
            };
            (S_IFCHR | 0o666, 0, engine_vfs::layer::makedev(maj, min))
        }
        VNode::Ptmx => (S_IFCHR | 0o666, 0, engine_vfs::layer::makedev(5, 2)),
        VNode::Pts(n) => (
            S_IFCHR | 0o620,
            0,
            engine_vfs::layer::makedev(136, *n as u64),
        ),
    };
    let ino = path.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ *b as u64).wrapping_mul(0x100000001b3)
    });
    // "pid:[4026531836]" (a namespace) says its number; the root of /proc is 1
    let named = path.split(|b| b"[]".contains(b)).nth(1);
    let ino = match named.and_then(|n| std::str::from_utf8(n).ok()?.parse().ok()) {
        Some(n) if !path.starts_with(b"/") => n,
        _ if path == b"/proc" => 1,
        _ => ino,
    };
    // the files of a process belong to its effective ids
    let row = procself::owner_of(path).and_then(crate::proctab::get);
    let (uid, gid) = row.map_or((0, 0), |i| (i.uid, i.gid));
    // a directory has a link from each directory in it
    let nlink = match n {
        VNode::Dir(l) => 2 + l.iter().filter(|e| e.1 == 4).count() as u64,
        _ => 1,
    };
    let t = now_secs();
    Stat {
        st_dev: 0x3,
        st_ino: ino,
        st_nlink: nlink,
        st_uid: uid,
        st_gid: gid,
        st_mode: mode,
        st_rdev: rdev,
        st_size: size,
        st_blksize: 4096,
        st_atime: t,
        st_mtime: t,
        st_ctime: t,
        ..Default::default()
    }
}

pub fn stat_to_statx(s: &Stat) -> Statx {
    let ts = |sec: i64, nsec: i64| StatxTimestamp {
        tv_sec: sec,
        tv_nsec: nsec as u32,
        __reserved: 0,
    };
    // the id of the mount in /proc/self/mountinfo
    let mnt = match s.st_dev {
        d if d == engine_vfs::overlay::ROOT_DEV => 1,
        d if d > engine_vfs::overlay::ROOT_DEV => d - engine_vfs::overlay::ROOT_DEV + 7,
        _ => 2,
    };
    let mut spare = [0; 14];
    spare[0] = mnt; // stx_mnt_id
    Statx {
        stx_mask: engine_abi::STATX_BASIC_STATS | 0x1000, // STATX_MNT_ID
        __spare: spare,
        stx_blksize: s.st_blksize as u32,
        stx_nlink: s.st_nlink as u32,
        stx_uid: s.st_uid,
        stx_gid: s.st_gid,
        stx_mode: s.st_mode as u16,
        stx_ino: s.st_ino,
        stx_size: s.st_size as u64,
        stx_blocks: s.st_blocks as u64,
        stx_atime: ts(s.st_atime, s.st_atime_nsec),
        stx_btime: ts(s.st_mtime, s.st_mtime_nsec),
        stx_ctime: ts(s.st_ctime, s.st_ctime_nsec),
        stx_mtime: ts(s.st_mtime, s.st_mtime_nsec),
        stx_rdev_major: ((s.st_rdev >> 8) & 0xfff) as u32,
        stx_rdev_minor: ((s.st_rdev & 0xff) | ((s.st_rdev >> 12) & 0xfff00)) as u32,
        stx_dev_major: 0,
        stx_dev_minor: s.st_dev as u32,
        ..Default::default()
    }
}

/// The descriptor a name in fd/ or fdinfo/ stands for: only as the kernel writes it.
fn fd_name(n: &[u8]) -> Option<i32> {
    let fd: i32 = std::str::from_utf8(n).ok()?.parse().ok()?;
    (fd.to_string().as_bytes() == n).then_some(fd)
}

fn dir(names: &[(&str, u8)]) -> VNode {
    VNode::Dir(
        names
            .iter()
            .map(|(n, t)| (n.as_bytes().to_vec(), *t))
            .collect(),
    )
}

/// The synthetic entries of /dev (merged into the real directory by readdir).
fn dev_dir() -> VNode {
    dir(&[
        ("null", 2),
        ("zero", 2),
        ("full", 2),
        ("random", 2),
        ("urandom", 2),
        ("tty", 2),
        ("ptmx", 2),
        ("stdin", 10),
        ("stdout", 10),
        ("stderr", 10),
        ("fd", 10),
        ("pts", 4),
    ])
}

/// /dev, /proc, /sys contents. `rest` is the path below the mount point.
enum Walk {
    /// Path below the mount, and what is there.
    Node(Comps, VNode),
    /// The walk goes on at this path: behind the target of a link, or out of the mount
    /// by "..".
    Elsewhere { to: Vec<u8>, link: Option<Vec<u8>> },
}

/// Where the link `name` of /proc points in process `pid`: self and thread-self.
fn self_link(name: &[u8], pid: u32) -> Option<Vec<u8>> {
    match name {
        b"self" => Some(pid.to_string().into_bytes()),
        b"thread-self" => Some(format!("{pid}/task/{}", crate::current_tid()).into_bytes()),
        _ => None,
    }
}

/// The path that the target `t` of the link at `link` stands for.
fn target_of(link: &[u8], t: &[u8]) -> Vec<u8> {
    if t.starts_with(b"/") {
        return t.to_vec();
    }
    let dir = link.iter().rposition(|&b| b == b'/').unwrap_or(0);
    [&link[..=dir], t].concat()
}

/// `virt_lookup` step by step, for a path with ".", ".." or a link on its way
/// (/dev/fd/63, /proc/self/cwd/x, /proc/self/fd/3/x).
fn virt_walk(at: &[Vec<u8>], rest: &[Vec<u8>], pi: &ProcInfo) -> R<Walk> {
    let mut cur = at[1..].to_vec();
    for (k, c) in rest.iter().enumerate() {
        let on = |to: &[u8], k: usize| [to, &b"/"[..], &rest[k..].join(&b'/')].concat();
        match virt_lookup(&at[0], &cur, pi)? {
            VNode::Symlink(t) | VNode::FdLink(_, t) if !t.contains(&b'[') => {
                let from = join(&[&at[..1], &cur].concat());
                let to = on(&target_of(&from, &t), k);
                return Ok(Walk::Elsewhere { to, link: Some(t) });
            }
            VNode::Dir(_) => {}
            _ => return Err(ENOTDIR),
        }
        match c.as_slice() {
            b"." => {}
            b".." if cur.len() < at.len() => {
                let to = on(&join(&at[..at.len() - 1]), k + 1);
                return Ok(Walk::Elsewhere { to, link: None });
            }
            b".." => _ = cur.pop(),
            _ => cur.push(c.clone()),
        }
    }
    let n = virt_lookup(&at[0], &cur, pi)?;
    Ok(Walk::Node(cur, n))
}

pub fn virt_lookup(mount: &[u8], rest: &[Vec<u8>], pi: &ProcInfo) -> R<VNode> {
    let r: Vec<&[u8]> = rest.iter().map(|v| v.as_slice()).collect();
    match mount {
        b"dev" => Ok(match r.as_slice() {
            // /dev/console and /dev/pts/0 exist only with a terminal, like docker run -t
            [b"console"] | [b"pts", b"0"] if !crate::tty::on_console() => return Err(ENOENT),
            [] => dev_dir(),
            [b"ptmx"] | [b"pts", b"ptmx"] => VNode::Ptmx,
            [b"null"] => VNode::Dev(Dev::Null),
            [b"zero"] => VNode::Dev(Dev::Zero),
            [b"full"] => VNode::Dev(Dev::Full),
            [b"random" | b"urandom"] => VNode::Dev(Dev::Random),
            [b"tty" | b"console"] => VNode::Dev(Dev::Tty),
            [b"stdin"] => VNode::Symlink(b"/proc/self/fd/0".to_vec()),
            [b"stdout"] => VNode::Symlink(b"/proc/self/fd/1".to_vec()),
            [b"stderr"] => VNode::Symlink(b"/proc/self/fd/2".to_vec()),
            [b"fd"] => VNode::Symlink(b"/proc/self/fd".to_vec()),
            // the console tty (/proc/self/fd/N of console stdio points here, for
            // ttyname) and the software ptys
            [b"pts"] => VNode::Dir(
                (crate::tty::on_console().then_some(0))
                    .into_iter()
                    .chain(crate::pty::list(&pi.hostname))
                    .map(|n| (n.to_string().into_bytes(), 2))
                    .chain([(b"ptmx".to_vec(), 2)])
                    .collect(),
            ),
            [b"pts", b"0"] => VNode::Dev(Dev::Tty),
            [b"pts", n] => match std::str::from_utf8(n).ok().and_then(|s| s.parse().ok()) {
                Some(n) if n > 0 && crate::pty::exists(&pi.hostname, n) => VNode::Pts(n),
                _ => return Err(ENOENT),
            },
            _ => return Err(ENOENT),
        }),
        b"proc" => {
            let pid_of = |n: &[u8]| {
                std::str::from_utf8(n)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
            };
            // /proc/<pid>/task/<tid> is that thread: here the process, under its number.
            // Below, "self" stands for this process; the link of that name is "link".
            let mut tid = None;
            let r: Vec<&[u8]> = match r.as_slice() {
                [n @ (b"self" | b"thread-self")] => {
                    return Ok(VNode::Symlink(self_link(n, pi.me.pid).unwrap()));
                }
                [n, tail @ ..] if pid_of(n) == Some(pi.me.pid) => {
                    [&[&b"self"[..]][..], tail].concat()
                }
                // a thread of ours has a directory of its own, which no listing shows
                [n, tail @ ..] if pid_of(n).is_some_and(|t| pi.tids.contains_key(&t)) => {
                    [&[&b"self"[..], b"task", n][..], tail].concat()
                }
                [n, tail @ ..] if pid_of(n).is_some() => {
                    return other_process(pid_of(n).unwrap(), tail, pi);
                }
                other => other.to_vec(),
            };
            let r = match r.as_slice() {
                [b"self", b"task", t, tail @ ..] => {
                    let t = (pid_of(t).filter(|t| pi.tids.contains_key(t))).ok_or(ENOENT)?;
                    if tail == [b"task"] {
                        return Err(ENOENT);
                    }
                    tid = Some(t);
                    [&[&b"self"[..]][..], tail].concat()
                }
                _ => r,
            };
            let me = || {
                let mut me = pi.me.clone();
                if let Some(t) = tid.and_then(|t| pi.tids.get(&t)) {
                    (me.pid, me.tgid, me.state) = (t.tid, pi.me.pid, t.state);
                    me.sigs[0] = t.blocked;
                    if !t.comm.is_empty() {
                        me.comm = t.comm.clone();
                    }
                    // a thread's ids and capabilities are its own
                    if let Some(p) = crate::inotify::process() {
                        me.cred = Some(p.cred.of(t.tid));
                    }
                }
                me
            };
            Ok(match r.as_slice() {
                [] => {
                    let mut d = dir(&[
                        ("self", 10),
                        ("thread-self", 10),
                        ("cpuinfo", 8),
                        ("meminfo", 8),
                        ("uptime", 8),
                        ("stat", 8),
                        ("version", 8),
                        ("filesystems", 8),
                        ("mounts", 10),
                        ("sys", 4),
                        ("sysvipc", 4),
                        ("loadavg", 8),
                        ("net", 10),
                        ("cgroups", 8),
                        ("cmdline", 8),
                        ("devices", 8),
                        ("diskstats", 8),
                        ("interrupts", 8),
                        ("keys", 8),
                        ("pressure", 4),
                        ("timer_list", 8),
                        ("locks", 8),
                        ("misc", 8),
                        ("modules", 8),
                        ("partitions", 8),
                        ("swaps", 8),
                        ("vmstat", 8),
                        ("zoneinfo", 8),
                    ]);
                    if let VNode::Dir(v) = &mut d {
                        let mut pids: Vec<u32> =
                            crate::proctab::list().iter().map(|i| i.pid).collect();
                        if !pids.contains(&pi.me.pid) {
                            pids.push(pi.me.pid);
                        }
                        v.extend(pids.iter().map(|p| (p.to_string().into_bytes(), 4)));
                    }
                    d
                }
                [b"self"] => dir(&[
                    &[
                        ("exe", 10),
                        ("cwd", 10),
                        ("root", 10),
                        ("fd", 4),
                        ("cmdline", 8),
                        ("comm", 8),
                        ("maps", 8),
                        ("smaps", 8),
                        ("smaps_rollup", 8),
                        ("stat", 8),
                        ("status", 8),
                        ("mounts", 8),
                        ("mountinfo", 8),
                        ("cgroup", 8),
                        ("environ", 8),
                        ("limits", 8),
                        ("statm", 8),
                        ("auxv", 8),
                        ("fdinfo", 4),
                        ("net", 4),
                        // a thread's directory has the one and not the other
                        if tid.is_some() {
                            ("children", 8)
                        } else {
                            ("task", 4)
                        },
                    ][..],
                    if tid.is_some() {
                        &[]
                    } else {
                        &[("map_files", 4)]
                    },
                    &crate::procself::NAMES,
                ]
                .concat()),
                [b"self", b"task"] => VNode::Dir(
                    pi.tids
                        .keys()
                        .map(|t| (t.to_string().into_bytes(), 4))
                        .collect(),
                ),
                [b"self", b"comm"] => VNode::File([&me().comm[..], b"\n"].concat()),
                [b"self", b"auxv"] => {
                    let p = crate::inotify::process().ok_or(ENOENT)?;
                    VNode::File(crate::procself::auxv(&p))
                }
                [b"self", b"fdinfo"] => VNode::Dir(
                    pi.fd_paths
                        .iter()
                        .map(|(fd, _)| (fd.to_string().into_bytes(), 8))
                        .collect(),
                ),
                [b"self", b"fdinfo", n] => {
                    let p = crate::inotify::process().ok_or(ENOENT)?;
                    let i = fd_name(n).and_then(|fd| crate::procself::fdinfo(&p, fd));
                    VNode::File(i.ok_or(ENOENT)?.into_bytes())
                }
                [b"self", b"exe"] => VNode::Symlink(pi.exe.clone()),
                [b"self", b"cwd"] => VNode::Symlink(pi.cwd.clone()),
                [b"self", b"root"] => VNode::Symlink(b"/".to_vec()),
                [b"self", f @ (b"cmdline" | b"environ")] => {
                    let p = crate::inotify::process().ok_or(ENOENT)?;
                    VNode::File(crate::procself::strings(&p, *f == b"environ"))
                }
                [b"self", b"limits"] => VNode::File(crate::rlimit::proc_limits().into_bytes()),
                [b"self", b"maps"] => VNode::File(crate::memory::maps(&pi.mem, false).into_bytes()),
                [b"self", b"smaps"] => VNode::File(crate::memory::maps(&pi.mem, true).into_bytes()),
                [b"self", b"smaps_rollup"] => {
                    VNode::File(crate::memory::smaps_rollup(&pi.mem).into_bytes())
                }
                [b"self", b"map_files"] => VNode::Dir(
                    crate::memory::map_files(&pi.mem)
                        .into_iter()
                        .map(|(name, _)| (name.into_bytes(), 10))
                        .collect(),
                ),
                [b"self", b"map_files", n] => {
                    let mut all = crate::memory::map_files(&pi.mem).into_iter();
                    let of = all.find(|(name, _)| name.as_bytes() == *n);
                    VNode::Symlink(of.ok_or(ENOENT)?.1.into_bytes())
                }
                [b"self", b"cgroup"] => VNode::File(b"0::/\n".to_vec()),
                [b"self", b"stat"] => {
                    VNode::File(crate::proctab::stat_line(&me(), pi.vsize).into_bytes())
                }
                [b"self", b"status"] => VNode::File(
                    crate::proctab::status(&me(), pi.vsize, pi.mem.locked().0).into_bytes(),
                ),
                [b"self", b"statm"] => {
                    VNode::File(crate::proctab::statm(&pi.me, pi.vsize).into_bytes())
                }
                [b"mounts"] => VNode::Symlink(b"self/mounts".to_vec()),
                [b"net"] => VNode::Symlink(b"self/net".to_vec()),
                [b"self", b"mounts"] => VNode::File(mounts(&pi.mounts).into_bytes()),
                [b"self", b"mountinfo"] => VNode::File(mountinfo(&pi.mounts).into_bytes()),
                [b"loadavg"] => {
                    let n = crate::proctab::list().len().max(1);
                    VNode::File(format!("0.00 0.00 0.00 1/{n} {}\n", pi.me.pid).into_bytes())
                }
                [b"self", b"fd"] => VNode::Dir(
                    pi.fd_paths
                        .iter()
                        .map(|(fd, _)| (fd.to_string().into_bytes(), 10))
                        .collect(),
                ),
                [b"self", b"fd", n] => {
                    let fd = fd_name(n).ok_or(ENOENT)?;
                    VNode::FdLink(
                        (0, fd),
                        pi.fd_paths
                            .iter()
                            .find(|(f, _)| *f == fd)
                            .map(|(_, p)| p.clone())
                            .ok_or(ENOENT)?,
                    )
                }
                [b"cpuinfo"] => VNode::File(crate::procfs::cpuinfo()),
                [b"sysvipc"] => dir(&[("msg", 8), ("sem", 8), ("shm", 8)]),
                [b"sysvipc", w] => VNode::File(
                    crate::sysvipc::proc(w, &pi.hostname)
                        .ok_or(ENOENT)?
                        .into_bytes(),
                ),
                [b"cgroups"] => VNode::File(crate::procfs::CGROUPS.as_bytes().to_vec()),
                [b"sys", tail @ ..] => crate::procfs::sys(tail, &pi.hostname).ok_or(ENOENT)?,
                [b"meminfo"] => VNode::File(meminfo()),
                [b"pressure"] => dir(&[("cpu", 8), ("io", 8), ("memory", 8)]),
                [b"pressure", b"cpu" | b"io" | b"memory"] => {
                    VNode::File(crate::procfs::PRESSURE.into())
                }
                [b"uptime"] => VNode::File(crate::procfs::uptime()),
                [b"version"] => {
                    VNode::File(b"Linux version 6.6.0-winlinux (winlinux) #1 SMP\n".to_vec())
                }
                [b"filesystems"] => VNode::File(b"nodev\tproc\nnodev\ttmpfs\n\toverlay\n".to_vec()),
                [b"stat"] => VNode::File(crate::procfs::stat()),
                [b"self", b"net", rest @ ..] => net_node(rest).ok_or(ENOENT)?,
                [b"self", tail @ ..] => {
                    crate::procself::node(tail, &pi.me, &pi.hostname).ok_or(ENOENT)?
                }
                [b"zoneinfo"] => VNode::File(crate::procnet::zoneinfo().into_bytes()),
                [name] => VNode::File(crate::procfs::fixed(name).ok_or(ENOENT)?.into()),
                _ => return Err(ENOENT),
            })
        }
        _ => Ok(match r.as_slice() {
            [b"fs"] => dir(&[("cgroup", 4)]),
            [top, ..] if *top != b"fs" => crate::procfs::sysfs(&r).ok_or(ENOENT)?,
            [] => {
                let VNode::Dir(mut l) = crate::procfs::sysfs(&[]).ok_or(ENOENT)? else {
                    return Err(ENOENT);
                };
                l.push((b"fs".to_vec(), 4));
                VNode::Dir(l)
            }
            // cgroup v2 root of the container. limits come from the job object (cgroup.rs).
            [b"fs", b"cgroup"] => dir(&[
                ("cgroup.controllers", 8),
                ("cgroup.procs", 8),
                ("cpu.max", 8),
                ("cpu.weight", 8),
                ("memory.max", 8),
                ("memory.high", 8),
                ("memory.current", 8),
                ("memory.peak", 8),
                ("memory.events", 8),
                ("memory.events.local", 8),
                ("memory.swap.max", 8),
                ("pids.max", 8),
                ("pids.current", 8),
            ]),
            [b"fs", b"cgroup", b"cgroup.controllers"] => VNode::File(b"cpu memory pids\n".to_vec()),
            [b"fs", b"cgroup", b"cgroup.procs"] => VNode::File(
                crate::proctab::list()
                    .iter()
                    .map(|i| format!("{}\n", i.pid))
                    .collect::<String>()
                    .into_bytes(),
            ),
            [b"fs", b"cgroup", b"cpu.max"] => {
                VNode::File(format!("{}\n", crate::cgroup::cpu_max()).into_bytes())
            }
            [b"fs", b"cgroup", b"cpu.weight"] => VNode::File(b"100\n".to_vec()),
            [b"fs", b"cgroup", b"memory.high" | b"memory.swap.max"] => {
                VNode::File(b"max\n".to_vec())
            }
            [b"fs", b"cgroup", b"memory.max"] => {
                VNode::File(format!("{}\n", crate::cgroup::memory_max()).into_bytes())
            }
            [b"fs", b"cgroup", b"memory.events" | b"memory.events.local"] => {
                VNode::File(crate::cgroup::memory_events().into_bytes())
            }
            [b"fs", b"cgroup", b"pids.max"] => {
                VNode::File(format!("{}\n", crate::cgroup::pids_max()).into_bytes())
            }
            [b"fs", b"cgroup", f @ (b"memory.current" | b"memory.peak")] => {
                // shortcut: host-wide guess when the process is in no job (--host-elf tests only).
                let (cur, peak) = crate::cgroup::memory_usage()
                    .unwrap_or((host_mem().1 - host_mem().2, host_mem().1 - host_mem().2));
                let v = if *f == b"memory.peak" { peak } else { cur };
                VNode::File(format!("{v}\n").into_bytes())
            }
            [b"fs", b"cgroup", b"pids.current"] => VNode::File(
                format!(
                    "{}\n",
                    crate::cgroup::pids_current()
                        .map_or_else(|| crate::proctab::list().len().max(1), |n| n as usize)
                )
                .into_bytes(),
            ),
            _ => return Err(ENOENT),
        }),
    }
}

const PROC_MOUNTS: &str = "overlay / overlay rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
tmpfs /dev tmpfs rw,nosuid,size=65536k,mode=755 0 0\ndevpts /dev/pts devpts rw,nosuid,noexec,gid=5,mode=620,ptmxmode=666 0 0\n\
sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0\ncgroup /sys/fs/cgroup cgroup2 ro,nosuid,nodev,noexec,relatime 0 0\n\
shm /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,size=65536k 0 0\n";

const MOUNTINFO: &str = "1 0 0:42 / / rw,relatime - overlay overlay rw\n2 1 0:3 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n\
3 1 0:5 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755\n4 3 0:6 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666\n\
5 1 0:7 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro\n6 5 0:8 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n\
7 3 0:9 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k\n";

/// Mount point, options, filesystem and source of a volume, tmpfs or bind mount.
fn mount_fields(m: &engine_vfs::overlay::Mounted) -> (String, String, &'static str, &'static str) {
    let mut at = String::new();
    for b in join(&m.at) {
        match b {
            b' ' | b'\t' | b'\n' | b'\\' => at += &format!("\\{b:03o}"),
            b => at.push(b as char),
        }
    }
    let mut opts = format!("{},relatime", if m.ro { "ro" } else { "rw" });
    if let Some(Some(size)) = m.tmpfs {
        opts += &format!(",size={}k", size >> 10);
    }
    match m.tmpfs {
        Some(_) => (at, opts, "tmpfs", "tmpfs"),
        None => (at, opts, "ext4", "/dev/sda1"),
    }
}

/// /proc/<pid>/net: the processes of a container have one network.
fn net_node(rest: &[&[u8]]) -> Option<VNode> {
    Some(match rest {
        [] => dir(&[
            ("dev", 8),
            ("route", 8),
            ("if_inet6", 8),
            ("igmp", 8),
            ("igmp6", 8),
            ("tcp", 8),
            ("tcp6", 8),
            ("udp", 8),
            ("udp6", 8),
            ("unix", 8),
            ("arp", 8),
            ("netstat", 8),
            ("psched", 8),
            ("snmp", 8),
            ("snmp6", 8),
            ("sockstat", 8),
            ("sockstat6", 8),
        ]),
        [b"dev"] => VNode::File(crate::netlink::proc_net_dev()),
        [b"route"] => VNode::File(crate::netlink::proc_net_route()),
        [b"if_inet6"] => VNode::File(crate::netlink::proc_net_if_inet6()),
        [b"igmp"] => VNode::File(crate::netlink::proc_net_igmp()),
        [b"igmp6"] => VNode::File(crate::netlink::proc_net_igmp6()),
        [t] => VNode::File(crate::procfs::net(t)?),
        _ => return None,
    })
}

/// /proc/<pid> of another process of the container (proctab.rs).
/// shortcut: the reader's mount table; and fd/N can be read, not opened.
fn other_process(pid: u32, tail: &[&[u8]], pi: &ProcInfo) -> R<VNode> {
    let i = crate::proctab::get(pid).ok_or(ENOENT)?;
    let tail = match tail {
        [b"task", t, rest @ ..] if *t == pid.to_string().as_bytes() => rest,
        _ => tail,
    };
    if let Some(n) = crate::procself::node(tail, &i, &pi.hostname) {
        return Ok(n);
    }
    // ptrace_may_access: root, or every id of the target is the caller's
    let allowed = pi.me.uid == 0 || [i.uid, i.ruid, i.suid] == [pi.me.uid; 3] && i.gid == pi.me.gid;
    let files = || {
        if !allowed {
            return Err(EACCES);
        }
        crate::proctab::files(pid).ok_or(ENOENT)
    };
    // a zombie has no memory and no directories any more
    let link = |f: fn(crate::proctab::Files) -> Vec<u8>| {
        let to = f(files()?);
        if i.zombie() {
            return Err(ENOENT);
        }
        Ok(VNode::Symlink(to))
    };
    // it may have changed them (setproctitle); the kept ones, cut, if it does not answer
    let strings = |kept: Vec<u8>| {
        if i.zombie() {
            return VNode::File(Vec::new());
        }
        crate::procask::ask(&pi.hostname, pid, tail).unwrap_or(VNode::File(kept))
    };
    Ok(match tail {
        [] => dir(&[
            &[
                ("exe", 10),
                ("cwd", 10),
                ("root", 10),
                ("stat", 8),
                ("status", 8),
                ("cmdline", 8),
                ("comm", 8),
                ("cgroup", 8),
                ("statm", 8),
                ("environ", 8),
                ("limits", 8),
                ("mounts", 8),
                ("mountinfo", 8),
                ("net", 4),
                ("task", 4),
            ][..],
            &ASKED,
            &crate::procself::NAMES,
        ]
        .concat()),
        [b"task"] => {
            let main = || VNode::Dir(vec![(pid.to_string().into_bytes(), 4)]);
            let more = i.threads > 1 && !i.zombie();
            let all = more.then(|| crate::procask::ask(&pi.hostname, pid, tail).ok());
            all.flatten().unwrap_or_else(main)
        }
        [b"task", _, ..] if i.threads > 1 => crate::procask::ask(&pi.hostname, pid, tail)?,
        [n, ..] if ASKED.iter().any(|a| a.0.as_bytes() == *n) => match () {
            _ if !allowed => return Err(EACCES),
            _ if i.zombie() => return Err(ENOENT),
            _ => crate::procask::ask(&pi.hostname, pid, tail)?,
        },
        [b"net", ..] if i.zombie() => return Err(ENOENT),
        [b"net", rest @ ..] => net_node(rest).ok_or(ENOENT)?,
        [b"exe"] => link(|f| f.exe)?,
        [b"cwd"] => link(|f| f.cwd)?,
        [b"root"] => link(|f| f.root)?,

        [b"environ"] => {
            let kept = files()?.environ;
            strings(kept)
        }
        [b"limits"] => {
            let saved = crate::proctab::files(pid).ok_or(ENOENT)?.limits;
            VNode::File(crate::rlimit::format_limits(&saved).into_bytes())
        }
        [b"mounts"] => VNode::File(mounts(&pi.mounts).into_bytes()),
        [b"mountinfo"] => VNode::File(mountinfo(&pi.mounts).into_bytes()),
        [b"stat"] => VNode::File(crate::proctab::stat_line(&i, 0).into_bytes()),
        [b"statm"] => VNode::File(crate::proctab::statm(&i, 0).into_bytes()),
        [b"status"] => VNode::File(crate::proctab::status(&i.whole(), 0, 0).into_bytes()),
        [b"comm"] => VNode::File([&i.comm[..], b"\n"].concat()),
        [b"cmdline"] => strings(i.cmdline.clone()),
        [b"cgroup"] => VNode::File(b"0::/\n".to_vec()),
        _ => return Err(ENOENT),
    })
}

/// Files of /proc/<pid> that only the process itself knows (procask.rs).
const ASKED: [(&str, u8); 6] = [
    ("fd", 4),
    ("fdinfo", 4),
    ("maps", 8),
    ("smaps", 8),
    ("smaps_rollup", 8),
    ("auxv", 8),
];

/// The fixed table, without its last line when something is really mounted at /dev/shm.
fn fixed<'a>(table: &'a str, last: &str, more: &[engine_vfs::overlay::Mounted]) -> &'a str {
    let shm = more.iter().any(|m| join(&m.at) == b"/dev/shm");
    match table.split_once(last) {
        Some((before, _)) if shm => before,
        _ => table,
    }
}

fn mounts(more: &[engine_vfs::overlay::Mounted]) -> String {
    let table = fixed(PROC_MOUNTS, "shm /dev/shm", more).to_string();
    let more = more.iter().map(|m| {
        let (at, opts, fs, src) = mount_fields(m);
        format!("{src} {at} {fs} {opts} 0 0\n")
    });
    table + &more.collect::<String>()
}

fn mountinfo(more: &[engine_vfs::overlay::Mounted]) -> String {
    let table = fixed(MOUNTINFO, "7 3 0:9", more).to_string();
    let more = more.iter().enumerate().map(|(k, m)| {
        let (at, opts, fs, src) = mount_fields(m);
        let (id, dev) = (k + 8, m.dev);
        format!("{id} 1 0:{dev} / {at} {opts} - {fs} {src} rw\n")
    });
    table + &more.collect::<String>()
}

/// (total, avail phys, free phys, total pagefile, avail pagefile) in bytes.
pub fn host_mem() -> (u64, u64, u64, u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: MEMORYSTATUSEX is plain data with dwLength set as the API requires.
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: valid out-pointer.
    unsafe { GlobalMemoryStatusEx(&mut m) };
    let swap = m.ullTotalPageFile.saturating_sub(m.ullTotalPhys);
    let swap_free = m.ullAvailPageFile.saturating_sub(m.ullAvailPhys).min(swap);
    (
        m.ullTotalPhys,
        m.ullAvailPhys,
        m.ullAvailPhys,
        swap,
        swap_free,
    )
}

/// /proc/meminfo from the host (the container has no memory limit yet).
fn meminfo() -> Vec<u8> {
    let (total, avail, free, swap, swap_free) = host_mem();
    let k = |b: u64| b / 1024;
    format!(
        "MemTotal:       {:>8} kB\nMemFree:        {:>8} kB\nMemAvailable:   {:>8} kB\nBuffers:               0 kB\n\
         Cached:                0 kB\nSwapCached:            0 kB\nSwapTotal:      {:>8} kB\nSwapFree:       {:>8} kB\n\
         Shmem:                 0 kB\n",
        k(total),
        k(free),
        k(avail),
        k(swap),
        k(swap_free)
    )
    .into_bytes()
}
