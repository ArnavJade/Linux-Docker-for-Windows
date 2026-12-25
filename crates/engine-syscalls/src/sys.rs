//! Syscall dispatcher (x86-64 numbers): what static/dynamic musl and glibc programs
//! need to start, do file I/O, fork/exec/wait and use pipes. Threads (CLONE_THREAD),
//! sockets, epoll and signal delivery are later tickets and return ENOSYS for now.
use crate::guest::{self, cstr, fill, path as gpath, read_val, slice, slice_mut, write, write_val};
use crate::memory;
use crate::perm::{MAY_EXEC, MAY_WRITE};
use crate::vfs::{
    Dev, FdEntry, FileKind, OpenFile, Target, VNode, getrandom, join, stat_to_statx, virt_stat,
};
use crate::waiter::WaitSet;
use crate::{CAP_LAST, CAP_SETPCAP, Flow, Process, R, SEC_KEEP_CAPS, SEC_NO_AMBIENT_RAISE};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::*;
use engine_cpu::ThreadCtx;
use engine_vfs::inode::{Data, Inode};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

/// The seconds that the clock can be set to: what fits in nanoseconds, less 30 years.
const SETTABLE: std::ops::Range<i64> = 0..i64::MAX / 1_000_000_000 - 30 * 365 * 24 * 3600;
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

pub fn dispatch(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> Flow {
    let text = (p.strace && crate::strace::wanted()).then(|| crate::strace::call(p, nr, &a));
    if let Some(t) = &text
        && matches!(
            nr,
            0 | 7
                | 23
                | 35
                | 43
                | 45
                | 46
                | 47
                | 61
                | 202
                | 230
                | 232
                | 247
                | 270
                | 271
                | 281
                | 288
        )
    {
        // Calls that may block: also log the entry so a hang shows where each thread sits.
        crate::strace::line(p, &format!("{t} ..."));
    }
    let sig = p.strace.then(crate::signal::thread_sig);
    if let Some(s) = &sig {
        s.doing.store(nr + 1, SeqCst);
        s.calls.fetch_add(1, SeqCst);
    }
    let r = call(p, ctx, nr, a);
    if let Some(s) = &sig {
        s.doing.store(0, SeqCst);
    }
    edges(p, nr, &a, &r);
    if let Some(t) = &text {
        crate::strace::line(p, &format!("{t} = {}", crate::strace::result(&r)));
    }
    match r {
        Ok(f) => f,
        // Writing to a broken pipe/socket raises SIGPIPE (not with MSG_NOSIGNAL).
        Err(EPIPE)
            if matches!(nr, 1 | 18 | 20 | 296 | 328 | 40 | 275 | 276 | 278)
                || (nr == 44 || nr == 307) && a[3] & 0x4000 == 0
                || nr == 46 && a[2] & 0x4000 == 0 =>
        {
            crate::signal::raise_thread(13);
            Flow::Ret((-(EPIPE as i64)) as u64)
        }
        Err(e) => Flow::Ret((-(e as i64)) as u64),
    }
}

fn ok(v: impl TryInto<u64>) -> R<Flow> {
    Ok(Flow::Ret(v.try_into().unwrap_or(0)))
}

fn now() -> Duration {
    Duration::from_nanos(engine_cpu::vdso::realtime())
}

fn ts(d: Duration) -> Timespec {
    Timespec {
        tv_sec: d.as_secs() as i64,
        tv_nsec: d.subsec_nanos() as i64,
    }
}

fn read_ts(p: &Process, addr: u64) -> R<Duration> {
    let t: Timespec = read_val(&p.mem, addr)?;
    if t.tv_sec < 0 || !(0..1_000_000_000).contains(&t.tv_nsec) {
        return Err(EINVAL);
    }
    Ok(Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

impl Process {
    pub(crate) fn fd(&self, fd: u64) -> R<Arc<OpenFile>> {
        self.fds.lock().unwrap().get(fd as i32)
    }

    fn path_arg(&self, addr: u64) -> R<Vec<u8>> {
        gpath(&self.mem, addr)
    }

    pub(crate) fn fstat_file(&self, f: &OpenFile) -> Stat {
        match &f.kind {
            FileKind::Host {
                file, node, comps, ..
            } => {
                let mut s = self.live_stat(comps, node);
                let (size, holes) = file.size_holes();
                s.st_size = size as i64;
                s.st_blocks = crate::vfs::blocks(size - holes);
                s
            }
            FileKind::Empty { node, comps } => self.live_stat(comps, node),
            FileKind::Dir {
                node: Some(n),
                comps,
                ..
            } => self.live_stat(comps, n),
            FileKind::Dir { comps, .. } => virt_stat(&join(comps), &VNode::Dir(Vec::new())),
            FileKind::Mem { data, path } => {
                let mut s = virt_stat(path, &VNode::File(Vec::new()));
                s.st_size = data.len() as i64;
                s
            }
            FileKind::Dev(d) => virt_stat(&self.file_path(f), &VNode::Dev(*d)),
            // same ino/rdev as stat("/dev/pts/N"): ttyname() compares them
            FileKind::Pty(t) if t.master => virt_stat(&self.file_path(f), &VNode::Ptmx),
            FileKind::Pty(t) if t.ctty => virt_stat(&self.file_path(f), &VNode::Dev(Dev::Tty)),
            FileKind::Pty(t) => virt_stat(&self.file_path(f), &VNode::Pts(t.n)),
            FileKind::Unix(_) | FileKind::Socket(_) | FileKind::Netlink(_) => {
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                s.st_mode = S_IFSOCK
                    | match &f.kind {
                        FileKind::Unix(u) => u.mode.load(Ordering::Relaxed),
                        _ => 0o777,
                    };
                match &f.kind {
                    FileKind::Unix(u) => s.st_ino = u.ino(),
                    FileKind::Socket(k) => s.st_ino = k.ino(),
                    _ => {}
                }
                s
            }
            FileKind::Epoll(_)
            | FileKind::EventFd(_)
            | FileKind::TimerFd(_)
            | FileKind::PidFd(_)
            | FileKind::Inotify(_)
            | FileKind::SignalFd(_) => {
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                s.st_mode = 0o600;
                s
            }
            FileKind::Mq(m) => {
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                m.stat(&mut s);
                s
            }
            FileKind::Pipe(h) => {
                if let Some((comps, n)) = f.fifo.get() {
                    return self.live_stat(comps, n);
                }
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                s.st_mode = S_IFIFO | 0o600;
                s.st_size = 0;
                s.st_ino = h.id().unwrap_or(s.st_ino);
                s
            }
            FileKind::Stdio(_) => {
                let tty = f.is_tty();
                let mut s = virt_stat(&self.file_path(f), &VNode::Dev(Dev::Tty));
                if tty {
                    s.st_mode = S_IFCHR | 0o620;
                    s.st_rdev = engine_vfs::layer::makedev(136, 0);
                } else {
                    s.st_mode = S_IFIFO | 0o600;
                    s.st_rdev = 0;
                }
                s
            }
        }
    }

    fn stat_target(&self, t: Target, follow: bool) -> R<Stat> {
        match t {
            Target::Ov { node, .. } => Ok(self.vfs.stat_node(&node)),
            Target::OvMissing { .. } => Err(ENOENT),
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } if follow => Ok(self.fstat_file(&*self.link_file(fd)?)),
            Target::Virt { path, node } => Ok(virt_stat(&path, &node)),
        }
    }

    /// stat for (dirfd, path, flags) with AT_EMPTY_PATH / AT_SYMLINK_NOFOLLOW.
    pub(crate) fn stat_at(&self, dirfd: u64, pathp: u64, flags: u32) -> R<Stat> {
        let path = if pathp == 0 && flags & AT_EMPTY_PATH != 0 {
            Vec::new()
        } else {
            self.path_arg(pathp)?
        };
        if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            if dirfd as i32 == AT_FDCWD {
                return self.stat_target(self.lookup(AT_FDCWD, b".", true)?, true);
            }
            return Ok(self.fstat_file(&*self.fd(dirfd)?));
        }
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        self.stat_target(self.lookup(dirfd as i32, &path, follow)?, follow)
    }

    /// stat of an open object: its inode as it is now, not as it was at open.
    fn live_stat(&self, comps: &[Vec<u8>], n: &engine_vfs::Node) -> Stat {
        match self.vfs.ov.refresh(comps, n) {
            Some(n) => {
                let mut s = self.vfs.stat_node(&n);
                if n.layer == 0 && n.inode.nlink == 0 {
                    s.st_nlink = 0; // unlinked, still open
                }
                s
            }
            None => {
                let mut s = self.vfs.stat_node(n);
                s.st_nlink = 0;
                s
            }
        }
    }

    /// The overlay object of an fd (as it is now), for fchmod/fchown/futimens.
    pub(crate) fn fd_node(&self, fd: u64) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        self.file_node(&*self.fd(fd)?)
    }

    /// The file behind a /proc/<pid>/fd link; another process's takes ptrace access.
    pub(crate) fn link_file(&self, (pid, fd): crate::vfs::FdRef) -> R<Arc<OpenFile>> {
        if pid == 0 {
            return self.fd(fd as u64);
        }
        let i = crate::proctab::get(pid).ok_or(ENOENT)?;
        if !crate::procself::may_access(self, &i) {
            return Err(EACCES);
        }
        crate::procask::file(self, pid, fd as u64)
    }

    pub(crate) fn file_node(&self, f: &OpenFile) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        if let Some((comps, node)) = f.fifo.get() {
            let live = self.vfs.ov.refresh(comps, node);
            return Ok((comps.clone(), live.unwrap_or_else(|| node.clone())));
        }
        match &f.kind {
            FileKind::Host { node, .. }
            | FileKind::Empty { node, .. }
            | FileKind::Dir {
                node: Some(node), ..
            } => {
                let comps = f.comps().unwrap_or_default();
                let live = self.vfs.ov.refresh(&comps, node);
                Ok((comps, live.unwrap_or_else(|| node.clone())))
            }
            _ => Err(EPERM),
        }
    }

    /// Overlay object for (dirfd, path) for metadata updates; virtual files refuse.
    fn ov_node(
        &self,
        dirfd: u64,
        pathp: u64,
        follow: bool,
        empty_ok: bool,
    ) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        let path = if pathp == 0 {
            Vec::new()
        } else {
            self.path_arg(pathp)?
        };
        if path.is_empty() && empty_ok {
            if dirfd as i32 == AT_FDCWD {
                let comps = self.cwd.lock().unwrap().clone();
                let node = self.vfs.ov.walk(&comps)?;
                return Ok((comps, node));
            }
            return self.fd_node(dirfd);
        }
        match self.lookup(dirfd as i32, &path, follow)? {
            Target::Ov { comps, node } => Ok((comps, node)),
            Target::OvMissing { .. } => Err(ENOENT),
            // /proc/self/fd/N: glibc's fchmodat/fchownat on an O_PATH descriptor
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } if follow => self.file_node(&*self.link_file(fd)?),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// Is this a chmod or chown by path of something that keeps no owner and no mode here,
    /// though Linux lets one change them: a device of /dev, or a pipe or stdio stream
    /// (`/dev/stdout`)?
    fn ownerless(&self, nr: u64, a: &[u64; 6]) -> bool {
        let (dir, path, fl) = match nr {
            90 | 92 => (AT_FDCWD as u64, a[0], 0),
            268 => (a[0], a[1], 0),
            452 => (a[0], a[1], a[3]),
            260 => (a[0], a[1], a[4]),
            _ => return false,
        };
        let follow = fl as u32 & AT_SYMLINK_NOFOLLOW == 0;
        let found = self
            .path_arg(path)
            .and_then(|path| self.lookup(dir as i32, &path, follow));
        let Ok(Target::Virt { node, .. }) = found else {
            return false;
        };
        match node {
            VNode::FdLink(fd, _) if follow => self.link_file(fd).is_ok_and(|f| no_owner(&f)),
            VNode::Dev(_) | VNode::Ptmx | VNode::Pts(_) => true,
            _ => false,
        }
    }

    /// (parent, name) of a path whose last component must be in the overlay.
    fn parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        let path = self.path_arg(pathp)?;
        let found = self.lookup(dirfd as i32, &path, false);
        match found.map_err(|e| self.sys_is_ro(dirfd, &path, e))? {
            Target::Ov { mut comps, .. } => {
                let name = comps.pop().ok_or(EBUSY)?;
                Ok((comps, name, true))
            }
            Target::OvMissing { parent, name } => Ok((parent, name, false)),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// A path that ends in "." or ".." names a directory by what is in it, so there is no
    /// name to create, remove or rename: 1 or 2, else 0. Errors of the walk come first.
    fn dot_end(&self, dirfd: u64, pathp: u64) -> R<u8> {
        let path = self.path_arg(pathp)?;
        let dots = match path.rsplit(|&b| b == b'/').find(|c| !c.is_empty()) {
            Some(b".") => 1,
            Some(b"..") => 2,
            _ => return Ok(0),
        };
        self.lookup(dirfd as i32, &path, false)?;
        Ok(dots)
    }

    /// `parent_of` for a path about to be created: a virtual entry already exists.
    fn new_parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        if self.dot_end(dirfd, pathp)? != 0 {
            return Err(EEXIST);
        }
        self.parent_of(dirfd, pathp)
            .map_err(|e| if e == EPERM { EEXIST } else { e })
    }

    /// `new_parent_of` for what is not a directory: "name/" names none.
    fn new_name_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        let found = self.new_parent_of(dirfd, pathp)?;
        if !found.2 && self.path_arg(pathp)?.ends_with(b"/") {
            return Err(ENOENT);
        }
        Ok(found)
    }

    /// /sys is mounted read-only: a name that is not there cannot be made.
    fn sys_is_ro(&self, dirfd: u64, path: &[u8], e: i32) -> i32 {
        let dir = path.rsplitn(2, |&b| b == b'/').nth(1).unwrap_or(b"");
        if e == ENOENT
            && path.starts_with(b"/sys/")
            && matches!(
                self.lookup(dirfd as i32, dir, true),
                Ok(Target::Virt { .. })
            )
        {
            EROFS
        } else {
            e
        }
    }

    /// openat2(dirfd, path, struct open_how {flags, mode, resolve}, size).
    fn openat2(&self, dirfd: u64, pathp: u64, how: u64, size: u64) -> R<Flow> {
        const VALID_FLAGS: u64 = 0x7f_ffc3;
        const TMPFILE: u64 = 0o20000000;
        const RESOLVE_CACHED: u64 = 0x20;
        if size < 24 {
            return Err(EINVAL);
        }
        if size > 4096 {
            return Err(E2BIG);
        }
        let [flags, mode, resolve]: [u64; 3] = read_val(&self.mem, how)?;
        // a longer struct of a newer kernel is fine as long as we miss nothing
        if crate::guest::copy(&self.mem, how + 24, size as usize - 24)?
            .iter()
            .any(|&b| b != 0)
        {
            return Err(E2BIG);
        }
        let has = |f: u32| flags & f as u64 != 0;
        let creat = has(O_CREAT) || flags & TMPFILE != 0;
        let path_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
        if flags & !VALID_FLAGS != 0
            || resolve & !0x3f != 0
            || resolve & 0x18 == 0x18
            || mode & !if creat { 0o7777 } else { 0 } != 0
            || has(O_PATH) && flags & !(path_flags as u64) != 0
            || has(O_CREAT) && has(O_DIRECTORY)
        {
            return Err(EINVAL);
        }
        if resolve & RESOLVE_CACHED != 0 && (creat || has(O_TRUNC)) {
            return Err(EAGAIN);
        }
        self.openat(dirfd, pathp, flags as u32, mode as u32, resolve)
    }

    fn openat(&self, dirfd: u64, pathp: u64, flags: u32, mode: u32, resolve: u64) -> R<Flow> {
        for _ in 0..200 {
            match self.open_once(dirfd, pathp, flags, mode, resolve) {
                Err(REPLACED) => std::thread::sleep(std::time::Duration::from_millis(1)),
                r => return r,
            }
        }
        Err(EIO)
    }

    fn open_once(&self, dirfd: u64, pathp: u64, flags: u32, mode: u32, resolve: u64) -> R<Flow> {
        let path = self.path_arg(pathp)?;
        // O_PATH ignores every other flag but these
        let flags = match flags & O_PATH {
            0 => flags,
            _ => flags & (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC),
        };
        // __O_TMPFILE, the bit of O_TMPFILE that is not O_DIRECTORY
        if flags & (O_TMPFILE & !O_DIRECTORY) != 0 {
            return crate::files::tmpfile(self, dirfd, &path, flags, mode);
        }
        // a 64-bit kernel sets O_LARGEFILE on every open(2), and F_GETFL shows it
        let flags = flags | if flags & O_PATH == 0 { O_LARGEFILE } else { 0 };
        let creat = flags & O_CREAT != 0;
        let excl = creat && flags & O_EXCL != 0;
        let follow = flags & O_NOFOLLOW == 0 && !excl;
        let found = self.lookup_resolve(dirfd as i32, &path, follow, resolve);
        let found = found.map_err(|e| match creat {
            true => self.sys_is_ro(dirfd, &path, e),
            false => e,
        });
        let file = match found? {
            Target::Ov { comps, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if node.inode.is_symlink() && flags & O_DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                if node.inode.is_symlink() && flags & O_PATH == 0 {
                    return Err(ELOOP);
                }
                self.may(&node.inode, crate::perm::open_mask(flags))?;
                if flags & O_NOATIME != 0 {
                    self.may_own(&node.inode)?;
                }
                let ours = node.layer != engine_vfs::hostfs::HOST;
                match memory::open_node(self, comps, node, flags) {
                    // Replaced or unlinked since the lookup: the name says what it is now.
                    // We may do as we like to files of ours, so EACCES is no answer.
                    Err(ENOENT | EACCES) if ours => return Err(REPLACED),
                    r => r?,
                }
            }
            Target::OvMissing { parent, name } => {
                if !creat {
                    return Err(ENOENT);
                }
                if path.ends_with(b"/") {
                    return Err(EISDIR);
                }
                self.may_dir(&parent)?;
                let umask = self.umask.load(Ordering::Relaxed);
                let made = (self.vfs).create_file(&parent, &name, mode, umask, self.owner());
                let node = match made {
                    // another process created it since the lookup: plain O_CREAT opens it
                    Err(EEXIST) if !excl => return self.openat(dirfd, pathp, flags, mode, resolve),
                    r => r?,
                };
                let mut comps = parent;
                comps.push(name);
                self.vfs.open_node(comps, node, flags & !O_TRUNC)?
            }
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } => {
                let f = self.link_file(fd)?;
                if flags & O_NOFOLLOW != 0 && flags & O_PATH == 0 {
                    return Err(ELOOP);
                }
                if flags & O_DIRECTORY != 0 && !matches!(f.kind, FileKind::Dir { .. }) {
                    return Err(ENOTDIR);
                }
                let socket = matches!(
                    f.kind,
                    FileKind::Socket(_) | FileKind::Unix(_) | FileKind::Netlink(_)
                );
                if socket && flags & O_PATH == 0 {
                    return Err(ENXIO);
                }
                // the file behind /proc/self/fd/N is opened anew, with these flags
                if f.seals.is_some() && flags & O_PATH == 0 {
                    crate::memfd::reopen(self, &f, flags)?
                } else if flags & O_PATH == 0
                    && let Ok((comps, node)) = self.file_node(&f)
                {
                    if node.inode.is_symlink() {
                        return Err(ELOOP);
                    }
                    self.may(&node.inode, crate::perm::open_mask(flags))?;
                    memory::open_node(self, comps, node, flags)?
                } else {
                    // shortcut: a pipe, terminal or device keeps its description and flags
                    f
                }
            }
            Target::Virt { path, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if flags & O_DIRECTORY != 0 && !matches!(node, VNode::Dir(_)) {
                    return Err(ENOTDIR);
                }
                if matches!(node, VNode::File(_)) && flags & O_PATH == 0 {
                    let write = flags & (O_ACCMODE | O_TRUNC) != 0;
                    // Docker mounts them read-only
                    if write && (path.starts_with(b"/sys/") || path.starts_with(b"/proc/sys/")) {
                        return Err(EROFS);
                    }
                    let s = virt_stat(&path, &node);
                    let i = engine_vfs::inode::Inode {
                        mode: s.st_mode,
                        uid: s.st_uid,
                        gid: s.st_gid,
                        ..Default::default()
                    };
                    self.may(&i, crate::perm::open_mask(flags))?;
                }
                self.open_virt(path, node, flags)?
            }
        };
        ok(self
            .fds
            .lock()
            .unwrap()
            .insert(file, flags & O_CLOEXEC != 0)?)
    }

    /// getdents64 and, with `old`, getdents: d_type in the last byte of the record.
    fn getdents(&self, fd: u64, buf: u64, count: u64, old: bool) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        let ents = self.vfs.dir_entries(&f)?;
        if let FileKind::Dir {
            comps,
            node: Some(n),
            ..
        } = &f.kind
        {
            crate::inotify::event_at(crate::inotify::IN_ACCESS, comps, n.st_ino(), true);
            self.vfs.ov.accessed(n);
        }
        let count = count as u32 as usize; // unsigned int
        if count > i32::MAX as usize {
            return Err(EINVAL);
        }
        // records go in as far as the buffer is there
        let room = crate::guest::usable(&self.mem, buf, count, PROT_WRITE).unwrap_or(0);
        let mut out = vec![0u8; count.min(1 << 20)];
        let mut pos = f.pos.lock().unwrap();
        let mut w = 0usize;
        while (*pos as usize) < ents.len() {
            let (name, ino, t) = &ents[*pos as usize];
            let at = DIRENT64_NAME_OFFSET - usize::from(old);
            let reclen = (at + name.len() + 1 + usize::from(old) + 7) & !7;
            if w + reclen > out.len() {
                if w == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            if w + reclen > room {
                if w == 0 {
                    return Err(EFAULT);
                }
                break;
            }
            let e = &mut out[w..w + reclen];
            e.fill(0);
            e[0..8].copy_from_slice(&ino.to_le_bytes());
            e[8..16].copy_from_slice(&(*pos as i64 + 1).to_le_bytes());
            e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            e[if old { reclen - 1 } else { 18 }] = *t;
            e[at..at + name.len()].copy_from_slice(name);
            w += reclen;
            *pos += 1;
        }
        write(&self.mem, buf, &out[..w])?;
        ok(w)
    }

    fn lseek(&self, fd: u64, off: i64, whence: u32) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        if whence > 4 {
            return Err(EINVAL);
        }
        match &f.kind {
            FileKind::Stdio(_) if !f.is_tty() => return Err(ESPIPE),
            FileKind::Pipe(_) | FileKind::Socket(_) | FileKind::Unix(_) | FileKind::Netlink(_) => {
                return Err(ESPIPE);
            }
            FileKind::Stdio(_) | FileKind::Dev(_) => return ok(0),
            FileKind::Dir { snap, .. } => {
                let off = match whence {
                    SEEK_SET => off,
                    SEEK_CUR => *f.pos.lock().unwrap() as i64 + off,
                    SEEK_END => self.vfs.dir_entries(&f)?.len() as i64 + off,
                    _ => return Err(EINVAL),
                };
                if off < 0 {
                    return Err(EINVAL);
                }
                if off == 0 && whence == SEEK_SET {
                    *snap.lock().unwrap() = None;
                }
                *f.pos.lock().unwrap() = off as u64;
                return ok(off);
            }
            // the memory of a process has no end, a file of /proc no size
            FileKind::Mem { path, .. } if whence > SEEK_CUR && path.starts_with(b"/proc/") => {
                return Err(EINVAL);
            }
            _ => {}
        }
        let mut pos = f.pos.lock().unwrap();
        let size = f.size() as i64;
        let new = match whence {
            SEEK_SET => off,
            SEEK_CUR => *pos as i64 + off,
            SEEK_END => size + off,
            3 | 4 if !(0..size).contains(&off) => return Err(ENXIO),
            // SEEK_DATA, SEEK_HOLE
            3 | 4 => match &f.kind {
                FileKind::Host { file, .. } => {
                    file.seek(off as u64, whence == 4)?.ok_or(ENXIO)? as i64
                }
                _ if whence == 4 => size,
                _ => off,
            },
            _ => return Err(EINVAL),
        };
        if new < 0 {
            return Err(EINVAL);
        }
        *pos = new as u64;
        ok(new)
    }

    /// Opens a virtual node; ptys and /dev/tty depend on the container and session.
    fn open_virt(&self, path: Vec<u8>, node: VNode, flags: u32) -> R<Arc<OpenFile>> {
        use crate::pty::{Pty, ctty_of, open_slave};
        let pty = match node {
            VNode::Ptmx => Pty::create(&self.hostname)?,
            VNode::Pts(n) => open_slave(self, n, flags & O_NOCTTY != 0)?,
            // /dev/tty of a session whose controlling terminal is a pty
            VNode::Dev(Dev::Tty) if path == b"/dev/tty" => {
                match ctty_of(&self.hostname, crate::proctab::my_ids(self).1) {
                    Some(n) => {
                        let mut t = Pty::attach(&self.hostname, n, false, false)?;
                        t.ctty = true;
                        t
                    }
                    None => return self.vfs.open_virt(path, node, flags),
                }
            }
            _ => return self.vfs.open_virt(path, node, flags),
        };
        Ok(OpenFile::new(FileKind::Pty(pty), flags))
    }

    fn ioctl(&self, fd: u64, req: u32, arg: u64) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        // struct termios2 is struct termios (36 bytes) and then the two line speeds
        // (TCGETS2, which glibc 2.42's tcgetattr uses; TCSETS2, TCSETSW2, TCSETSF2)
        if req == 0x802c_542a {
            let r = self.ioctl(fd, TCGETS, arg)?;
            let cflag: u32 = read_val(&self.mem, arg + 8)?;
            let out = crate::tty::baud(cflag);
            let inp = crate::tty::baud(cflag >> 16);
            write_val(
                &self.mem,
                arg + 36,
                &[if inp != 0 { inp } else { out }, out],
            )?;
            return Ok(r);
        }
        if (0x402c_542b..=0x402c_542d).contains(&req) {
            read_val::<[u32; 2]>(&self.mem, arg + 36)?;
            return self.ioctl(fd, TCSETS + (req - 0x402c_542b), arg);
        }
        if let FileKind::Pty(t) = &f.kind
            && let Some(r) = crate::pty::ioctl(self, t, req, arg)
        {
            return r.map(Flow::Ret);
        }
        let tty = f.is_tty();
        // FIOSETOWN, SIOCSPGRP, FIOGETOWN, SIOCGPGRP
        if (0x8901..=0x8904).contains(&req)
            && matches!(f.kind, FileKind::Socket(_) | FileKind::Unix(_))
        {
            if req <= 0x8902 {
                let id: i32 = read_val(&self.mem, arg)?;
                return self.fcntl(fd, 8, id as i64 as u64);
            }
            if let Flow::Ret(id) = self.fcntl(fd, 9, 0)? {
                write_val(&self.mem, arg, &(id as i32))?;
            }
            return ok(0);
        }
        if (0x8910..=0x8950).contains(&req)
            && matches!(
                f.kind,
                FileKind::Socket(_) | FileKind::Netlink(_) | FileKind::Unix(_)
            )
        {
            return crate::netlink::ifreq_ioctl(self, req, arg).map(Flow::Ret);
        }
        if let FileKind::Mem { path, .. } = &f.kind
            && req == 0xc060_6610
            && path.ends_with(b"/pagemap")
        {
            return crate::procself::pagemap_scan(self, path, arg).map(Flow::Ret);
        }
        if matches!(f.kind, FileKind::Dev(Dev::Random)) {
            return match req {
                0x8004_5200 => {
                    write_val(&self.mem, arg, &256u32)?; // RNDGETENTCNT, as in /proc/sys
                    ok(0)
                }
                // RNDADDTOENTCNT, RNDADDENTROPY, RNDZAPENTCNT, RNDCLEARPOOL, RNDRESEEDCRNG
                0x4004_5201 | 0x4008_5203 | 0x5204 | 0x5206 | 0x5207 => Err(EPERM),
                _ => Err(ENOTTY),
            };
        }
        match req {
            TCGETS if tty => {
                write_val(&self.mem, arg, &crate::tty::get())?;
                ok(0)
            }
            crate::tty::TCGETA if tty => {
                write(&self.mem, arg, &crate::tty::short(&crate::tty::get()))?;
                ok(0)
            }
            r if tty && crate::tty::long_form(r).is_some() => {
                let new = read_val(&self.mem, arg)?;
                crate::tty::set(&crate::tty::with_short(crate::tty::get(), new));
                ok(0)
            }
            TCSETS | TCSETSW | TCSETSF if tty => {
                crate::tty::set(&read_val::<Termios>(&self.mem, arg)?);
                ok(0)
            }
            TIOCGWINSZ if tty => {
                let (rows, cols) = console_size();
                write_val(
                    &self.mem,
                    arg,
                    &Winsize {
                        ws_row: rows,
                        ws_col: cols,
                        ..Default::default()
                    },
                )?;
                ok(0)
            }
            TIOCSWINSZ if tty => ok(0),
            TIOCGPGRP if tty => {
                let fg = match crate::tty::fg_pgrp() {
                    0 => crate::proctab::my_ids(self).0,
                    g => g,
                };
                write_val(&self.mem, arg, &(fg as i32))?;
                ok(0)
            }
            TIOCSPGRP if tty => {
                let g: i32 = read_val(&self.mem, arg)?;
                if g <= 0 {
                    return Err(EINVAL);
                }
                crate::tty::set_fg_pgrp(g as u32);
                ok(0)
            }
            FIONREAD => {
                let left = match &f.kind {
                    FileKind::Inotify(i) => i.pending() as u64,
                    FileKind::Pipe(_) | FileKind::Socket(_) | FileKind::Unix(_) => f.size(),
                    _ => f.size().saturating_sub(*f.pos.lock().unwrap()),
                };
                write_val(&self.mem, arg, &(left.min(i32::MAX as u64) as i32))?;
                ok(0)
            }
            // SIOCGSTAMP, SIOCGSTAMPNS
            0x8906 | 0x8907 if matches!(&f.kind, FileKind::Socket(s) if s.ty == 2) => {
                let FileKind::Socket(s) = &f.kind else {
                    return Err(ENOTTY);
                };
                let ns = s.dgram.stamp()?;
                let frac = ns % 1_000_000_000 / if req == 0x8906 { 1000 } else { 1 };
                write_val(&self.mem, arg, &[ns / 1_000_000_000, frac])?;
                ok(0)
            }
            // SIOCATMARK. shortcut: never at the mark, Winsock says something else
            0x8905 if matches!(&f.kind, FileKind::Socket(s) if s.ty == 1) => {
                write_val(&self.mem, arg, &0i32)?;
                ok(0)
            }
            // TIOCOUTQ (SIOCOUTQ)
            0x5411 if matches!(f.kind, FileKind::Unix(_)) => {
                let FileKind::Unix(u) = &f.kind else {
                    return Err(ENOTTY);
                };
                write_val(&self.mem, arg, &(u.unsent().min(i32::MAX as u64) as i32))?;
                ok(0)
            }
            FIONBIO => {
                let on: i32 = read_val(&self.mem, arg)?;
                if on != 0 {
                    f.flags.fetch_or(O_NONBLOCK, Ordering::Relaxed);
                } else {
                    f.flags.fetch_and(!O_NONBLOCK, Ordering::Relaxed);
                }
                ok(0)
            }
            // FIOASYNC (O_ASYNC)
            0x5452 => {
                let on: i32 = read_val(&self.mem, arg)?;
                let f = self.fd(fd)?;
                if on != 0 {
                    f.flags.fetch_or(crate::sigsend::O_ASYNC, Ordering::SeqCst);
                } else {
                    f.flags
                        .fetch_and(!crate::sigsend::O_ASYNC, Ordering::SeqCst);
                }
                ok(0)
            }
            FIOCLEX | 0x5450 => {
                let mut t = self.fds.lock().unwrap();
                if let Some(Some(e)) = t.fds.get_mut(fd as usize) {
                    e.cloexec = req == FIOCLEX;
                }
                ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    /// F_GETLK/F_SETLK/F_SETLKW and the OFD variants 36/37/38 (locks.rs).
    fn record_lock(&self, f: &OpenFile, cmd: u32, arg: u64) -> R<Flow> {
        // struct flock { i16 l_type, l_whence; i64 l_start, l_len; i32 l_pid }
        let mut fl: [u8; 32] = read_val(&self.mem, arg)?;
        let typ = i16::from_le_bytes([fl[0], fl[1]]);
        let whence = i16::from_le_bytes([fl[2], fl[3]]);
        let start = i64::from_le_bytes(fl[8..16].try_into().unwrap());
        let len = i64::from_le_bytes(fl[16..24].try_into().unwrap());
        let ofd = (36..=38).contains(&cmd);
        if ofd && i32::from_le_bytes(fl[24..28].try_into().unwrap()) != 0 {
            return Err(EINVAL);
        }
        let base = match whence as u32 {
            SEEK_SET => 0,
            SEEK_CUR => *f.pos.lock().unwrap() as i64,
            SEEK_END => f.size() as i64,
            _ => return Err(EINVAL),
        };
        let s = base.checked_add(start).ok_or(EOVERFLOW)?;
        let (lo, hi) = match len {
            0 => (s, None),
            l if l > 0 => (s, Some(s.checked_add(l).ok_or(EOVERFLOW)?)),
            l => (s.checked_add(l).ok_or(EOVERFLOW)?, Some(s)),
        };
        if lo < 0 {
            return Err(EINVAL);
        }
        let (lo, hi) = (lo as u64, hi.map_or(crate::locks::EOF, |h| h as u64));
        let wr = match typ {
            0 => Some(false), // F_RDLCK
            1 => Some(true),  // F_WRLCK
            2 => None,        // F_UNLCK
            _ => return Err(EINVAL),
        };
        if cmd == F_GETLK || cmd == 36 {
            let Some(w) = wr else { return Err(EINVAL) };
            match crate::locks::get(f, ofd, w, lo, hi)? {
                None => fl[0..2].copy_from_slice(&2i16.to_le_bytes()),
                Some(c) => {
                    fl[0..2].copy_from_slice(&(c.wr as i16).to_le_bytes());
                    fl[2..4].copy_from_slice(&0i16.to_le_bytes());
                    fl[8..16].copy_from_slice(&(c.start as i64).to_le_bytes());
                    let l = if c.end == crate::locks::EOF {
                        0
                    } else {
                        c.end - c.start
                    };
                    fl[16..24].copy_from_slice(&(l as i64).to_le_bytes());
                    fl[24..28].copy_from_slice(&c.pid.to_le_bytes());
                }
            }
            write_val(&self.mem, arg, &fl)?;
            return ok(0);
        }
        // a read lock needs the file open for reading, a write lock for writing
        if wr == Some(false) && !f.readable() || wr == Some(true) && !f.writable() {
            return Err(EBADF);
        }
        let wait = cmd == F_SETLKW || cmd == 38;
        crate::locks::set(f, false, ofd, wr, lo, hi, wait)?;
        ok(0)
    }

    fn fcntl(&self, fd: u64, cmd: u32, arg: u64) -> R<Flow> {
        let f = self.fd(fd)?;
        // an O_PATH descriptor has flags of its own, nothing else
        if f.is_path() && !matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC | F_GETFD | F_SETFD | F_GETFL) {
            return Err(EBADF);
        }
        if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW | 36..=38) {
            return self.record_lock(&f, cmd, arg); // never under the fd table lock: may block
        }
        let mut t = self.fds.lock().unwrap();
        match cmd {
            1024 => {
                let open = t.fds.iter().flatten().map(|e| &e.file);
                crate::locks::set_lease(self, &f, arg, open).and(ok(0))
            }
            1025 => ok([2, 0, 1][f.lease.load(Ordering::SeqCst) as usize]),
            // F_NOTIFY
            1026 => crate::inotify::dnotify(self, &f, fd as i32, arg as u32).and(ok(0)),
            F_DUPFD | F_DUPFD_CLOEXEC => ok(t.insert_from(
                arg as usize,
                FdEntry {
                    file: f,
                    cloexec: cmd == F_DUPFD_CLOEXEC,
                },
            )?),
            F_GETFD => ok(t.fds[fd as i32 as usize]
                .as_ref()
                .is_some_and(|e| e.cloexec) as u64),
            F_SETFD => {
                if let Some(e) = t.fds[fd as i32 as usize].as_mut() {
                    e.cloexec = arg & FD_CLOEXEC as u64 != 0;
                }
                ok(0)
            }
            F_GETFL => ok(f.flags.load(Ordering::Relaxed) & !O_CLOEXEC),
            F_SETFL => {
                let set = O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME | crate::sigsend::O_ASYNC;
                let keep = f.flags.load(Ordering::Relaxed) & !set;
                f.flags.store(keep | (arg as u32 & set), Ordering::Relaxed);
                ok(0)
            }
            // F_SETPIPE_SZ / F_GETPIPE_SZ
            1031 => match &f.kind {
                FileKind::Pipe(h) => {
                    const CAP_SYS_RESOURCE: u32 = 24;
                    ok(h.resize(arg as u32, self.cred.lock().unwrap().cap(CAP_SYS_RESOURCE))?)
                }
                _ => Err(EBADF),
            },
            1032 => match &f.kind {
                FileKind::Pipe(h) => ok(h.capacity()),
                _ => Err(EBADF),
            },
            1033 => crate::memfd::add(self, &f, arg).and(ok(0)),
            1034 => ok(f.seals.as_ref().ok_or(EINVAL)?.get()),
            // F_SETOWN: a pid, or a process group as a negative number
            8 => {
                let v = arg as i32;
                if v == i32::MIN {
                    return Err(EINVAL);
                }
                f.sigio.own(self, 1 + (v < 0) as u32, v.unsigned_abs())?;
                ok(0)
            }
            // F_GETOWN
            9 => {
                let id = f.sigio.id.load(Ordering::SeqCst) as i64;
                let group = f.sigio.kind.load(Ordering::SeqCst) == 2;
                ok(if group { -id } else { id })
            }
            // F_SETSIG, F_GETSIG
            10 => {
                if arg > 64 {
                    return Err(EINVAL);
                }
                f.sigio.sig.store(arg as u32, Ordering::SeqCst);
                ok(0)
            }
            11 => ok(f.sigio.sig.load(Ordering::SeqCst)),
            // F_SETOWN_EX, F_GETOWN_EX: {type, pid}
            15 => {
                let [kind, id]: [u32; 2] = read_val(&self.mem, arg)?;
                if kind > 2 {
                    return Err(EINVAL);
                }
                f.sigio.own(self, kind, id)?;
                ok(0)
            }
            16 => {
                let kind = f.sigio.kind.load(Ordering::SeqCst);
                let id = f.sigio.id.load(Ordering::SeqCst);
                write_val(&self.mem, arg, &[kind, id])?;
                ok(0)
            }
            _ => Err(EINVAL),
        }
    }

    fn readlinkat(&self, dirfd: u64, pathp: u64, buf: u64, size: u64) -> R<Flow> {
        let path = self.path_arg(pathp)?;
        if size == 0 || size > i32::MAX as u64 {
            return Err(EINVAL);
        }
        let found = match path.is_empty() && dirfd as i32 != AT_FDCWD {
            true => {
                let (comps, node) = self.fd_node(dirfd)?;
                Target::Ov { comps, node }
            }
            false => self.lookup(dirfd as i32, &path, false)?,
        };
        let t = match found {
            Target::Ov { node, .. } => {
                let t = self.vfs.ov.read_link(&node)?;
                self.vfs.ov.accessed(&node);
                t
            }
            Target::OvMissing { .. } => return Err(ENOENT),
            Target::Virt {
                node: VNode::Symlink(t) | VNode::FdLink(_, t),
                ..
            } => t,
            Target::Virt { .. } => return Err(EINVAL),
        };
        let n = t.len().min(size as usize);
        write(&self.mem, buf, &t[..n])?;
        ok(n)
    }

    fn set_times(
        &self,
        (comps, node): (Vec<Vec<u8>>, engine_vfs::Node),
        times: Option<[Timespec; 2]>,
    ) -> R<Flow> {
        let n = now();
        let now = Some((n.as_secs() as i64, n.subsec_nanos()));
        let [atime, mtime] = if let Some(t) = times {
            // explicit times: owner/CAP_FOWNER; only NOW/OMIT: write access suffices
            match (t[0].tv_nsec, t[1].tv_nsec) {
                (UTIME_OMIT, UTIME_OMIT) => {}
                (UTIME_NOW | UTIME_OMIT, UTIME_NOW | UTIME_OMIT) => self.may_touch(&node.inode)?,
                _ => self.may_own(&node.inode)?,
            }
            let stamp = |t: &Timespec| match t.tv_nsec {
                UTIME_OMIT => Ok(None),
                UTIME_NOW => Ok(now),
                ns if (0..1_000_000_000).contains(&ns) => Ok(Some((t.tv_sec, ns as u32))),
                _ => Err(EINVAL),
            };
            [stamp(&t[0])?, stamp(&t[1])?]
        } else {
            self.may_touch(&node.inode)?;
            [now, now]
        };
        if atime.is_some() || mtime.is_some() {
            self.vfs.ov.set_meta_node(&comps, &node, |i| {
                if let Some((s, ns)) = atime {
                    (i.atime, i.atime_nsec) = (s, ns);
                }
                if let Some((s, ns)) = mtime {
                    (i.mtime, i.mtime_nsec) = (s, ns);
                }
            })?;
            use crate::inotify::*;
            match (atime, mtime) {
                (Some(_), Some(_)) => attrib(&comps),
                (Some(_), None) => changed(IN_ACCESS, &comps),
                _ => changed(IN_MODIFY, &comps),
            }
        }
        ok(0)
    }
}

/// Arms edge-triggered epoll interests again (events.rs): after any read, because programs
/// take a short read for an empty file and wait at once; after a write only if the file was
/// full, else every write would wake the event loop.
fn edges(p: &Process, nr: u64, a: &[u64; 6], r: &R<Flow>) {
    let edge = |fd: u64, side: usize| {
        if let Ok(f) = p.fd(fd) {
            f.edge(side);
        }
    };
    let n = match r {
        Ok(Flow::Ret(n)) => Some(*n),
        Err(EAGAIN | EINPROGRESS) => None,
        _ => return,
    };
    let short = |all: R<usize>| all.is_ok_and(|all| n.is_none_or(|n| n < all as u64));
    match nr {
        // read readv preadv2 accept accept4 recvfrom recvmsg recvmmsg
        0 | 19 | 327 | 43 | 45 | 47 | 288 | 299 => edge(a[0], 0),
        // write sendto
        1 | 44 if short(Ok(a[2] as usize)) => edge(a[0], 1),
        // writev pwritev2
        20 | 328 if short(crate::net::iov_total(p, a[1], a[2])) => edge(a[0], 1),
        46 => {
            let iov = read_val::<[u64; 4]>(&p.mem, a[1]); // msghdr: iov, iovlen at 16, 24
            if short(iov.and_then(|h| crate::net::iov_total(p, h[2], h[3]))) {
                edge(a[0], 1) // sendmsg
            }
        }
        40 if short(Ok(a[3] as usize)) => edge(a[0], 1), // sendfile
        307 if short(Ok(a[2] as usize)) => edge(a[0], 1), // sendmmsg
        275 => {
            edge(a[0], 0);
            if short(Ok(a[4] as usize)) {
                edge(a[2], 1); // splice
            }
        }
        // connect bind listen: other things can be ready from now on
        42 | 49 | 50 => {
            edge(a[0], 0);
            edge(a[0], 1);
        }
        _ => {}
    }
}

/// select, pselect6 and ppoll leave the time that is left where they found the timeout.
fn leave_rest(p: &Process, since: std::time::Instant, at: u64, micros: bool) {
    const STICKY_TIMEOUTS: u32 = 0x400_0000;
    if at == 0 || p.attrs.persona.load(SeqCst) & STICKY_TIMEOUTS != 0 {
        return;
    }
    let Ok([s, part]) = read_val::<[i64; 2]>(&p.mem, at) else {
        return;
    };
    let unit = if micros { 1000 } else { 1 };
    let all = Duration::from_secs(s.max(0) as u64).saturating_add(Duration::from_nanos(
        (part.max(0) as u64).saturating_mul(unit),
    ));
    let left = all.saturating_sub(since.elapsed());
    let part = left.subsec_nanos() as u64 / unit;
    let _ = write_val(&p.mem, at, &[left.as_secs(), part]); // read-only memory is fine
}

/// Calls `check` (number of ready fds) until it is not zero or `timeout` (None = forever)
/// expires. Given a `WaitSet`, `check` fills in what to wait for.
fn wait_ready(
    p: &Process,
    timeout: Option<Duration>,
    mut check: impl FnMut(Option<&mut WaitSet>) -> R<u64>,
) -> R<u64> {
    let deadline = crate::signal::deadline(timeout);
    let n = check(None)?; // mostly something is ready: no need to register for that
    if n > 0 {
        return Ok(n);
    }
    let mut pace = crate::waiter::Pace::default();
    loop {
        if p.signal_pending() {
            return Err(EINTR);
        }
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Ok(0);
        }
        let mut set = WaitSet::default();
        let n = check(Some(&mut set))?;
        if n > 0 {
            return Ok(n);
        }
        // a signal that came since the check above has set this thread's wake event
        pace.wait(set, deadline);
    }
}

impl Process {
    /// Readiness of `fds` (fd, events); 0x20 (POLLNVAL) for a bad fd, 0 for a negative one.
    fn poll_fds(&self, fds: &[(i32, u32)], set: Option<&mut WaitSet>) -> Vec<u32> {
        let mut out = vec![0; fds.len()];
        let mut files = Vec::with_capacity(fds.len());
        {
            let t = self.fds.lock().unwrap();
            for (i, &(fd, ev)) in fds.iter().enumerate() {
                match t.get(fd) {
                    Ok(f) => files.push((i, f, ev)),
                    Err(_) if fd >= 0 => out[i] = 0x20,
                    Err(_) => {}
                }
            }
        }
        let mut set = set;
        let it = files.iter().map(|(_, f, ev)| (f, *ev));
        let r = crate::events::readiness_all(it, set.as_deref_mut());
        for ((i, f, ev), r) in files.iter().zip(r) {
            out[*i] = r;
            if r == 0
                && let Some(set) = set.as_deref_mut()
            {
                crate::events::arm(f, ev | crate::events::EPOLLHUP, set);
            }
        }
        out
    }
}

/// nanosleep that returns EINTR (writing the remaining time to `rem`) on a signal.
fn interruptible_sleep(p: &Process, d: Duration, rem: u64) -> R<Flow> {
    let end = crate::signal::deadline(Some(d));
    loop {
        let now = std::time::Instant::now();
        if end.is_some_and(|e| now >= e) {
            return ok(0);
        }
        if p.signal_pending() {
            if rem != 0 {
                write_val(&p.mem, rem, &ts(end.map_or(d, |e| e - now)))?;
            }
            return Err(EINTR);
        }
        crate::waiter::sleep(&[], end);
    }
}

fn read_itimerspec(p: &Process, addr: u64) -> R<(Duration, Duration)> {
    Ok((read_ts(p, addr + 16)?, read_ts(p, addr)?))
}

/// struct itimerspec {interval, value}
fn write_itimerspec(p: &Process, addr: u64, (v, iv): crate::timer::Setting) -> R<Flow> {
    write_val(&p.mem, addr, &[ts(iv), ts(v)])?;
    ok(0)
}

/// struct itimerval {interval, value} (timevals; usecs rounded up like Linux)
fn write_itimerval(p: &Process, addr: u64, (v, iv): crate::timer::Setting) -> R<Flow> {
    let tv = |d: Duration| Timeval {
        tv_sec: d.as_secs() as i64,
        tv_usec: d.subsec_nanos().div_ceil(1000) as i64,
    };
    write_val(&p.mem, addr, &[tv(iv), tv(v)])?;
    ok(0)
}

pub(crate) fn console_size() -> (u16, u16) {
    use windows_sys::Win32::System::Console::*;
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: plain Win32 query into a local struct.
    let okk = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) };
    if okk == 0 {
        return (24, 80);
    }
    let w = &info.srWindow;
    ((w.Bottom - w.Top + 1) as u16, (w.Right - w.Left + 1) as u16)
}

/// prlimit64/getrlimit/setrlimit on this process; `pid` 0 = self.
/// clock_gettime of clock `id`.
/// The _ALARM clocks wake a suspended machine, which takes CAP_WAKE_ALARM.
fn wake_alarm(p: &Process, clock: u32) -> R<()> {
    if matches!(clock, 8 | 9) && !p.cred.lock().unwrap().cap(crate::perm::CAP_WAKE_ALARM) {
        return Err(EPERM);
    }
    Ok(())
}

pub(crate) fn clock_time(p: &Process, id: u32) -> R<std::time::Duration> {
    Ok(match id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | 8 | 11 => now(), // _ALARM, TAI
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME | 9 => {
            crate::timer::mono()
        }
        CLOCK_PROCESS_CPUTIME_ID => crate::rusage::cpu_time(None),
        CLOCK_THREAD_CPUTIME_ID => {
            // SAFETY: pseudo-handle of this thread.
            let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentThread() };
            crate::rusage::cpu_time(Some(me))
        }
        // pthread_getcpuclockid, clock_getcpuclockid: ~id << 3 | (4 = thread) | kind
        id if (id as i32) < 0 && id & 3 != 3 => {
            let who = !(id as i32 >> 3) as u32;
            if id & 4 == 0 {
                // shortcut: of this process only
                if who != 0 && who != p.pid {
                    return Err(EINVAL);
                }
                crate::rusage::cpu_time(None)
            } else {
                let who = if who == 0 { crate::current_tid() } else { who };
                let g = p.gthreads.lock().unwrap();
                crate::rusage::cpu_time(Some(g.get(&who).ok_or(EINVAL)?.handle as _))
            }
        }
        _ => return Err(EINVAL),
    })
}

/// Sets one of this process's limits, for itself or for another that may.
pub(crate) fn set_limit(
    p: &Arc<Process>,
    res: u64,
    new: engine_abi::Rlimit,
    caps: u64,
) -> R<engine_abi::Rlimit> {
    let was = crate::rlimit::set(res, new, caps)?;
    crate::proctab::update(p);
    crate::rlimit::start(p);
    Ok(was)
}

fn prlimit(p: &Arc<Process>, pid: u32, res: u64, new: u64, old: u64) -> R<Flow> {
    let new = match new {
        0 => None,
        a => Some(read_val(&p.mem, a)?),
    };
    let mine = pid == 0 || pid == p.pid || p.gthreads.lock().unwrap().contains_key(&pid);
    let cur = if mine {
        let cur = crate::rlimit::get(res)?;
        if let Some(new) = new {
            let caps = p.cred.lock().unwrap().caps.eff;
            set_limit(p, res, new, caps)?;
        }
        cur
    } else {
        let i = crate::proctab::get(pid).ok_or(ESRCH)?;
        let caps = {
            let c = p.cred.lock().unwrap();
            let same = [i.uid, i.ruid, i.suid] == [c.uid[0]; 3] && i.gid == c.gid[0];
            if !same && !c.cap(24) {
                return Err(EPERM); // no CAP_SYS_RESOURCE over someone else's process
            }
            c.caps.eff
        };
        match new {
            Some(new) => crate::procask::set_limit(&p.hostname, pid, res, new, caps)?,
            None => {
                let saved = crate::proctab::files(pid).ok_or(ESRCH)?.limits;
                crate::rlimit::of(&saved, res)?
            }
        }
    };
    if old != 0 {
        write_val(&p.mem, old, &cur)?;
    }
    ok(0)
}

fn call(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match nr {
        0 | 1 | 17 | 18 => crate::files::rw(p, nr, a),
        2 => p.openat(AT_FDCWD as u64, a[0], a[1] as u32, a[2] as u32, 0),
        // creat(path, mode) = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
        85 => p.openat(
            AT_FDCWD as u64,
            a[0],
            O_CREAT | O_WRONLY | O_TRUNC,
            a[1] as u32,
            0,
        ),
        3 => ok(p.fds.lock().unwrap().close(a[0] as i32).map(|_| 0)?),
        4 | 6 => {
            let s = p.stat_at(
                AT_FDCWD as u64,
                a[0],
                if nr == 6 { AT_SYMLINK_NOFOLLOW } else { 0 },
            )?;
            write_val(m, a[1], &s)?;
            ok(0)
        }
        5 => {
            let s = p.fstat_file(&*p.fd(a[0])?);
            write_val(m, a[1], &s)?;
            ok(0)
        }
        7 | 271 => {
            let since = std::time::Instant::now();
            let old = if nr == 271 {
                swap_mask(p, a[3], a[4])?
            } else {
                None
            };
            let r = (|| -> R<Flow> {
                let timeout = if nr == 7 {
                    (a[2] as i32 >= 0).then(|| Duration::from_millis(a[2] as i32 as u64))
                } else if a[2] != 0 {
                    Some(read_ts(p, a[2])?)
                } else {
                    None
                };
                if a[1] as u32 as u64 > crate::rlimit::get(7)?.rlim_cur {
                    return Err(EINVAL);
                }
                let nfds = a[1] as u32 as u64;
                let (mut fds, mut asked) = (Vec::new(), Vec::new());
                for i in 0..nfds {
                    let pfd: [i16; 4] = read_val(m, a[0] + i * 8)?;
                    // POLLRDNORM and POLLWRNORM mean the same as POLLIN and POLLOUT
                    let ev = pfd[2] as u16 as u32;
                    asked.push(ev | 0x38);
                    fds.push((
                        (pfd[0] as u16 as u32 | (pfd[1] as u16 as u32) << 16) as i32,
                        ev | (ev >> 6 & 5),
                    ));
                }
                let n = wait_ready(p, timeout, |set| {
                    let mut n = 0;
                    for (i, r) in p.poll_fds(&fds, set).into_iter().enumerate() {
                        let rev = ((r | (r & 5) << 6) & asked[i]) as i16;
                        write_val(m, a[0] + i as u64 * 8 + 6, &rev)?;
                        n += (rev != 0) as u64;
                    }
                    Ok(n)
                })?;
                ok(n)
            })();
            if nr == 271 && !matches!(r, Err(EINVAL)) {
                leave_rest(p, since, a[2], false);
            }
            restore_mask(old, &r);
            r
        }
        8 => p.lseek(a[0], a[1] as i64, a[2] as u32),
        9 => memory::mmap(p, a),
        10 => memory::mprotect(p, a[0], a[1], a[2] as u32),
        // memory protection keys, as on a CPU without them (redis asks): there is only key -1
        329 if a[3] as i32 == -1 => memory::mprotect(p, a[0], a[1], a[2] as u32),
        330 if a[0] == 0 && a[1] & !3 == 0 => Err(ENOSPC),
        329..=331 => Err(EINVAL),
        29 => ok(crate::sysvshm::shmget(p, a[0] as i32, a[1], a[2])?),
        30 => ok(crate::sysvshm::shmat(p, a[0] as i32, a[1], a[2])?),
        31 => ok(crate::sysvshm::shmctl(p, a[0] as i32, a[1], a[2])?),
        67 => ok(crate::sysvshm::shmdt(p, a[0])?),
        64 => ok(crate::sysvipc::semget(p, a[0] as i32, a[1] as i32, a[2])?),
        65 | 220 => {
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
        66 => ok(crate::sysvipc::semctl(
            p,
            a[0] as i32,
            a[1] as i32,
            a[2],
            a[3],
        )?),
        68 => ok(crate::sysvipc::msgget(p, a[0] as i32, a[1])?),
        69 => ok(crate::sysvipc::msgsnd(p, a[0] as i32, a[1], a[2], a[3])?),
        70 => ok(crate::sysvipc::msgrcv(
            p,
            a[0] as i32,
            a[1],
            a[2],
            a[3] as i64,
            a[4],
        )?),
        71 => ok(crate::sysvipc::msgctl(p, a[0] as i32, a[1], a[2])?),
        206..=210 | 333 => crate::aio::call(p, nr, a),
        240..=245 => ok(crate::mqueue::call(p, nr, a)?),
        11 => memory::munmap(p, a[0], a[1]),
        12 => ok(p.mem.brk(a[0])),
        13 => {
            let sig = a[0] as usize;
            if a[3] != 8 || !(1..=64).contains(&sig) || (a[1] != 0 && (sig == 9 || sig == 19)) {
                return Err(EINVAL);
            }
            let new = if a[1] != 0 {
                Some(read_val::<KSigaction>(m, a[1])?)
            } else {
                None
            };
            let old = {
                let mut s = p.sig.lock().unwrap();
                let old = s.actions[sig];
                if let Some(n) = new {
                    s.actions[sig] = n;
                }
                old
            };
            if a[2] != 0 {
                write_val(m, a[2], &old)?;
            }
            if new.is_some_and(|n| crate::signal::wants_watch(sig, &n)) {
                crate::watch_faults();
            }
            ok(0)
        }
        // rt_sigprocmask / rt_sigsuspend with a sigset of another size
        14 if a[3] != 8 => Err(EINVAL),
        130 if a[1] != 8 => Err(EINVAL),
        14 => {
            let old = crate::signal::mask();
            if a[1] != 0 {
                let set: u64 = read_val(m, a[1])?;
                crate::signal::set_mask(match a[0] as u32 {
                    SIG_BLOCK => old | set,
                    SIG_UNBLOCK => old & !set,
                    SIG_SETMASK => set,
                    _ => return Err(EINVAL),
                });
            }
            if a[2] != 0 {
                write_val(m, a[2], &old)?;
            }
            ok(0)
        }
        15 => Ok(match p.sigreturn(ctx)? {
            Some(nr) => Flow::Restart(nr),
            None => Flow::Resume,
        }),
        127 => {
            if a[1] > 8 {
                return Err(EINVAL);
            }
            let set = (p.pending_set() & crate::signal::mask()).to_le_bytes();
            write(m, a[0], &set[..a[1] as usize])?;
            ok(0)
        }
        128 => {
            // rt_sigtimedwait(set, info, timeout, size)
            let set: u64 = read_val(m, a[0])?;
            let timeout = if a[2] != 0 {
                Some(read_ts(p, a[2])?)
            } else {
                None
            };
            let deadline = crate::signal::deadline(timeout);
            loop {
                if let Some(si) = p.take_pending(set) {
                    if a[1] != 0 {
                        write(m, a[1], &si.bytes())?;
                    }
                    return ok(si.signo as u64);
                }
                if p.signal_pending() {
                    return Err(EINTR);
                }
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    return Err(EAGAIN);
                }
                crate::waiter::sleep(&[], deadline);
            }
        }
        130 => {
            // rt_sigsuspend(mask): wait for a signal with a temporary mask
            let tmp: u64 = read_val(m, a[0])?;
            let old = crate::signal::mask();
            crate::signal::set_mask(tmp);
            while !p.signal_pending() {
                crate::waiter::sleep(&[], None);
            }
            crate::signal::set_suspend_restore(Some(old));
            Err(EINTR)
        }
        16 => {
            let r = p.ioctl(a[0], a[1] as u32, a[2])?;
            if a[1] as u32 == 0x5452 {
                crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
            }
            Ok(r)
        }
        19 | 20 | 295 | 296 | 327 | 328 => crate::files::vectored(p, nr, a),
        21 | 269 | 439 => {
            let (dirfd, pathp, mode, flags) = if nr == 21 {
                (AT_FDCWD as u64, a[0], a[1], 0)
            } else {
                (a[0], a[1], a[2], if nr == 439 { a[3] as u32 } else { 0 })
            };
            if mode & !7 != 0 || flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_EACCESS) != 0 {
                return Err(EINVAL);
            }
            let s = p.stat_at(dirfd, pathp, flags & (AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))?;
            let i = Inode {
                mode: s.st_mode,
                uid: s.st_uid,
                gid: s.st_gid,
                ..Default::default()
            };
            let c = p.cred.lock().unwrap();
            // real ids unless faccessat2(AT_EACCESS)
            let c = if flags & AT_EACCESS != 0 {
                c.clone()
            } else {
                c.for_access()
            };
            c.may(&i, mode as u32)?;
            ok(0)
        }
        23 | 270 => {
            let since = std::time::Instant::now();
            let [set, size] = if nr == 270 && a[5] != 0 {
                read_val(m, a[5])?
            } else {
                [0; 2]
            };
            let old = swap_mask(p, set, size)?;
            let r = (|| -> R<Flow> {
                if (a[0] as i32) < 0 {
                    return Err(EINVAL);
                }
                let nfds = (a[0] as u32 as usize).min(1024);
                let words = nfds.div_ceil(64);
                let timeout = match (a[4], nr) {
                    (0, _) => None,
                    (t, 23) => {
                        let tv: Timeval = read_val(m, t)?;
                        Some(Duration::from_micros(
                            (tv.tv_sec.max(0) as u64) * 1_000_000 + tv.tv_usec.max(0) as u64,
                        ))
                    }
                    (t, _) => Some(read_ts(p, t)?),
                };
                let load = |set: u64| -> R<Vec<u64>> {
                    if set == 0 {
                        Ok(vec![])
                    } else {
                        (0..words)
                            .map(|w| read_val::<u64>(m, set + w as u64 * 8))
                            .collect()
                    }
                };
                let (rin, win, ein) = (load(a[1])?, load(a[2])?, load(a[3])?);
                for fd in 0..nfds {
                    for set in [&rin, &win, &ein] {
                        if set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0) {
                            p.fd(fd as u64)?;
                        }
                    }
                }
                let has = |set: &[u64], fd: usize| {
                    set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0)
                };
                let fds: Vec<_> = (0..nfds)
                    .map(|fd| {
                        let ev = has(&rin, fd) as u32
                            | (has(&ein, fd) as u32) << 1
                            | (has(&win, fd) as u32) << 2;
                        (fd as i32, ev)
                    })
                    .filter(|(_, ev)| *ev != 0)
                    .collect();
                let n = wait_ready(p, timeout, |set| {
                    let mut n = 0;
                    let mut outs = Vec::new();
                    let ready = p.poll_fds(&fds, set);
                    // HUP makes a file readable, ERR both
                    for (set, ev, bits) in [(a[1], 1, 0x19), (a[2], 4, 0xc), (a[3], 2, 2)] {
                        if set == 0 {
                            continue;
                        }
                        let mut out = vec![0u64; words];
                        for ((fd, want), r) in fds.iter().zip(&ready) {
                            if want & ev != 0 && r & bits != 0 {
                                out[*fd as usize / 64] |= 1 << (fd % 64);
                                n += 1;
                            }
                        }
                        outs.push((set, out));
                    }
                    // every set is rewritten once anything is ready (an empty read
                    // set must come back empty, not as the caller passed it)
                    if n > 0 {
                        for (set, out) in outs {
                            for (w, v) in out.iter().enumerate() {
                                write_val(m, set + w as u64 * 8, v)?;
                            }
                        }
                    }
                    Ok(n)
                })?;
                if n == 0 {
                    for set in [a[1], a[2], a[3]] {
                        if set != 0 {
                            for w in 0..words {
                                write_val(m, set + w as u64 * 8, &0u64)?;
                            }
                        }
                    }
                }
                ok(n)
            })();
            if !matches!(r, Err(EINVAL)) {
                leave_rest(p, since, a[4], nr == 23);
            }
            restore_mask(old, &r);
            r
        }
        24 => {
            std::thread::yield_now();
            ok(0)
        }
        25 => memory::mremap(p, a),
        216 => memory::remap_file_pages(p, a),
        26 => memory::msync(p, a[0], a[1], a[2]),
        27 => memory::mincore(p, a[0], a[1], a[2]),
        149 | 150 | 325 => memory::mlock(p, nr, a[0], a[1], a[2]),
        151 => memory::mlockall(p, a[0]),
        152 => {
            p.mem.unlock_all();
            ok(0)
        }
        28 => memory::madvise(p, a[0], a[1], a[2] as i32),
        312 => ok(crate::procask::kcmp(p, a)?),
        324 => memory::membarrier(a[0], a[1]),
        462 => memory::mseal(p, a[0], a[1], a[2]),
        32 | 33 | 292 => crate::files::dup(p, nr, a),
        34 => {
            while !p.signal_pending() {
                crate::waiter::sleep(&[], None);
            }
            Err(EINTR)
        }
        35 => {
            let d = read_ts(p, a[0])?;
            interruptible_sleep(p, d, a[1])
        }
        36 => {
            let s = p.timers.get(-(a[0] as i32) - 1)?;
            write_itimerval(p, a[1], s)
        }
        37 => {
            let (left, _) = p.timers.set_itimer(
                p,
                0,
                Duration::from_secs(a[0] as u32 as u64),
                Duration::ZERO,
            )?;
            // Linux rounds the old value to the nearest second, but never to 0 if armed.
            let secs = (left + Duration::from_millis(500)).as_secs();
            ok(if secs == 0 && !left.is_zero() {
                1
            } else {
                secs
            })
        }
        38 => {
            let tv: [Timeval; 2] = read_val(m, a[1])?;
            let d = |t: Timeval| -> R<Duration> {
                if t.tv_sec < 0 || !(0..1_000_000).contains(&t.tv_usec) {
                    return Err(EINVAL);
                }
                Ok(Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000))
            };
            let old = p.timers.set_itimer(p, a[0] as u32, d(tv[1])?, d(tv[0])?)?;
            if a[2] != 0 {
                write_itimerval(p, a[2], old)?;
            }
            ok(0)
        }
        222 => {
            // timer_create(clock, sigevent*, *id): SIGEV_SIGNAL 0, NONE 1, THREAD 2 (what
            // is behind it is the C library's), THREAD_ID 4
            match a[0] as u32 {
                4..=6 => return Err(EOPNOTSUPP),
                c => {
                    _ = clock_time(p, c)?;
                    wake_alarm(p, c)?;
                }
            }
            let (sig, value, tid) = if a[1] == 0 {
                (14, None, None)
            } else {
                let ev: [u64; 2] = read_val(m, a[1])?;
                let (signo, notify) = (ev[1] as u32, (ev[1] >> 32) as u32);
                let good = (1..=64).contains(&signo);
                match notify {
                    1 => (0, Some(ev[0]), None),
                    0 | 2 if good => (signo, Some(ev[0]), None),
                    4 if good => {
                        let tid: u32 = read_val(m, a[1] + 16)?;
                        if !p.gthreads.lock().unwrap().contains_key(&tid) {
                            return Err(EINVAL);
                        }
                        (signo, Some(ev[0]), Some(tid))
                    }
                    _ => return Err(EINVAL),
                }
            };
            let id = p.timers.create(a[0] as u32, sig, value, tid)?;
            if let Err(e) = write_val(m, a[2], &id) {
                _ = p.timers.delete(id);
                return Err(e);
            }
            ok(0)
        }
        // the interval timers have negative numbers in `Timers`
        223..=226 if (a[0] as i32) < 0 => Err(EINVAL),
        223 => {
            let (v, iv) = read_itimerspec(p, a[2])?;
            let old = p.timers.settime(p, a[0] as i32, a[1] & 1 != 0, v, iv)?;
            if a[3] != 0 {
                write_itimerspec(p, a[3], old)?;
            }
            ok(0)
        }
        224 => {
            let s = p.timers.get(a[0] as i32)?;
            write_itimerspec(p, a[1], s)
        }
        225 => ok(p.timers.overrun(a[0] as i32)?),
        226 => {
            p.timers.delete(a[0] as i32)?;
            ok(0)
        }
        283 => {
            // timerfd_create(clock, flags): TFD_NONBLOCK/TFD_CLOEXEC = O_ flags
            if !matches!(a[0] as u32, 0 | 1 | 7 | 8 | 9)
                || a[1] as u32 & !(O_CLOEXEC | O_NONBLOCK) != 0
            {
                return Err(EINVAL);
            }
            wake_alarm(p, a[0] as u32)?;
            let t = crate::timer::TimerFd::new(a[0] as u32);
            let f = OpenFile::new(FileKind::TimerFd(t), O_RDWR | (a[1] as u32 & O_NONBLOCK));
            ok(p.fds
                .lock()
                .unwrap()
                .insert(f, a[1] as u32 & O_CLOEXEC != 0)?)
        }
        286 | 287 => {
            let f = p.fd(a[0])?;
            let FileKind::TimerFd(t) = &f.kind else {
                return Err(EINVAL);
            };
            if nr == 287 {
                return write_itimerspec(p, a[1], t.get());
            }
            if a[1] & !3 != 0 {
                return Err(EINVAL);
            }
            let (v, iv) = read_itimerspec(p, a[2])?;
            let old = t.set(a[1] & 1 != 0, v, iv);
            f.edge(0); // threads that wait for it must take the new time
            if a[3] != 0 {
                write_itimerspec(p, a[3], old)?;
            }
            ok(0)
        }
        282 | 289 => {
            // signalfd(fd, *mask, sizemask[, flags]); fd -1 creates, else updates
            let flags = if nr == 289 { a[3] as u32 } else { 0 };
            if a[2] != 8 || flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
                return Err(EINVAL);
            }
            let mask =
                read_val::<u64>(m, a[1])? & !(crate::signal::bit(9) | crate::signal::bit(19));
            if a[0] as i32 != -1 {
                let f = p.fd(a[0])?;
                let FileKind::SignalFd(cur) = &f.kind else {
                    return Err(EINVAL);
                };
                cur.store(mask, Ordering::Relaxed);
                return ok(a[0] as i32 as u64);
            }
            let f = OpenFile::new(
                FileKind::SignalFd(mask.into()),
                O_RDWR | (flags & O_NONBLOCK),
            );
            ok(p.fds.lock().unwrap().insert(f, flags & O_CLOEXEC != 0)?)
        }
        39 => ok(p.pid),
        186 => ok(crate::current_tid()),
        40 => crate::files::sendfile(p, a),
        48 => {
            let f = p.fd(a[0])?;
            let r = crate::net::call(p, nr, a)?;
            if a[1] != 1 && matches!(f.kind, FileKind::Unix(_)) {
                // SHUT_RD, SHUT_RDWR: readable (end of file) and EPOLLRDHUP from now on
                f.rd_shut.store(true, Ordering::SeqCst);
                f.edge(0);
            }
            Ok(r)
        }
        41..=55 | 288 | 299 | 307 => crate::net::call(p, nr, a),
        275 | 276 | 326 => crate::splice::call(p, nr, a),
        278 => crate::files::vmsplice(p, a),
        56 => {
            use crate::fork::CLONE_PIDFD;
            if a[0] & crate::fork::CLONE_THREAD != 0 {
                if a[0] & CLONE_PIDFD != 0 {
                    return Err(EINVAL);
                }
                return ok(clone_thread(p, ctx, a)?);
            }
            crate::fork::check_flags(p, a[0], a[4])?;
            // CLONE_PIDFD: the pidfd goes to *parent_tid, which CLONE_PARENT_SETTID excludes.
            let (ptid, pidfd) = if a[0] & CLONE_PIDFD != 0 {
                if a[0] & crate::fork::CLONE_PARENT_SETTID != 0 {
                    return Err(EINVAL);
                }
                (0, a[2])
            } else {
                (a[2], 0)
            };
            ok(crate::fork::fork(
                p, ctx, a[0], a[1], ptid, a[3], a[4], pidfd,
            )?)
        }
        57 => ok(crate::fork::fork(p, ctx, 17, 0, 0, 0, 0, 0)?),
        58 => ok(crate::fork::fork(
            p,
            ctx,
            crate::fork::CLONE_VFORK | 17,
            0,
            0,
            0,
            0,
            0,
        )?),
        435 => clone3(p, ctx, a),
        434 => {
            // pidfd_open(pid, flags): PIDFD_NONBLOCK == O_NONBLOCK
            if a[1] & !(O_NONBLOCK as u64) != 0 || a[0] as i32 <= 0 {
                return Err(EINVAL);
            }
            let pf = crate::pidfd::PidFd::open(p, a[0] as u32)?;
            let f = OpenFile::new(FileKind::PidFd(pf), O_RDWR | (a[1] as u32 & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, true)? as u64)
        }
        424 => ok(crate::sigsend::pidfd_send_signal(
            p, a[0], a[1], a[2], a[3],
        )?),
        // pidfd_getfd: the same open file description, as SCM_RIGHTS passes it
        438 => {
            let f = p.fd(a[0])?;
            let FileKind::PidFd(q) = &f.kind else {
                return Err(EBADF);
            };
            if a[2] != 0 {
                return Err(EINVAL);
            }
            if q.exited() {
                return Err(ESRCH);
            }
            let other = if q.pid == p.pid { 0 } else { q.pid };
            let file = p.link_file((other, a[1] as i32)).map_err(|e| match e {
                EACCES => EPERM,
                e => e,
            })?;
            ok(p.fds.lock().unwrap().insert(file, true)?)
        }
        22 | 293 => {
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
        59 | 322 => {
            let (dirfd, pathp, argv, envp, flags) = if nr == 59 {
                (AT_FDCWD, a[0], a[1], a[2], 0)
            } else {
                (a[0] as i32, a[1], a[2], a[3], a[4] as u32)
            };
            if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
                return Err(EINVAL);
            }
            let path = p.path_arg(pathp)?;
            let argv = guest::str_array(m, argv)?;
            let envp = guest::str_array(m, envp)?;
            Ok(Flow::Exec(p.execveat(dirfd, &path, argv, envp, flags)?))
        }
        60 => Ok(Flow::ThreadExit((a[0] & 0xff) as i32)),
        231 => Ok(Flow::Exit((a[0] & 0xff) as i32)),
        101 => crate::ptrace::call(p, a),
        61 => {
            // WNOHANG|WUNTRACED|WCONTINUED|__WNOTHREAD|__WALL|__WCLONE
            if a[2] as u32 & !0xe000_000b != 0 {
                return Err(EINVAL);
            }
            use crate::fork::Sel;
            let sel = match a[0] as i32 {
                i32::MIN => return Err(ESRCH),
                -1 => Sel::Any,
                0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
                n if n < 0 => Sel::Pgrp(n.unsigned_abs()),
                n => Sel::Pid(n as u32),
            };
            // the __W* options are the sign bit and its neighbours of an int
            let opts = a[2] as u32 as u64 & !1;
            let (pid, status) = crate::fork::wait(p, sel, a[2] & 1 != 0, false, true, opts)?;
            if a[1] != 0 && pid != 0 {
                write_val(m, a[1], &status)?;
            }
            if a[3] != 0 {
                let ru = if pid != 0 {
                    crate::rusage::last_reaped()
                } else {
                    [0; 18]
                };
                write_val(m, a[3], &ru)?;
            }
            ok(pid)
        }
        247 => {
            // waitid(idtype, id, infop, options); options: WNOHANG|WSTOPPED|WEXITED|
            // WCONTINUED|WNOWAIT|__W*; at least one of WEXITED|WSTOPPED|WCONTINUED.
            let o = a[3] as u32 as u64;
            if o & !0xe100_000f != 0 || o & 0xe == 0 {
                return Err(EINVAL);
            }
            use crate::fork::Sel;
            let id = a[1] as i32;
            let sel = match a[0] {
                0 => Sel::Any,
                1 if id > 0 => Sel::Pid(id as u32),
                2 if id == 0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
                2 if id > 0 => Sel::Pgrp(id as u32),
                3 => match &p.fd(a[1])?.kind {
                    FileKind::PidFd(pf) => Sel::Pid(pf.pid),
                    _ => return Err(EBADF),
                },
                _ => return Err(EINVAL),
            };
            // A nonblocking pidfd never blocks: EAGAIN (Linux 5.4+) unless WNOHANG was given.
            let pidfd_nb = a[0] == 3 && p.fd(a[1])?.nonblock();
            let (cpid, status) = crate::fork::wait(
                p,
                sel,
                o & 1 != 0 || pidfd_nb,
                o & 0x100_0000 != 0,
                o & 4 != 0,
                o & 0xe000_000a,
            )?;
            if cpid == 0 && pidfd_nb && o & 1 == 0 {
                return Err(EAGAIN);
            }
            if a[2] != 0 {
                let mut si = [0u8; 128];
                if cpid != 0 {
                    let (code, st) = if status == 0xffff {
                        (6i32, 18) // CLD_CONTINUED by SIGCONT
                    } else if status & 0xff == 0x7f && crate::ptrace::is_tracee(cpid) {
                        (4, status >> 8) // CLD_TRAPPED
                    } else if status & 0xff == 0x7f {
                        (5, (status >> 8) & 0xff) // CLD_STOPPED
                    } else {
                        crate::fork::chld_code(status)
                    };
                    si[0..4].copy_from_slice(&17i32.to_le_bytes());
                    si[8..12].copy_from_slice(&code.to_le_bytes());
                    si[16..20].copy_from_slice(&cpid.to_le_bytes());
                    si[24..28].copy_from_slice(&st.to_le_bytes());
                }
                write(m, a[2], &si)?;
            }
            if a[4] != 0 && cpid != 0 {
                write_val(m, a[4], &crate::rusage::last_reaped())?;
            }
            ok(0)
        }
        62 => ok(crate::sigsend::kill(p, a[0] as i32, a[1])?),
        200 => ok(crate::sigsend::tkill(p, None, a[0] as i32, a[1])?),
        234 => ok(crate::sigsend::tkill(
            p,
            Some(a[0] as i32),
            a[1] as i32,
            a[2],
        )?),
        129 => ok(crate::sigsend::queue(p, a[0] as i32, None, a[1], a[2])?),
        297 => ok(crate::sigsend::queue(
            p,
            a[0] as i32,
            Some(a[1] as i32),
            a[2],
            a[3],
        )?),
        63 => {
            let mut u = Utsname {
                sysname: [0; 65],
                nodename: [0; 65],
                release: [0; 65],
                version: [0; 65],
                machine: [0; 65],
                domainname: [0; 65],
            };
            let node = crate::procfs::uts_name(&p.hostname);
            for (dst, src) in [
                (&mut u.sysname, &b"Linux"[..]),
                (&mut u.nodename, &node[..node.len().min(64)]),
                (&mut u.release, b"6.6.0-winlinux"),
                (&mut u.version, b"#1 SMP PREEMPT_DYNAMIC winlinux"),
                (&mut u.machine, crate::arm64::machine()),
                (&mut u.domainname, b"(none)"),
            ] {
                dst[..src.len()].copy_from_slice(src);
            }
            write_val(m, a[0], &u)?;
            ok(0)
        }
        72 => {
            let r = p.fcntl(a[0], a[1] as u32, a[2])?;
            if a[1] as u32 == 4 {
                crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
            }
            Ok(r)
        }
        73 => {
            // flock(fd, LOCK_SH 1 | LOCK_EX 2 | LOCK_UN 8, LOCK_NB 4)
            let f = p.fd(a[0])?;
            if f.is_path() {
                return Err(EBADF);
            }
            let wr = match a[1] & !4 {
                1 => Some(false),
                2 => Some(true),
                8 => None,
                _ => return Err(EINVAL),
            };
            crate::locks::set(&f, true, false, wr, 0, crate::locks::EOF, a[1] & 4 == 0)?;
            ok(0)
        }
        74 | 75 | 306 => crate::files::sync(p, nr, a),
        277 | 221 | 187 => crate::files::advise(p, nr, a),
        162 => ok(0), // shortcut: sync flushes nothing (would need every open upper file)
        76 => {
            if (a[1] as i64) < 0 {
                return Err(EINVAL);
            }
            let (comps, node) = p.ov_node(AT_FDCWD as u64, a[0], true, false)?;
            p.may(&node.inode, MAY_WRITE)?;
            if !node.inode.is_reg() && !node.inode.is_dir() {
                return Err(EINVAL);
            }
            // not an open: inotify hears of the change alone, not of an open and a close
            let f = p.vfs.open_node_raw(comps, node, O_WRONLY)?;
            let r = truncate(p, &f, a[1]);
            f.flags.fetch_or(O_PATH, Ordering::SeqCst);
            r
        }
        77 => truncate(p, &*p.fd(a[0])?, a[1]),
        79 => {
            crate::moves::catch_up(p);
            let cwd = p.cwd.lock().unwrap().clone();
            let root = p.root.lock().unwrap();
            let mut cwd = match cwd.strip_prefix(root.as_slice()) {
                Some(rest) => join(rest),
                None => [b"(unreachable)", &join(&cwd)[..]].concat(), // cwd outside the chroot
            };
            cwd.push(0);
            if cwd.len() as u64 > a[1] {
                return Err(ERANGE);
            }
            write(m, a[0], &cwd)?;
            ok(cwd.len())
        }
        80 => {
            let path = p.path_arg(a[0])?;
            p.set_cwd(&path)?;
            ok(0)
        }
        161 => {
            let path = p.path_arg(a[0])?;
            p.set_root(&path)?;
            ok(0)
        }
        81 => {
            crate::moves::catch_up(p);
            let f = p.fd(a[0])?;
            let comps = match &f.kind {
                FileKind::Dir { node, .. } => {
                    if node.is_some() {
                        p.may(&p.fd_node(a[0])?.1.inode, MAY_EXEC)?;
                    }
                    f.comps().unwrap_or_default()
                }
                _ => return Err(ENOTDIR),
            };
            *p.cwd.lock().unwrap() = comps;
            crate::proctab::update(p);
            ok(0)
        }
        82 | 264 | 316 => {
            let (od, op, nd, np, fl) = if nr == 82 {
                (AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)
            } else {
                (a[0], a[1], a[2], a[3], if nr == 316 { a[4] } else { 0 })
            };
            // RENAME_NOREPLACE 1 or RENAME_EXCHANGE 2
            if fl & !3 != 0 || fl == 3 {
                return Err(EINVAL);
            }
            if p.dot_end(od, op)? != 0 {
                return Err(EBUSY);
            }
            if p.dot_end(nd, np)? != 0 {
                return Err(if fl == 1 { EEXIST } else { EBUSY });
            }
            // both walks before either name is missed, as in Linux
            let (sp, sn, sexists) = p.parent_of(od, op)?;
            let (dp, dn, dexists) = p.parent_of(nd, np)?;
            if !sexists || !dexists && fl == 2 {
                return Err(ENOENT);
            }
            if dexists && fl == 1 {
                return Err(EEXIST);
            }
            // one name under the other is said before any permission is looked at
            let under = |a: &[Vec<u8>], n: &Vec<u8>, b: &[Vec<u8>]| {
                b.starts_with(a) && b.get(a.len()) == Some(n)
            };
            if under(&sp, &sn, &dp) {
                return Err(EINVAL);
            }
            if under(&dp, &dn, &sp) {
                return Err(if fl == 2 { EINVAL } else { ENOTEMPTY });
            }
            p.may_delete(&sp, &sn)?;
            if dexists {
                p.may_delete(&dp, &dn)?;
            } else {
                p.may_dir(&dp)?;
            }
            let (src, dst) = (
                crate::inotify::probe(&sp, &sn),
                crate::inotify::probe(&dp, &dn),
            );
            let at = |dir: &[Vec<u8>], name: &Vec<u8>| [dir, std::slice::from_ref(name)].concat();
            let (from, to) = (at(&sp, &sn), at(&dp, &dn));
            let is_dir = |c: &[Vec<u8>]| p.vfs.ov.walk(c).is_ok_and(|n| n.inode.is_dir());
            let moves = is_dir(&from) || fl == 2 && is_dir(&to);
            if fl == 2 {
                p.vfs.ov.exchange(&sp, &sn, &dp, &dn)?;
                crate::inotify::renamed(&sp, &sn, &dp, &dn, src, None);
                crate::inotify::renamed(&dp, &dn, &sp, &sn, dst, None);
            } else {
                p.vfs.ov.rename(&sp, &sn, &dp, &dn, fl & 1 != 0)?;
                crate::inotify::renamed(&sp, &sn, &dp, &dn, src, dst);
            }
            if moves && from != to {
                crate::moves::note(p, &from, &to, fl == 2);
            }
            ok(0)
        }
        83 | 258 => {
            let (d, pp, mode) = if nr == 83 {
                (AT_FDCWD as u64, a[0], a[1])
            } else {
                (a[0], a[1], a[2])
            };
            // "/" and virtual dirs (/proc, /dev) exist: EEXIST, which `mkdir -p` accepts
            let (parent, name, exists) = p
                .new_parent_of(d, pp)
                .map_err(|e| if e == EBUSY { EEXIST } else { e })?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let mut i = Inode::dir(mode as u32);
            i.umask = p.umask.load(Ordering::Relaxed);
            i.mtime = crate::vfs::now_secs();
            p.create(&parent, &name, i)?;
            ok(0)
        }
        133 | 259 => {
            // mknod / mknodat: FIFOs (ring.rs), regular files, sockets.
            let (d, pp, mode) = if nr == 133 {
                (AT_FDCWD as u64, a[0], a[1] as u32)
            } else {
                (a[0], a[1], a[2] as u32)
            };
            let (parent, name, exists) = p.new_name_of(d, pp)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let kind = match mode & S_IFMT {
                0 => S_IFREG,
                k @ (S_IFREG | S_IFIFO | S_IFSOCK) => k,
                k @ (S_IFCHR | S_IFBLK) => {
                    if !p.cred.lock().unwrap().cap(crate::perm::CAP_MKNOD) {
                        return Err(EPERM);
                    }
                    k
                }
                S_IFDIR => return Err(EPERM),
                _ => return Err(EINVAL),
            };
            let dev = if nr == 133 { a[2] } else { a[3] };
            p.create(
                &parent,
                &name,
                Inode {
                    mode: kind | (mode & 0o7777),
                    umask: p.umask.load(Ordering::Relaxed),
                    nlink: 1,
                    mtime: crate::vfs::now_secs(),
                    rdev: if kind == S_IFCHR || kind == S_IFBLK {
                        dev as u32 as u64
                    } else {
                        0
                    },
                    ..Default::default()
                },
            )?;
            ok(0)
        }
        // Docker's overlay cannot name files by handle, and grants no CAP_DAC_READ_SEARCH
        303 => {
            p.stat_at(a[0], a[1], AT_SYMLINK_NOFOLLOW)?;
            Err(EOPNOTSUPP)
        }
        304 => Err(EPERM),
        319 => crate::memfd::create(p, a),
        84 | 87 | 263 => {
            let (d, pp, dir) = match nr {
                84 => (AT_FDCWD as u64, a[0], true),
                87 => (AT_FDCWD as u64, a[0], false),
                _ => (a[0], a[1], a[2] as u32 & AT_REMOVEDIR != 0),
            };
            if nr == 263 && a[2] as u32 & !AT_REMOVEDIR != 0 {
                return Err(EINVAL);
            }
            match p.dot_end(d, pp)? {
                0 => {}
                // unlink: it is a directory; rmdir ".": nothing to take out; "..": not empty
                _ if !dir => return Err(EISDIR),
                1 => return Err(EINVAL),
                _ => return Err(ENOTEMPTY),
            }
            let (parent, name, exists) = p.parent_of(d, pp)?;
            if !exists {
                return Err(ENOENT);
            }
            p.may_delete(&parent, &name)?;
            let pre = crate::inotify::probe(&parent, &name);
            p.vfs.ov.remove(&parent, &name, dir)?;
            crate::inotify::removed(&parent, &name, pre);
            ok(0)
        }
        86 | 265 => {
            let (od, op, nd, np, fl) = if nr == 86 {
                (AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)
            } else {
                (a[0], a[1], a[2], a[3], a[4] as u32)
            };
            if fl & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
                return Err(EINVAL);
            }
            // a source in /proc or /dev is on another filesystem
            let (src, node) = p
                .ov_node(od, op, fl & AT_SYMLINK_FOLLOW != 0, fl & AT_EMPTY_PATH != 0)
                .map_err(|e| if e == EPERM { EXDEV } else { e })?;
            let (dp, dn, exists) = p.new_name_of(nd, np)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&dp)?;
            p.may_link(&node.inode)?;
            p.vfs.ov.link_open(&node, &src, &dp, &dn)?;
            // Linux: the link count of the file, then the new name
            crate::inotify::changed_self(crate::inotify::IN_ATTRIB, &src);
            crate::inotify::created(&dp, &dn, false);
            ok(0)
        }
        88 | 266 => {
            let (target, d, np) = if nr == 88 {
                (a[0], AT_FDCWD as u64, a[1])
            } else {
                (a[0], a[1], a[2])
            };
            let target = p.path_arg(target)?;
            if target.is_empty() {
                return Err(ENOENT);
            }
            let (parent, name, exists) = p.new_name_of(d, np)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let i = Inode {
                mode: S_IFLNK | 0o777,
                nlink: 1,
                size: target.len() as u64,
                mtime: crate::vfs::now_secs(),
                data: Data::Inline(target),
                ..Default::default()
            };
            p.create(&parent, &name, i)?;
            ok(0)
        }
        89 => p.readlinkat(AT_FDCWD as u64, a[0], a[1], a[2]),
        267 => p.readlinkat(a[0], a[1], a[2], a[3]),
        // shortcut: what has no owner here forgets a new one, and a new mode
        90 | 92 | 260 | 268 | 452 if p.ownerless(nr, &a) => p
            .may_change_any(matches!(nr, 92 | 260))
            .map(|_| Flow::Ret(0)),
        91 if !p.fd(a[0])?.is_path() && no_owner(&*p.fd(a[0])?) => ok(0),
        90 | 91 | 268 | 452 => {
            let fl = if nr == 452 { a[3] as u32 } else { 0 };
            if fl & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                return Err(EINVAL);
            }
            let ((comps, node), mode) = match nr {
                90 => (p.ov_node(AT_FDCWD as u64, a[0], true, false)?, a[1]),
                91 if p.fd(a[0])?.is_path() => return Err(EBADF),
                91 if matches!(p.fd(a[0])?.kind, FileKind::Unix(_)) => {
                    if let FileKind::Unix(u) = &p.fd(a[0])?.kind {
                        u.mode.store(a[1] as u32 & 0o7777, Ordering::Relaxed);
                    }
                    return ok(0);
                }
                91 => (p.fd_node(a[0])?, a[1]),
                _ => {
                    let follow = fl & AT_SYMLINK_NOFOLLOW == 0;
                    let empty = fl & AT_EMPTY_PATH != 0;
                    if !follow && p.stat_at(a[0], a[1], fl)?.st_mode & S_IFMT == S_IFLNK {
                        return Err(EOPNOTSUPP); // symlinks have no mode of their own
                    }
                    (p.ov_node(a[0], a[1], follow, empty)?, a[2])
                }
            };
            let bits = p.chmod_bits(&node.inode, mode as u32)?;
            if nr == 91
                && (p.fd(a[0])?.seals.as_ref())
                    .is_some_and(|s| s.get() & crate::memfd::SEAL_EXEC != 0)
                && (bits ^ node.inode.mode) & 0o111 != 0
            {
                return Err(EPERM);
            }
            p.vfs.ov.set_meta_node(&comps, &node, |i| {
                i.mode = (i.mode & S_IFMT) | bits;
                engine_vfs::acl::follow_mode(i);
            })?;
            crate::inotify::attrib(&comps);
            ok(0)
        }
        92 | 93 | 94 | 260 => {
            let ((comps, node), uid, gid) = match nr {
                92 | 94 => (
                    p.ov_node(AT_FDCWD as u64, a[0], nr == 92, false)?,
                    a[1] as u32,
                    a[2] as u32,
                ),
                93 if p.fd(a[0])?.is_path() => return Err(EBADF),
                // shortcut: a pipe, socket or stdio stream stores no owner
                93 if matches!(p.fd(a[0])?.kind, FileKind::Socket(_) | FileKind::Unix(_))
                    || no_owner(&*p.fd(a[0])?) =>
                {
                    return ok(0);
                }
                93 => (p.fd_node(a[0])?, a[1] as u32, a[2] as u32),
                _ => {
                    let fl = a[4] as u32;
                    (
                        p.ov_node(
                            a[0],
                            a[1],
                            fl & AT_SYMLINK_NOFOLLOW == 0,
                            fl & AT_EMPTY_PATH != 0,
                        )?,
                        a[2] as u32,
                        a[3] as u32,
                    )
                }
            };
            let kill = p.chown_check(&node.inode, uid, gid)?;
            p.vfs.ov.set_meta_node(&comps, &node, |i| {
                if let Some(m) = kill {
                    i.mode = m;
                }
                if uid != u32::MAX {
                    i.uid = uid;
                }
                if gid != u32::MAX {
                    i.gid = gid;
                }
                if !i.is_dir() {
                    i.xattrs.retain(|(k, _)| k != crate::files::CAPABILITY);
                }
            })?;
            crate::inotify::attrib(&comps);
            ok(0)
        }
        95 => ok(p.umask.swap(a[0] as u32 & 0o777, Ordering::Relaxed)),
        96 => {
            if a[0] != 0 {
                let n = now();
                write_val(
                    m,
                    a[0],
                    &Timeval {
                        tv_sec: n.as_secs() as i64,
                        tv_usec: n.subsec_micros() as i64,
                    },
                )?;
            }
            if a[1] != 0 {
                write_val(m, a[1], &[0u32; 2])?; // struct timezone: UTC
            }
            ok(0)
        }
        // settimeofday: Docker grants no CAP_SYS_TIME
        164 => {
            if a[0] != 0 {
                let tv: Timeval = read_val(m, a[0])?;
                if !(0..1_000_000).contains(&tv.tv_usec) || !SETTABLE.contains(&tv.tv_sec) {
                    return Err(EINVAL);
                }
            }
            if a[1] != 0 {
                read_val::<[u32; 2]>(m, a[1])?;
            }
            Err(EPERM)
        }
        // adjtimex, clock_adjtime(CLOCK_REALTIME): only looking is allowed
        159 | 305 => {
            let at = if nr == 159 { a[0] } else { a[1] };
            let modes: u32 = read_val(m, at)?;
            if nr == 305 && a[0] != 0 {
                return Err(if (a[0] as i32) < 0 || a[0] > 11 {
                    EINVAL
                } else {
                    EOPNOTSUPP
                });
            }
            const ADJTIME: u32 = 0x8000;
            const READONLY: u32 = 0x2000;
            if modes & ADJTIME != 0 && modes & 1 == 0 {
                return Err(EINVAL);
            }
            if modes != 0 && modes & (ADJTIME | READONLY) != ADJTIME | READONLY {
                return Err(EPERM);
            }
            let n = now();
            // struct timex: status STA_UNSYNC, no offset, an unknown error, USER_HZ ticks
            let mut t = [0u64; 26];
            (t[0], t[3], t[4]) = (modes as u64, 16_000_000, 16_000_000);
            (t[5], t[6], t[7], t[8]) = (0x40, 2, 1, 32_768_000);
            (t[9], t[10], t[11]) = (n.as_secs(), n.subsec_micros() as u64, 10_000);
            write_val(m, at, &t)?;
            ok(5) // TIME_ERROR: not synchronised
        }
        97 => prlimit(p, 0, a[0], 0, a[1]),
        160 => prlimit(p, 0, a[0], a[1], 0),
        98 => {
            let r = crate::rusage::rusage(a[0] as i32).ok_or(EINVAL)?;
            write_val(m, a[1], &r)?;
            ok(0)
        }
        99 => {
            // same source as /proc/meminfo and /proc/uptime
            let (total, _, free, swap, swap_free) = crate::vfs::host_mem();
            let si = Sysinfo {
                // a started second counts, as in the kernel
                uptime: crate::timer::mono().as_secs_f64().ceil() as i64,
                totalram: total,
                freeram: free,
                totalswap: swap,
                freeswap: swap_free,
                procs: crate::proctab::list()
                    .iter()
                    .map(|i| i.threads.max(1))
                    .sum::<u32>()
                    .max(1) as u16,
                mem_unit: 1,
                ..Default::default()
            };
            write_val(m, a[0], &si)?;
            ok(0)
        }
        100 => {
            let (tms, ticks) = crate::rusage::times();
            if a[0] != 0 {
                write_val(m, a[0], &tms)?;
            }
            ok(ticks)
        }
        110 => ok(crate::proctab::ppid(p)),
        102 => ok(p.cred.lock().unwrap().uid[0]),
        107 => ok(p.cred.lock().unwrap().uid[1]),
        104 => ok(p.cred.lock().unwrap().gid[0]),
        108 => ok(p.cred.lock().unwrap().gid[1]),
        105 | 106 => {
            // setuid/setgid: privileged sets all three, otherwise only the effective id
            let mut c = p.cred.lock().unwrap();
            let v = a[0] as u32;
            if v == u32::MAX {
                return Err(EINVAL);
            }
            let new = if c.may_set(nr == 106) {
                [v; 3]
            } else {
                [u32::MAX, v, u32::MAX]
            };
            c.set(nr == 106, new)?;
            drop(c);
            crate::proctab::update(p);
            ok(0)
        }
        113 | 114 => {
            // setreuid/setregid: saved id follows the new effective id when real changes
            let mut c = p.cred.lock().unwrap();
            c.set_re(nr == 114, a[0] as u32, a[1] as u32)?;
            drop(c);
            crate::proctab::update(p);
            ok(0)
        }
        117 | 119 => {
            let new = [a[0] as u32, a[1] as u32, a[2] as u32];
            p.cred.lock().unwrap().set(nr == 119, new)?;
            crate::proctab::update(p);
            ok(0)
        }
        116 => {
            let mut c = p.cred.lock().unwrap();
            if !c.may_set(true) {
                return Err(EPERM);
            }
            if a[0] > 65536 {
                return Err(EINVAL);
            }
            c.groups = (0..a[0])
                .map(|i| read_val::<u32>(m, a[1] + i * 4))
                .collect::<R<_>>()?;
            ok(0)
        }
        115 => {
            if (a[0] as i32) < 0 {
                return Err(EINVAL);
            }
            let c = p.cred.lock().unwrap();
            let n = c.groups.len() as u64;
            if a[0] != 0 {
                if a[0] < n {
                    return Err(EINVAL);
                }
                for (i, g) in c.groups.iter().enumerate() {
                    write_val(m, a[1] + i as u64 * 4, g)?;
                }
            }
            ok(n)
        }
        122 | 123 => ok(p.cred.lock().unwrap().set_fs(nr == 123, a[0] as u32)),
        109 => {
            // setpgid(pid, pgid): self or a child, not a session leader.
            let pid = if a[0] == 0 { p.pid } else { a[0] as u32 };
            let pgid = if a[1] == 0 { pid } else { a[1] as u32 };
            if (a[1] as i32) < 0 {
                return Err(EINVAL);
            }
            let t = crate::proctab::get(pid).ok_or(ESRCH)?;
            let (_, my_sid) = crate::proctab::my_ids(p);
            if pid != p.pid && t.ppid != p.pid {
                return Err(ESRCH);
            }
            if pid != p.pid && t.state & crate::proctab::EXECED != 0 {
                return Err(EACCES);
            }
            if t.sid == pid || t.sid != my_sid {
                return Err(EPERM);
            }
            if pgid != pid
                && !crate::proctab::list()
                    .iter()
                    .any(|i| i.pgid == pgid && i.sid == my_sid)
            {
                return Err(EPERM);
            }
            crate::proctab::set_pgid(pid, pgid);
            ok(0)
        }
        111 => ok(crate::proctab::my_ids(p).0), // getpgrp
        112 => {
            // setsid: EPERM for a group leader
            if crate::proctab::my_ids(p).0 == p.pid {
                return Err(EPERM);
            }
            crate::proctab::set_sid(p);
            ok(p.pid)
        }
        121 | 124 => {
            // getpgid / getsid
            let i = if a[0] == 0 || a[0] as u32 == p.pid {
                crate::proctab::my_ids(p)
            } else {
                crate::proctab::get(a[0] as u32)
                    .map(|i| (i.pgid, i.sid))
                    .ok_or(ESRCH)?
            };
            ok(if nr == 121 { i.0 } else { i.1 })
        }
        118 | 120 => {
            let c = p.cred.lock().unwrap();
            let ids = if nr == 118 { c.uid } else { c.gid };
            for (&at, v) in a[..3].iter().zip(ids) {
                write_val(m, at, &v)?;
            }
            ok(0)
        }
        131 => {
            crate::signal::sigaltstack(p, a[0], a[1], ctx.regs.rsp)?;
            ok(0)
        }
        // personality: kept and handed on. shortcut: only STICKY_TIMEOUTS changes anything
        135 => {
            let new = a[0] as u32;
            let old = &p.attrs.persona;
            ok(if new == !0 {
                old.load(SeqCst)
            } else {
                old.swap(new, SeqCst)
            })
        }
        137 | 138 => {
            const TMPFS: i64 = 0x0102_1994;
            let of_path = |path: &[u8]| match path {
                _ if path.starts_with(b"/proc") => 0x9fa0,
                _ if path.starts_with(b"/sys/fs/cgroup") => 0x6367_7270,
                _ if path.starts_with(b"/sys") => 0x6265_6572,
                _ => TMPFS, // in /dev
            };
            let of_node = |n: &engine_vfs::Node, at: &[Vec<u8>]| {
                let (tmpfs, size, free) = p.vfs.ov.space(n);
                let dev = at.first().is_some_and(|c| c == b"dev");
                (if tmpfs || dev { TMPFS } else { 0x794c_7630 }, size, free)
            };
            let virt = |path: &[u8]| (of_path(path), 0, 0);
            let (ty, size, free) = if nr == 137 {
                match p.lookup(AT_FDCWD, &p.path_arg(a[0])?, true)? {
                    Target::Ov { node, comps } => of_node(&node, &comps),
                    Target::OvMissing { .. } => return Err(ENOENT),
                    Target::Virt { path, .. } => virt(&path),
                }
            } else {
                let f = p.fd(a[0])?;
                match &f.kind {
                    FileKind::Host { node, comps, .. }
                    | FileKind::Empty { node, comps }
                    | FileKind::Dir {
                        node: Some(node),
                        comps,
                        ..
                    } => of_node(node, comps),
                    // SOCKFS_MAGIC
                    FileKind::Unix(_) | FileKind::Socket(_) | FileKind::Netlink(_) => {
                        (0x534F_434B, 0, 0)
                    }
                    _ => virt(&p.file_path(&f)),
                }
            };
            let blocks = |b: u64| (b / 4096) as i64;
            let mut s = [0i64; 15];
            (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[8], s[9]) = (
                ty,
                4096,
                blocks(size),
                blocks(free),
                blocks(free),
                1 << 20,
                1 << 19,
                255,
                4096,
            );
            write_val(m, a[1], &s)?;
            ok(0)
        }
        140..=148 | 203 | 204 | 251 | 252 | 314 | 315 => ok(crate::sched::call(p, nr, a)?),
        272 => {
            use crate::fork::*;
            const ALONE: u64 = CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
            const APART: u64 = CLONE_FS | 0x400 | 0x40000; // FILES, SYSVSEM
            if a[0] & !(ALONE | APART | NAMESPACES) != 0 {
                return Err(EINVAL);
            }
            let threads = p.threads.load(SeqCst) > 1;
            if a[0] & ALONE != 0 && threads {
                return Err(EINVAL);
            }
            // shortcut: a thread cannot leave the file table or directory of the others
            if a[0] & NAMESPACES != 0 || a[0] & APART != 0 && threads {
                return Err(EPERM);
            }
            ok(0)
        }
        157 => match a[0] {
            // PR_SET_NAME names the calling thread; the process comm (ps, pidof,
            // /proc/<pid>/comm) is the main thread's (B-G18).
            15 => {
                let name: Vec<u8> = cstr(m, a[1], 16)?.into_iter().take(15).collect();
                p.set_comm(crate::current_tid(), &name);
                ok(0)
            }
            16 => {
                let mut c = p.comm_of(crate::current_tid());
                c.resize(16, 0);
                write(m, a[1], &c)?;
                ok(0)
            }
            1 => {
                if a[1] > 64 {
                    return Err(EINVAL);
                }
                let old = p.pdeathsig.swap(a[1] as u32, Ordering::SeqCst);
                if old == 0 && a[1] != 0 {
                    watch_parent_death(p);
                }
                ok(0)
            }
            2 => {
                write_val(m, a[1], &(p.pdeathsig.load(Ordering::SeqCst) as i32))?;
                ok(0)
            }
            4 if a[1] <= 1 => {
                p.attrs.dumpable.store(a[1] == 1, Ordering::SeqCst);
                ok(0)
            }
            35 if a[3..5] == [0; 2] => Err(EPERM), // SET_MM takes CAP_SYS_RESOURCE
            36 => {
                crate::proctab::set_state(crate::proctab::SUBREAPER, a[1] != 0);
                ok(0)
            }
            37 => {
                let on = crate::proctab::get(p.pid)
                    .is_some_and(|i| i.state & crate::proctab::SUBREAPER != 0);
                write_val(m, a[1], &(on as i32))?;
                ok(0)
            }
            3 => ok(p.attrs.dumpable.load(Ordering::SeqCst)),
            7 => ok((p.cred.lock().unwrap().caps.sec & SEC_KEEP_CAPS != 0) as u64),
            8 if a[1] <= 1 => {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.sec & SEC_KEEP_CAPS << 1 != 0 {
                    return Err(EPERM); // locked
                }
                k.sec = k.sec & !SEC_KEEP_CAPS | (a[1] as u32 * SEC_KEEP_CAPS);
                ok(0)
            }
            23 if a[1] <= CAP_LAST => ok((p.cred.lock().unwrap().caps.bnd >> a[1]) & 1),
            24 if a[1] <= CAP_LAST => {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.eff & CAP_SETPCAP == 0 {
                    return Err(EPERM);
                }
                k.bnd &= !(1 << a[1]);
                ok(0)
            }
            38 if a[1] == 1 && a[2..5] == [0; 3] => {
                p.cred.lock().unwrap().caps.nnp = true; // one-way, kept over fork/exec
                crate::proctab::update(p);
                ok(0)
            }
            39 if a[1..5] == [0; 4] => ok(p.cred.lock().unwrap().caps.nnp as u64),
            21 => ok(crate::seccomp::mode() as u64),
            22 => match a[1] {
                1 => seccomp_strict(p),
                2 => seccomp_filter(p, 0, a[2]),
                _ => Err(EINVAL),
            },
            // GET/SET_SECUREBITS: bits are followed by their locks, which stay
            27 => ok(p.cred.lock().unwrap().caps.sec as u64),
            28 => {
                const LOCKS: u32 = 0xaa;
                let k = &mut p.cred.lock().unwrap().caps;
                let new = a[1] as u32;
                if k.eff & CAP_SETPCAP == 0
                    || a[1] > 0xff
                    || (k.sec & LOCKS) >> 1 & (k.sec ^ new) != 0
                    || k.sec & LOCKS & !new != 0
                {
                    return Err(EPERM);
                }
                k.sec = new;
                ok(0)
            }
            // SET, GET_TIMERSLACK (ns; 0 = the default). shortcut: kept, not used, and per
            // process
            29 => {
                let [now, default] = &p.attrs.slack;
                let v = if a[1] == 0 {
                    default.load(SeqCst)
                } else {
                    a[1]
                };
                now.store(v, SeqCst);
                ok(0)
            }
            30 => ok(p.attrs.slack[0].load(SeqCst)),
            // GET, SET_TSC: rdtsc always works (only the kernel can forbid it: CR4.TSD)
            25 => {
                write_val(m, a[1], &1u32)?;
                ok(0)
            }
            26 if a[1] == 1 => ok(0),
            // MCE_KILL to the default, MCE_KILL_GET, SET and GET_THP_DISABLE
            33 if a[1..5] == [0; 4] => ok(0),
            34 if a[1..5] == [0; 4] => ok(2),
            41 if a[2..5] == [0; 3] => {
                p.attrs.no_thp.store(a[1] != 0, SeqCst);
                ok(0)
            }
            42 if a[1..5] == [0; 4] => ok(p.attrs.no_thp.load(SeqCst) as u64),
            // PR_CAP_AMBIENT: IS_SET, RAISE, LOWER, CLEAR_ALL
            47 => {
                let k = &mut p.cred.lock().unwrap().caps;
                let one = 1u64.checked_shl(a[2] as u32).unwrap_or(0);
                match a[1] {
                    1..=3 if a[2] > CAP_LAST || a[3] != 0 || a[4] != 0 => return Err(EINVAL),
                    4 if a[2..5] != [0; 3] => return Err(EINVAL),
                    1 => return ok((k.amb & one != 0) as u64),
                    2 if k.perm & k.inh & one == 0 || k.sec & SEC_NO_AMBIENT_RAISE != 0 => {
                        return Err(EPERM);
                    }
                    2 => k.amb |= one,
                    3 => k.amb &= !one,
                    4 => k.amb = 0,
                    _ => return Err(EINVAL),
                }
                ok(0)
            }
            _ => Err(EINVAL),
        },
        158 => match a[0] {
            // not in the lower half: no address of a program
            ARCH_SET_FS | ARCH_SET_GS if a[1] >= (1 << 47) - 4096 => Err(EPERM),
            ARCH_SET_FS => {
                ctx.regs.fs_base = a[1];
                ok(0)
            }
            ARCH_SET_GS => {
                ctx.regs.gs_base = a[1];
                ok(0)
            }
            ARCH_GET_FS => {
                write_val(m, a[1], &ctx.regs.fs_base)?;
                ok(0)
            }
            ARCH_GET_GS => {
                write_val(m, a[1], &ctx.regs.gs_base)?;
                ok(0)
            }
            0x1011 => ok(1),       // ARCH_GET_CPUID: cpuid works
            0x1012 => Err(ENODEV), // ARCH_SET_CPUID: and cannot be made to fault
            _ => Err(EINVAL),
        },
        191..=193 => {
            let name = crate::xattr::name(m, a[1])?;
            let node = xattr_node(p, nr - 191, a[0])?.1;
            crate::xattr::known(&name)?;
            if name.starts_with(b"system.") && node.inode.is_symlink() {
                return Err(EOPNOTSUPP);
            }
            if name.starts_with(b"user.") {
                p.may(&node.inode, crate::perm::MAY_READ)?;
            }
            let v = node
                .inode
                .xattrs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
                .ok_or(ENODATA)?;
            if a[3] != 0 {
                if (v.len() as u64) > a[3] {
                    return Err(ERANGE);
                }
                write(m, a[2], &v)?;
            }
            ok(v.len())
        }
        194..=196 => {
            let node = xattr_node(p, nr - 194, a[0])?.1;
            let list: Vec<u8> = node
                .inode
                .xattrs
                .iter()
                .flat_map(|(k, _)| k.iter().copied().chain([0]))
                .collect();
            if a[2] != 0 {
                if (list.len() as u64) > a[2] {
                    return Err(ERANGE);
                }
                write(m, a[1], &list)?;
            }
            ok(list.len())
        }
        // mbind(addr, len, mode, nodes, max, flags), set_mempolicy(mode, nodes, max),
        // get_mempolicy(*mode, nodes, max, addr, flags)
        237..=239 => memory::mempolicy(p, nr, a),
        310 | 311 => crate::procself::vm_rw(p, a, nr == 311),
        188..=190 | 197..=199 => crate::xattr::change(p, nr, a),
        201 => {
            let t = now().as_secs();
            if a[0] != 0 {
                write_val(m, a[0], &t)?;
            }
            ok(t)
        }
        202 => futex(p, a),
        449 => futex_waitv(p, a),
        78 | 217 => p.getdents(a[0], a[1], a[2], nr == 78),
        218 => {
            crate::set_clear_tid(a[0]);
            ok(crate::current_tid())
        }
        228 => {
            write_val(m, a[1], &ts(clock_time(p, a[0] as u32)?))?;
            ok(0)
        }
        229 => {
            clock_time(p, a[0] as u32)?;
            if a[1] != 0 {
                write_val(
                    m,
                    a[1],
                    &Timespec {
                        tv_sec: 0,
                        tv_nsec: 1,
                    },
                )?;
            }
            ok(0)
        }
        230 => {
            match a[0] as i32 {
                // no sleeping on _RAW, _COARSE and the thread's CPU time
                3..=6 => return Err(EOPNOTSUPP),
                c if c > 11 || c == 10 => return Err(EINVAL),
                _ => {}
            }
            let d = read_ts(p, a[2])?;
            wake_alarm(p, a[0] as u32)?;
            let d = if a[1] & 1 != 0 {
                // TIMER_ABSTIME
                let base = if a[0] as u32 == CLOCK_REALTIME {
                    now()
                } else {
                    crate::timer::mono()
                };
                d.saturating_sub(base)
            } else {
                d
            };
            interruptible_sleep(p, d, if a[1] & 1 != 0 { 0 } else { a[3] })
        }
        257 => p.openat(a[0], a[1], a[2] as u32, a[3] as u32, 0),
        437 => p.openat2(a[0], a[1], a[2], a[3]),
        262 => {
            // NOFOLLOW, NO_AUTOMOUNT, EMPTY_PATH, the statx sync types
            if a[3] as u32 & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0 {
                return Err(EINVAL);
            }
            let s = p.stat_at(a[0], a[1], a[3] as u32)?;
            write_val(m, a[2], &s)?;
            ok(0)
        }
        332 => {
            // also the two sync types (not both); mask bit 31 is reserved
            let fl = a[2] as u32;
            if fl & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0
                || fl & 0x6000 == 0x6000
                || a[3] as u32 & 0x8000_0000 != 0
            {
                return Err(EINVAL);
            }
            let s = p.stat_at(a[0], a[1], fl)?;
            write_val(m, a[4], &stat_to_statx(&s))?;
            ok(0)
        }
        132 | 235 | 261 | 280 => {
            // utime (seconds), utimes / futimesat (timeval) or utimensat (timespec)
            let (d, pp, tv, fl) = match nr {
                132 | 235 => (AT_FDCWD as u64, a[0], a[1], 0),
                261 => (a[0], a[1], a[2], 0),
                _ => (a[0], a[1], a[2], a[3] as u32),
            };
            let times: Option<[Timespec; 2]> = match tv {
                0 => None,
                _ if nr == 280 => Some(read_val(m, tv)?),
                _ if nr == 132 => Some(read_val::<[i64; 2]>(m, tv)?.map(|s| Timespec {
                    tv_sec: s,
                    tv_nsec: 0,
                })),
                _ => {
                    let t: [Timeval; 2] = read_val(m, tv)?;
                    if t.iter().any(|t| !(0..1_000_000).contains(&t.tv_usec)) {
                        return Err(EINVAL);
                    }
                    Some(t.map(|t| Timespec {
                        tv_sec: t.tv_sec,
                        tv_nsec: t.tv_usec * 1000,
                    }))
                }
            };
            // both omitted: nothing is looked at, not even the name
            if nr == 280 && times.is_some_and(|t| t.iter().all(|t| t.tv_nsec == UTIME_OMIT)) {
                return ok(0);
            }
            // a null path means the file behind `d`
            if pp == 0 {
                if d as i32 == AT_FDCWD {
                    return Err(EFAULT);
                }
                if p.fd(d)?.is_path() {
                    return Err(EBADF);
                }
            }
            let t = p.ov_node(d, pp, fl & AT_SYMLINK_NOFOLLOW == 0, true)?;
            p.set_times(t, times)
        }
        273 if a[1] != 24 => Err(EINVAL),
        273 => {
            crate::signal::thread_sig().robust.store(a[0], SeqCst);
            ok(0)
        }
        // get_robust_list
        274 => {
            let sig = match a[0] as u32 {
                0 => crate::signal::thread_sig(),
                t => {
                    let own = p.gthreads.lock().unwrap().get(&t).map(|t| t.sig.clone());
                    // shortcut: of another process only whether we may ask
                    own.ok_or_else(|| match crate::proctab::get(t) {
                        Some(i) if !crate::procself::may_access(p, &i) => EPERM,
                        _ => ESRCH,
                    })?
                }
            };
            write_val(m, a[2], &24u64)?;
            write_val(m, a[1], &sig.robust.load(SeqCst))?;
            ok(0)
        }
        213 | 291 => {
            if nr == 291 && a[0] as u32 & !O_CLOEXEC != 0 || nr == 213 && a[0] as i32 <= 0 {
                return Err(EINVAL);
            }
            let f = OpenFile::new(FileKind::Epoll(Default::default()), O_RDWR);
            ok(p.fds
                .lock()
                .unwrap()
                .insert(f, nr == 291 && a[0] as u32 & O_CLOEXEC != 0)?)
        }
        233 => crate::events::ctl(p, a),
        232 | 281 | 441 => {
            let old = if nr == 232 {
                None
            } else {
                swap_mask(p, a[4], a[5])?
            };
            let r = (|| -> R<Flow> {
                let (evs, max) = (a[1], a[2] as i32);
                // the timeout and the count are checked before the fd, as Linux
                let timeout = if nr == 441 {
                    if a[3] == 0 {
                        None
                    } else {
                        Some(read_ts(p, a[3])?)
                    }
                } else {
                    (a[3] as i32 >= 0).then(|| Duration::from_millis(a[3] as i32 as u64))
                };
                if max <= 0 || max > i32::MAX / crate::events::event_size() as i32 {
                    return Err(EINVAL);
                }
                let ep = p.fd(a[0])?;
                let FileKind::Epoll(e) = &ep.kind else {
                    return Err(EINVAL);
                };
                let mut ready = Vec::new();
                wait_ready(p, timeout, |set| {
                    ready = e.collect(max as usize, set);
                    Ok(ready.len() as u64)
                })?;
                if !ready.is_empty() {
                    e.wake.set(); // the other threads that wait in it look for themselves
                }
                for (i, (ev, data)) in ready.iter().enumerate() {
                    let (lo, hi) = (*data as u32, (*data >> 32) as u32);
                    let at = evs + i as u64 * crate::events::event_size();
                    if engine_cpu::a64::active() {
                        write_val(m, at, &[*ev, 0, lo, hi])?;
                    } else {
                        write_val(m, at, &[*ev, lo, hi])?;
                    }
                }
                ok(ready.len())
            })();
            restore_mask(old, &r);
            r
        }
        284 | 290 => {
            let fl = if nr == 290 { a[1] as u32 } else { 0 };
            const EFD_SEMAPHORE: u32 = 1;
            if fl & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            let e = crate::eventfd::EventFd::new(a[0] as u32 as u64, fl & EFD_SEMAPHORE != 0)?;
            let f = OpenFile::new(FileKind::EventFd(e), O_RDWR | (fl & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
        }
        253 | 294 => {
            let fl = if nr == 294 { a[0] as u32 } else { 0 };
            if fl & !(O_NONBLOCK | O_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            let k = FileKind::Inotify(crate::inotify::Inotify::new());
            let f = OpenFile::new(k, O_RDONLY | (fl & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
        }
        254 => {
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
        255 => {
            let f = p.fd(a[0])?;
            let FileKind::Inotify(i) = &f.kind else {
                return Err(EINVAL);
            };
            i.rm(a[1] as i32)?;
            ok(0)
        }
        125 | 126 => {
            // capget/capset(hdr {version, pid}, data[n] {eff, perm, inh}).
            let n = match read_val::<u32>(m, a[0])? {
                0x1998_0330 => 1,
                0x2007_1026 | 0x2008_0522 => 2,
                _ => {
                    write_val(m, a[0], &0x2008_0522u32)?; // preferred version
                    // libcap probes with data == NULL: success after the write-back.
                    return if nr == 125 && a[1] == 0 {
                        ok(0)
                    } else {
                        Err(EINVAL)
                    };
                }
            };
            let pid = read_val::<i32>(m, a[0] + 4)?;
            if pid < 0 {
                return Err(EINVAL);
            }
            let me = pid == 0 || pid as u32 == p.pid;
            if !me && (nr == 126 || crate::proctab::get(pid as u32).is_none()) {
                return Err(if nr == 126 { EPERM } else { ESRCH });
            }
            if a[1] == 0 {
                return ok(0);
            }
            let mut c = p.cred.lock().unwrap();
            if nr == 125 {
                // shortcut: another pid reports our own sets, until caps live in the proctab.
                let k = c.caps;
                for i in 0..n {
                    let w = |v: u64| (v >> (32 * i)) as u32;
                    write_val(m, a[1] + 12 * i, &[w(k.eff), w(k.perm), w(k.inh)])?;
                }
                return ok(0);
            }
            let mut new = [0u64; 3];
            for i in 0..n {
                let d = read_val::<[u32; 3]>(m, a[1] + 12 * i)?;
                for (v, x) in new.iter_mut().zip(d) {
                    *v |= (x as u64) << (32 * i);
                }
            }
            let [eff, perm, inh] = new;
            let k = &mut c.caps;
            let setpcap = k.eff & CAP_SETPCAP != 0;
            if perm & !k.perm != 0
                || eff & !perm != 0
                || (!setpcap && inh & !(k.inh | k.perm) != 0)
                || inh & !(k.inh | k.bnd) != 0
            {
                return Err(EPERM);
            }
            (k.eff, k.perm, k.inh) = (eff, perm, inh);
            k.amb &= perm & inh;
            ok(0)
        }
        285 => crate::files::fallocate(p, a),
        451 => crate::files::cachestat(p, a),
        139 => crate::files::sysfs(p, a),
        136 => crate::files::ustat(p, a),
        153 => Err(EPERM), // vhangup: Docker grants no CAP_SYS_TTY_CONFIG
        302 => prlimit(p, a[0] as u32, a[1], a[2], a[3]),
        309 => {
            for (at, v) in [(a[0], crate::sched::cpu(p)), (a[1], 0)] {
                if at != 0 {
                    write_val(m, at, &v)?;
                }
            }
            ok(0)
        }
        // seccomp(op, flags, args): strict, filter, GET_ACTION_AVAIL, GET_NOTIF_SIZES
        317 => match a[0] {
            0 if a[1] != 0 || a[2] != 0 => Err(EINVAL),
            0 => seccomp_strict(p),
            1 => seccomp_filter(p, a[1], a[2]),
            2 if a[1] != 0 => Err(EINVAL),
            2 => crate::seccomp::action_avail(read_val::<u32>(m, a[2])?).map(|_| Flow::Ret(0)),
            3 if a[1] != 0 => Err(EINVAL),
            3 => {
                write(m, a[2], &[80, 0, 24, 0, 64, 0])?; // seccomp_notif / _resp / data sizes
                ok(0)
            }
            _ => Err(EINVAL),
        },
        // GRND_NONBLOCK 1, GRND_RANDOM 2, GRND_INSECURE 4
        318 if a[2] & !7 != 0 || a[2] & 6 == 6 => Err(EINVAL),
        318 => {
            let n = a[1].min(1 << 25) as usize;
            ok(fill(m, a[0], n, false, |b| {
                getrandom(b);
                Ok(b.len())
            })?)
        }
        436 => crate::files::close_range(p, a),
        // setns: only a namespace of the kind named can be refused for its rights
        308 => {
            let types = [
                (&b"time"[..], 0x80),
                (b"mnt", 0x2_0000),
                (b"cgroup", 0x200_0000),
                (b"uts", 0x400_0000),
                (b"ipc", 0x800_0000),
                (b"user", 0x1000_0000),
                (b"pid", 0x2000_0000),
                (b"net", 0x4000_0000),
            ];
            let want = a[1] as u32;
            let fits = match &p.fd(a[0])?.kind {
                FileKind::PidFd(_) => want != 0 && want & !0x7e02_0080 == 0,
                // an opened /proc/PID/ns/NAME has the path "NAME:[inode]"; nobody may enter
                // the user namespace that they are in
                FileKind::Mem { path, .. } => types.iter().any(|(n, ty)| {
                    let rest = path.strip_prefix(*n);
                    rest.is_some_and(|r| r.starts_with(b":["))
                        && *n != b"user"
                        && [0, *ty].contains(&want)
                }),
                _ => false,
            };
            Err(if fits { EPERM } else { EINVAL })
        }
        // clock_settime: the clock and the time before the right to set it
        227 => {
            let id = a[0] as i32;
            if id > 0 {
                return Err(EINVAL);
            }
            let t: Timespec = read_val(m, a[1])?;
            let fits = (0..1_000_000_000).contains(&t.tv_nsec) && SETTABLE.contains(&t.tv_sec);
            Err(if fits || id < 0 { EPERM } else { EINVAL })
        }
        // What takes a capability that Docker does not grant: syslog, acct, swapon/off, reboot,
        // set{host,domain}name, iopl, ioperm, modules, quotactl, kexec, perf,
        // fanotify, bpf, userfaultfd, mounts, pivot_root (callers such as unshare(1)
        // expect EPERM). Keys and io_uring: see `seccomp::profile`.
        103
        | 155
        | 163
        | 165..=173
        | 175
        | 176
        | 179
        | 246
        | 298
        | 300
        | 301
        | 313
        | 320
        | 321
        | 323
        | 428..=433
        | 442
        | 443 => Err(EPERM),
        _ => {
            // libc does without rseq
            if p.strace || nr != 334 && std::env::var_os("WINLINUX_WARN").is_some() {
                eprintln!(
                    "winlinux: unimplemented syscall {} ({nr})",
                    engine_abi::sysno::name(nr).unwrap_or("?")
                );
            }
            Err(ENOSYS)
        }
    }
}

/// clone(CLONE_THREAD|CLONE_VM|...): new guest thread sharing everything.
fn clone_thread(p: &Arc<Process>, ctx: &ThreadCtx, a: [u64; 6]) -> R<u32> {
    use crate::fork::*;
    const CLONE_CHILD_CLEARTID: u64 = 0x200000;
    let (flags, newsp, ptid, ctid, tls) = (a[0], a[1], a[2], a[3], a[4]);
    check_flags(p, flags, tls)?;
    crate::rlimit::check_nproc(p)?;
    let tid = crate::proctab::new_tid();
    let mut c = ThreadCtx::new();
    c.regs = ctx.regs.clone();
    c.regs.rax = 0;
    c.regs.r11 = c.regs.rflags; // what `syscall` returns in r11 (and enables the fast resume)
    if newsp != 0 {
        c.regs.rsp = newsp;
    }
    if flags & CLONE_SETTLS != 0 {
        c.regs.fs_base = tls;
    }
    c.xsave.copy_from_slice(&ctx.xsave);
    c.a64 = ctx.a64.as_ref().map(|a| {
        let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
        engine_cpu::a64::State::new(a.regs.for_child(newsp, tls))
    });
    if flags & CLONE_PARENT_SETTID != 0 {
        write_val(&p.mem, ptid, &tid)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        write_val(&p.mem, ctid, &tid)?;
    }
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 {
        ctid
    } else {
        0
    };
    p.spawn_thread(c, tid, clear, crate::ptrace::child_of(flags))?;
    // shortcut: looks every millisecond, as fork's CLONE_VFORK
    while flags & CLONE_VFORK != 0 && p.gthreads.lock().unwrap().contains_key(&tid) && !p.zapped() {
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(tid)
}

/// clone3(uargs, size): decode `struct clone_args` and map it onto clone.
fn clone3(p: &Arc<Process>, ctx: &ThreadCtx, a: [u64; 6]) -> R<Flow> {
    use crate::fork::CLONE_PIDFD;
    const VER0: usize = 64; // CLONE_ARGS_SIZE_VER0
    const KNOWN: usize = 88; // VER2: + set_tid, set_tid_size, cgroup
    let size = a[1] as usize;
    if size < VER0 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let mut raw = vec![0u8; size];
    raw.copy_from_slice(slice(&p.mem, a[0], size)?);
    if raw[KNOWN.min(size)..].iter().any(|&b| b != 0) {
        return Err(E2BIG); // unknown newer fields must be zero
    }
    raw.resize(KNOWN, 0);
    let f = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    let (flags, pidfd, ctid, ptid, exit_sig, stack, stack_size, tls) =
        (f(0), f(1), f(2), f(3), f(4), f(5), f(6), f(7));
    // shortcut: set_tid and CLONE_INTO_CGROUP (1<<33) are EINVAL, until a workload needs
    // them (glibc and musl use none).
    if flags >> 33 != 0 || f(8) != 0 || f(9) != 0 || f(10) != 0 {
        return Err(EINVAL);
    }
    // exit_signal is a separate field here; it must be a signal and absent for threads.
    if flags & 0xff != 0 || exit_sig > 64 {
        return Err(EINVAL);
    }
    if (stack == 0) != (stack_size == 0)
        || exit_sig != 0 && flags & (crate::fork::CLONE_THREAD | crate::fork::CLONE_PARENT) != 0
        || flags & crate::fork::CLONE_CLEAR_SIGHAND != 0 && flags & crate::fork::CLONE_SIGHAND != 0
    {
        return Err(EINVAL);
    }
    crate::fork::check_flags(p, flags, tls)?;
    let newsp = stack.wrapping_add(stack_size);
    if flags & crate::fork::CLONE_THREAD != 0 {
        if flags & CLONE_PIDFD != 0 {
            return Err(EINVAL);
        }
        return ok(clone_thread(p, ctx, [flags, newsp, ptid, ctid, tls, 0])?);
    }
    ok(crate::fork::fork(
        p,
        ctx,
        flags | exit_sig,
        newsp,
        ptid,
        ctid,
        tls,
        pidfd,
    )?)
}

/// The thread `tid` ends: marks the futexes of its robust list `head` that it still holds
/// with FUTEX_OWNER_DIED and wakes a waiter of each (Linux: exit_robust_list).
/// shortcut: not after SIGKILL from outside (TerminateProcess) and not on exec.
pub fn robust_exit(p: &Process, tid: u32, head: u64) {
    use crate::futex::{Cross, FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};
    let Ok([first, offset, pending]) = read_val::<[u64; 3]>(&p.mem, head) else {
        return;
    };
    // bit 0 of an entry: a PI futex
    let died = |entry: u64, pending: bool| -> R<()> {
        let addr = (entry & !1).wrapping_add(offset);
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        slice_mut(&p.mem, addr, 4)?;
        // SAFETY: aligned and mapped writable (checked above), accessed atomically.
        let word = unsafe { std::sync::atomic::AtomicU32::from_ptr(addr as *mut u32) };
        let mut v = word.load(SeqCst);
        while v & FUTEX_TID_MASK == tid {
            let new = v & FUTEX_WAITERS | FUTEX_OWNER_DIED;
            match word.compare_exchange(v, new, SeqCst, SeqCst) {
                Ok(_) if v & FUTEX_WAITERS != 0 => {
                    p.futex.owner_died(addr);
                    if entry & 1 != 0 {
                        Cross::wake_pi(cross(p, addr));
                    } else {
                        futex_wake(p, addr); // and in other processes
                    }
                    return Ok(());
                }
                Ok(_) => return Ok(()),
                Err(now) => v = now,
            }
        }
        // it had released the lock but not woken anybody yet
        if pending && entry & 1 == 0 && v == 0 {
            p.futex.owner_died(addr);
            futex_wake(p, addr);
        }
        Ok(())
    };
    let mut e = first;
    for _ in 0..2048 {
        if e & !1 == head {
            break;
        }
        let next = read_val::<u64>(&p.mem, e & !1);
        if e & !1 != pending & !1 && died(e, false).is_err() {
            return;
        }
        let Ok(n) = next else { return };
        e = n;
    }
    if pending != 0 {
        let _ = died(pending, true);
    }
}

/// The word at `addr` as other processes see it, if it is in shared memory.
fn cross(p: &Process, addr: u64) -> Option<crate::futex::Cross> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let (o, offset) = p.mem.shared_at(addr)?;
    let mut h = DefaultHasher::new(); // the same in every process
    (o.ino, o.id, offset).hash(&mut h);
    Some(crate::futex::Cross {
        table: crate::futex_shared::table(&p.hostname),
        // the table's other users have keys without the top bit
        key: 1 << 63 | h.finish() >> 2,
        outside: o.ino != 0,
    })
}

/// FUTEX_WAKE for one waiter of `addr`.
pub fn futex_wake(p: &Process, addr: u64) {
    let _ = futex(p, [addr, 1, 1, 0, 0, 0]);
}

fn futex(p: &Process, a: [u64; 6]) -> R<Flow> {
    use crate::futex::Cross;
    use std::sync::atomic::AtomicU32;
    let (addr, op, val) = (a[0], a[1] as u32, a[2] as u32);
    let private = op & 128 != 0;
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    // Waits read the word, the PI calls write it; a private wake only takes its address.
    match op & 0x7f {
        0 | 4 | 9 | 11 | 12 => slice(&p.mem, addr, 4).map(drop)?,
        1 | 3 | 5 | 10 if !private => slice(&p.mem, addr, 4).map(drop)?,
        6 | 7 | 8 | 13 => slice_mut(&p.mem, addr, 4).map(drop)?,
        _ => {}
    }
    let queue = |addr: u64| crate::futex::key(addr, private);
    // SAFETY: the 4-byte aligned word is mapped for what the call does with it (checked
    // above; not used by a private wake); guest threads access it atomically as well.
    let word = unsafe { AtomicU32::from_ptr(addr as *mut u32) };
    let realtime = op & 256 != 0;
    // Absolute timeout at a[3] on CLOCK_REALTIME or CLOCK_MONOTONIC.
    let abs_deadline = |realtime: bool| -> R<Option<std::time::Instant>> {
        if a[3] == 0 {
            return Ok(None);
        }
        let t = read_ts(p, a[3])?;
        let now = if realtime {
            now()
        } else {
            crate::timer::mono()
        };
        Ok(Some(std::time::Instant::now() + t.saturating_sub(now)))
    };
    // Shared mapping without FUTEX_PRIVATE_FLAG: waiters and wakers in other processes.
    let shared = |addr: u64| cross(p, addr).filter(|_| !private);
    // Second futex word at a[4] (requeue, wake_op, requeue_pi), checked writable.
    let word2 = || -> R<&AtomicU32> {
        if a[4] & 3 != 0 {
            return Err(EINVAL);
        }
        slice_mut(&p.mem, a[4], 4)?;
        // SAFETY: aligned and mapped writable (checked above), accessed atomically.
        Ok(unsafe { AtomicU32::from_ptr(a[4] as *mut u32) })
    };
    // PI owner check: a private futex's owner tid must be one of our threads. A shared one's
    // may be anywhere, and of another process only the main thread can be looked up.
    let alive = |t: u32| p.gthreads.lock().unwrap().contains_key(&t);
    let alive_shared = |t: u32| {
        alive(t)
            || !t.is_multiple_of(4) // shortcut: another process's thread is taken as alive
            || crate::proctab::get(t).is_some_and(|i| !i.zombie())
    };
    let owner_alive = |cross: Option<Cross>| -> &dyn Fn(u32) -> bool {
        if cross.is_none() {
            &alive
        } else {
            &alive_shared
        }
    };
    match op & 0x7f {
        0 | 9 => {
            let bitset = if op & 0x7f == 9 { a[5] as u32 } else { !0 };
            let deadline = if op & 0x7f == 0 && a[3] != 0 {
                crate::signal::deadline(Some(read_ts(p, a[3])?)) // FUTEX_WAIT: relative
            } else {
                abs_deadline(realtime)?
            };
            p.futex.wait(
                queue(addr),
                word,
                val,
                deadline,
                bitset,
                &|| p.signal_pending(),
                shared(addr),
            )?;
            ok(0)
        }
        1 | 10 => {
            let bitset = if op & 0x7f == 10 { a[5] as u32 } else { !0 };
            if bitset == 0 {
                return Err(EINVAL);
            }
            let n = p.futex.wake(queue(addr), val, bitset)?;
            ok(Cross::wake_more(shared(addr), n, val.max(1), bitset))
        }
        3 | 4 => {
            word2()?;
            let cmp = (op & 0x7f == 4).then_some((word, a[5] as u32));
            let n2 = a[3] as u32;
            if val > i32::MAX as u32 || n2 > i32::MAX as u32 {
                return Err(EINVAL);
            }
            let n = (p.futex).requeue(queue(addr), cmp, val, queue(a[4]), n2)?;
            ok(Cross::requeue_more(shared(addr), shared(a[4]), n, val, n2))
        }
        5 => {
            let n2 = a[3] as u32;
            let (q, q2) = (queue(addr), queue(a[4]));
            let (n, more) = (p.futex).wake_op(q, val, q2, word2()?, n2, a[5] as u32)?;
            let n = Cross::wake_more(shared(addr), n, val.max(1), !0);
            let more = more.map(|m| Cross::wake_more(shared(a[4]), m, n2.max(1), !0));
            ok(n + more.unwrap_or(0))
        }
        // LOCK_PI (absolute CLOCK_REALTIME timeout), TRYLOCK_PI, LOCK_PI2 (clock per flag)
        6 | 8 | 13 => {
            let deadline = abs_deadline(op & 0x7f == 6 || realtime)?;
            let cross = shared(addr);
            p.futex.lock_pi(
                queue(addr),
                word,
                deadline,
                op & 0x7f == 8,
                owner_alive(cross),
                &|| p.zapped(),
                cross,
            )?;
            ok(0)
        }
        7 => {
            p.futex.unlock_pi(queue(addr), word)?;
            Cross::wake_pi(shared(addr));
            ok(0)
        }
        // FUTEX_WAIT_REQUEUE_PI: wait on the condvar word, then take the PI mutex.
        11 => {
            if a[4] == addr {
                return Err(EINVAL);
            }
            let w2 = word2()?;
            let deadline = abs_deadline(realtime)?;
            let cross = shared(a[4]);
            let intr = || p.signal_pending();
            p.futex
                .wait(queue(addr), word, val, deadline, !0, &intr, shared(addr))?;
            p.futex.lock_pi(
                queue(a[4]),
                w2,
                deadline,
                false,
                owner_alive(cross),
                &|| p.zapped(),
                cross,
            )?;
            ok(0)
        }
        // FUTEX_CMP_REQUEUE_PI: wake 1 + nr_requeue waiters; each then contends for
        // the PI mutex in its WAIT_REQUEUE_PI (same outcome as requeueing them onto it).
        12 => {
            if val != 1 || a[4] == addr {
                return Err(EINVAL);
            }
            word2()?;
            let n = 1u32.saturating_add(a[3] as u32);
            let cmp = Some((word, a[5] as u32));
            let woke = p.futex.requeue(queue(addr), cmp, n, queue(a[4]), 0)?;
            ok(Cross::wake_more(shared(addr), woke, n, !0))
        }
        _ => Err(ENOSYS),
    }
}

/// futex_waitv(waiters, how many, 0, absolute timeout, its clock).
fn futex_waitv(p: &Process, a: [u64; 6]) -> R<Flow> {
    use std::sync::atomic::AtomicU32;
    const SIZE_U32: u32 = 2;
    const PRIVATE: u32 = 128;
    let (list, n) = (a[0], a[1] as u32 as u64);
    if a[2] as u32 != 0 || list == 0 || !(1..=128).contains(&n) {
        return Err(EINVAL);
    }
    let deadline = match a[4] as u32 {
        _ if a[3] == 0 => None,
        clock @ 0..=1 => {
            let t = read_ts(p, a[3])?;
            let now = if clock == 0 {
                now()
            } else {
                crate::timer::mono()
            };
            Some(std::time::Instant::now() + t.saturating_sub(now))
        }
        _ => return Err(EINVAL),
    };
    let mut wants = Vec::with_capacity(n as usize);
    for i in 0..n {
        let at = list.checked_add(i * 24).ok_or(EFAULT)?;
        // value, address, flags with the reserved word above them
        let [val, addr, flags] = read_val::<[u64; 3]>(&p.mem, at)?;
        if flags & !u64::from(SIZE_U32 | PRIVATE) != 0 || flags as u32 & SIZE_U32 == 0 {
            return Err(EINVAL);
        }
        wants.push((addr, val as u32, flags as u32 & PRIVATE != 0));
    }
    let want = |&(addr, val, private): &(u64, u32, bool)| {
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        slice(&p.mem, addr, 4)?;
        Ok(crate::futex::Want {
            key: crate::futex::key(addr, private),
            // SAFETY: aligned and mapped (checked above), accessed atomically.
            word: unsafe { AtomicU32::from_ptr(addr as *mut u32) },
            val,
            cross: cross(p, addr).filter(|_| !private),
        })
    };
    let wants = wants.iter().map(want).collect::<R<Vec<_>>>()?;
    let i = (p.futex).wait_any(&wants, deadline, &|| p.signal_pending())?;
    ok(i as u64)
}

/// Not a Linux errno: the file was replaced while it was opened (`openat`).
const REPLACED: i32 = -1225;

pub(crate) fn truncate(p: &Process, f: &OpenFile, len: u64) -> R<Flow> {
    resize(p, f, len, true)
}

/// `truncate`; `holes`: what is added to the file need not have space.
pub(crate) fn resize(p: &Process, f: &OpenFile, len: u64, holes: bool) -> R<Flow> {
    if (len as i64) < 0 {
        return Err(EINVAL);
    }
    if f.is_path() {
        return Err(EBADF);
    }
    match &f.kind {
        FileKind::Host {
            file,
            node,
            comps,
            quota,
        } if f.writable() => {
            // ext4's largest file
            if len > 1 << 44 {
                return Err(EFBIG);
            }
            if let Some(s) = &f.seals {
                let (s, size) = (s.get(), f.size());
                if len < size && s & crate::memfd::SEAL_SHRINK != 0
                    || len > size && s & crate::memfd::SEAL_GROW != 0
                {
                    return Err(EPERM);
                }
            }
            crate::rlimit::check_fsize(len)?;
            if let Some(q) = quota {
                q.resize(f.size(), len)?;
            }
            crate::files::drop_privs(p, comps, node)?;
            if !file.resize(len)? {
                let body = file;
                let file = body.file()?;
                // if it cannot be sparse, it gets the space
                let _ = memory::change_mapped(p, file, || body.resizing(len, holes));
                memory::set_len(p, file, len)?;
                // also when the size stays
                let _ = file.set_modified(std::time::SystemTime::now());
            }
            crate::inotify::event_at(crate::inotify::IN_MODIFY, comps, node.st_ino(), false);
            ok(0)
        }
        _ => Err(EINVAL),
    }
}

/// Node for the xattr calls: variant 0 = path (follow), 1 = lpath, 2 = fd.
pub(crate) fn xattr_node(
    p: &Process,
    variant: u64,
    arg: u64,
) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
    if variant == 2 {
        if p.fd(arg)?.is_path() {
            return Err(EBADF);
        }
        return p.fd_node(arg).map_err(|e| match e {
            EPERM => ENODATA,
            e => e,
        });
    }
    let path = p.path_arg(arg)?;
    match p.lookup(AT_FDCWD, &path, variant == 0)? {
        Target::Ov { comps, node } => Ok((comps, node)),
        Target::OvMissing { .. } => Err(ENOENT),
        // the magic link of an O_PATH descriptor, or of any file
        Target::Virt {
            node: VNode::FdLink(fd, _),
            ..
        } if variant == 0 => p.file_node(&*p.link_file(fd)?).map_err(|_| EOPNOTSUPP),
        Target::Virt { .. } => Err(EOPNOTSUPP),
    }
}

/// PR_SET_PDEATHSIG: a thread waits for the parent process to exit, then sends
/// the signal to ourselves through our own mailbox (same path as kill()).
/// shortcut: Linux fires when the parent *thread* that forked us exits; we
/// watch the whole parent process (they differ only for multi-threaded parents).
fn watch_parent_death(p: &Arc<Process>) {
    use engine_vfs::peer;
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    let Some(parent) = crate::proctab::get(crate::proctab::ppid(p)) else {
        return;
    };
    let Some(h) = peer::open(parent.winpid, peer::WAIT) else {
        return; // already gone: Linux does not signal retroactively
    };
    let weak = Arc::downgrade(p);
    std::thread::spawn(move || {
        let h = h; // all of it, not the bare handle
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(h.0, INFINITE) };
        if let Some(p) = weak.upgrade() {
            let sig = p.pdeathsig.load(Ordering::SeqCst);
            if sig != 0 {
                let _ = crate::sigbox::send(&p, p.pid, sig);
            }
        }
    });
}

/// ppoll/pselect6/epoll_pwait: installs the caller's temporary signal mask
/// (`ptr` = guest sigset, 0 = none) for the duration of the wait.
pub(crate) fn swap_mask(p: &Process, ptr: u64, size: u64) -> R<Option<u64>> {
    if ptr == 0 {
        return Ok(None);
    }
    if size != 8 {
        return Err(EINVAL);
    }
    let tmp: u64 = read_val(&p.mem, ptr)?;
    let old = crate::signal::mask();
    crate::signal::set_mask(tmp);
    Ok(Some(old))
}

/// Files of the kernel that keep no owner and no mode here.
fn no_owner(f: &OpenFile) -> bool {
    use FileKind::*;
    // an open FIFO has those of its name
    f.fifo.get().is_none() && matches!(f.kind, Pipe(_) | Stdio(_) | Dev(_) | Pty(_))
}

/// Undoes `swap_mask`. On EINTR the temporary mask stays in force until the
/// handler runs, whose frame then restores the old one (like rt_sigsuspend).
pub(crate) fn restore_mask(old: Option<u64>, r: &R<Flow>) {
    if let Some(old) = old {
        if matches!(r, Err(e) if *e == EINTR) {
            crate::signal::set_suspend_restore(Some(old));
        } else {
            crate::signal::set_mask(old);
        }
    }
}

/// SECCOMP_SET_MODE_FILTER (seccomp(2) and PR_SET_SECCOMP): needs no_new_privs or
/// CAP_SYS_ADMIN; `uprog` is a struct sock_fprog.
fn seccomp_filter(p: &Process, flags: u64, uprog: u64) -> R<Flow> {
    // TSYNC, LOG, SPEC_ALLOW, TSYNC_ESRCH; NEW_LISTENER (8) is not supported
    if flags & !(1 | 2 | 4 | 16) != 0 {
        return Err(EINVAL);
    }
    let m = &p.mem;
    let len = read_val::<u16>(m, uprog)? as usize;
    let ptr = read_val::<u64>(m, uprog + 8)?;
    if len == 0 || len > 4096 {
        return Err(EINVAL);
    }
    let caps = p.cred.lock().unwrap().caps;
    if !caps.nnp && caps.eff & (1 << 21) == 0 {
        return Err(EACCES);
    }
    let prog = crate::guest::copy(m, ptr, len * 8)?;
    crate::seccomp::install(&prog)?;
    crate::proctab::update(p);
    ok(0)
}

/// Strict mode allows no call that would read `Seccomp:` back, but others may.
fn seccomp_strict(p: &Process) -> R<Flow> {
    crate::seccomp::strict()?;
    crate::proctab::update(p);
    ok(0)
}
