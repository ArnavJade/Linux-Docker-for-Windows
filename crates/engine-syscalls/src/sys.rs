//! Syscall dispatcher (x86-64 numbers): what static/dynamic musl and glibc programs
//! need to start, do file I/O, fork/exec/wait and use pipes. Threads (CLONE_THREAD),
//! sockets, epoll and signal delivery are later tickets and return ENOSYS for now.
use crate::guest::{
    self, cstr, drain, fill, path as gpath, read_val, slice, slice_mut, write, write_val,
};
use crate::perm::{MAY_EXEC, MAY_WRITE};
use crate::vfs::{
    Dev, FdEntry, FileKind, OpenFile, Target, VNode, getrandom, join, stat_to_statx, virt_stat,
};
use crate::waiter::WaitSet;
use crate::{CAP_LAST, CAP_SETPCAP, Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::*;
use engine_cpu::ThreadCtx;
use engine_cpu::mem::page_up;
use engine_vfs::inode::{Data, Inode};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

pub fn dispatch(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> Flow {
    // Calls that may block: also log the entry so a hang shows where each thread sits.
    if p.strace
        && matches!(
            nr,
            0 | 7 | 23 | 35 | 43 | 45 | 46 | 47 | 61 | 202 | 230 | 232 | 270 | 271 | 281 | 288
        )
    {
        let line = format!(
            "[strace {}] {}({:#x}, {:#x}, {:#x}, {:#x}) ...\n",
            crate::current_tid(),
            engine_abi::sysno::name(nr).unwrap_or("?"),
            a[0],
            a[1],
            a[2],
            a[3]
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    }
    let r = call(p, ctx, nr, a);
    edges(p, nr, &a, &r);
    if p.strace {
        let name = engine_abi::sysno::name(nr).unwrap_or("?");
        let ret = match &r {
            Ok(Flow::Ret(v)) => format!("{:#x}", v),
            Ok(Flow::Exit(c)) => format!("exit {c}"),
            Ok(Flow::ThreadExit(c)) => format!("thread exit {c}"),
            Ok(Flow::Killed(s)) => format!("killed by signal {s}"),
            Ok(Flow::Exec(_)) => "0 (exec)".into(),
            Ok(Flow::Resume) => "(sigreturn)".into(),
            Ok(Flow::Restart(n)) => format!("(sigreturn, restart syscall {n})"),
            Err(e) => format!("-{e} ({})", errno_name(*e)),
        };
        // One write per line: eprintln! issues several writes, which interleave across processes.
        let line = format!(
            "[strace {}] {name}({:#x}, {:#x}, {:#x}, {:#x}) = {ret}\n",
            crate::current_tid(),
            a[0],
            a[1],
            a[2],
            a[3]
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    }
    match r {
        Ok(f) => f,
        // Writing to a broken pipe raises SIGPIPE; its default action terminates.
        // Writing to a broken pipe/socket raises SIGPIPE (not with MSG_NOSIGNAL).
        Err(EPIPE)
            if matches!(nr, 1 | 18 | 20 | 296 | 40)
                || (nr == 44 || nr == 307) && a[3] & 0x4000 == 0
                || nr == 46 && a[2] & 0x4000 == 0 =>
        {
            if p.sig.lock().unwrap().actions[13].handler == 0 {
                Flow::Killed(13)
            } else {
                crate::signal::raise_thread(13);
                Flow::Ret((-(EPIPE as i64)) as u64)
            }
        }
        Err(e) => Flow::Ret((-(e as i64)) as u64),
    }
}

fn errno_name(e: i32) -> &'static str {
    match e {
        ENOENT => "ENOENT",
        EBADF => "EBADF",
        EFAULT => "EFAULT",
        EINVAL => "EINVAL",
        ENOSYS => "ENOSYS",
        ENOTTY => "ENOTTY",
        EACCES => "EACCES",
        EEXIST => "EEXIST",
        ENOTDIR => "ENOTDIR",
        EISDIR => "EISDIR",
        ENOMEM => "ENOMEM",
        _ => "",
    }
}

fn ok(v: impl TryInto<u64>) -> R<Flow> {
    Ok(Flow::Ret(v.try_into().unwrap_or(0)))
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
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

    fn fstat_file(&self, f: &OpenFile) -> Stat {
        match &f.kind {
            FileKind::Host { node, .. } | FileKind::Empty { node, .. } => {
                let mut s = self.vfs.stat_node(node);
                s.st_size = f.size() as i64;
                s.st_blocks = (f.size() as i64 + 511) / 512;
                s
            }
            FileKind::Dir { node: Some(n), .. } => self.vfs.stat_node(n),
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
                s.st_mode = S_IFSOCK | 0o777;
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
            FileKind::Pipe(_) => {
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                s.st_mode = S_IFIFO | 0o600;
                s.st_size = 0;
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
            } if follow => Ok(self.fstat_file(&*self.fd(fd as u64)?)),
            Target::Virt { path, node } => Ok(virt_stat(&path, &node)),
        }
    }

    /// stat for (dirfd, path, flags) with AT_EMPTY_PATH / AT_SYMLINK_NOFOLLOW.
    fn stat_at(&self, dirfd: u64, pathp: u64, flags: u32) -> R<Stat> {
        let path = if pathp == 0 {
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

    /// Overlay path (comps) for an fd, for fchmod/fchown/futimens.
    fn fd_comps(&self, fd: u64) -> R<Vec<Vec<u8>>> {
        match &self.fd(fd)?.kind {
            FileKind::Host { comps, .. }
            | FileKind::Empty { comps, .. }
            | FileKind::Dir {
                comps,
                node: Some(_),
                ..
            } => Ok(comps.clone()),
            _ => Err(EPERM),
        }
    }

    /// Overlay path for (dirfd, path) for metadata updates; virtual files refuse.
    fn ov_comps(&self, dirfd: u64, pathp: u64, follow: bool, empty_ok: bool) -> R<Vec<Vec<u8>>> {
        let path = if pathp == 0 {
            Vec::new()
        } else {
            self.path_arg(pathp)?
        };
        if path.is_empty() && empty_ok {
            return self.fd_comps(dirfd);
        }
        match self.lookup(dirfd as i32, &path, follow)? {
            Target::Ov { comps, .. } => Ok(comps),
            Target::OvMissing { .. } => Err(ENOENT),
            // /proc/self/fd/N: glibc's fchmodat/fchownat on an O_PATH descriptor
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } if follow => self.fd_comps(fd as u64),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// (parent, name) of a path whose last component must be in the overlay.
    fn parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        let path = self.path_arg(pathp)?;
        match self.lookup(dirfd as i32, &path, false)? {
            Target::Ov { mut comps, .. } => {
                let name = comps.pop().ok_or(EBUSY)?;
                Ok((comps, name, true))
            }
            Target::OvMissing { parent, name } => Ok((parent, name, false)),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// `parent_of` for a path about to be created: a virtual entry already exists.
    fn new_parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        self.parent_of(dirfd, pathp)
            .map_err(|e| if e == EPERM { EEXIST } else { e })
    }

    fn openat(&self, dirfd: u64, pathp: u64, flags: u32, mode: u32) -> R<Flow> {
        let path = self.path_arg(pathp)?;
        if flags & O_TMPFILE == O_TMPFILE {
            return Err(EOPNOTSUPP);
        }
        let creat = flags & O_CREAT != 0;
        let excl = creat && flags & O_EXCL != 0;
        let file = match self.lookup(dirfd as i32, &path, flags & O_NOFOLLOW == 0 && !excl)? {
            Target::Ov { comps, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if node.inode.is_symlink() {
                    return Err(ELOOP);
                }
                self.may(&node.inode, crate::perm::open_mask(flags))?;
                self.vfs.open_node(comps, node, flags)?
            }
            Target::OvMissing { parent, name } => {
                if !creat {
                    return Err(ENOENT);
                }
                if path.ends_with(b"/") {
                    return Err(EISDIR);
                }
                self.may_dir(&parent)?;
                let m = mode & !self.umask.load(Ordering::Relaxed);
                let node = match self.vfs.create_file(&parent, &name, m, self.owner()) {
                    // another process created it since the lookup: plain O_CREAT opens it
                    Err(EEXIST) if !excl => return self.openat(dirfd, pathp, flags, mode),
                    r => r?,
                };
                let mut comps = parent;
                comps.push(name);
                self.vfs.open_node(comps, node, flags & !O_TRUNC)?
            }
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } => self.fd(fd as u64)?,
            Target::Virt { path, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if flags & O_DIRECTORY != 0 && !matches!(node, VNode::Dir(_)) {
                    return Err(ENOTDIR);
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

    fn getdents64(&self, fd: u64, buf: u64, count: u64) -> R<Flow> {
        let f = self.fd(fd)?;
        let ents = self.vfs.dir_entries(&f)?;
        slice_mut(&self.mem, buf, count as usize)?; // EFAULT probe
        let mut out = vec![0u8; (count as usize).min(1 << 20)];
        let mut pos = f.pos.lock().unwrap();
        let mut w = 0usize;
        while (*pos as usize) < ents.len() {
            let (name, ino, t) = &ents[*pos as usize];
            let reclen = (DIRENT64_NAME_OFFSET + name.len() + 1 + 7) & !7;
            if w + reclen > out.len() {
                if w == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            let e = &mut out[w..w + reclen];
            e.fill(0);
            e[0..8].copy_from_slice(&ino.to_le_bytes());
            e[8..16].copy_from_slice(&(*pos as i64 + 1).to_le_bytes());
            e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            e[18] = *t;
            e[DIRENT64_NAME_OFFSET..DIRENT64_NAME_OFFSET + name.len()].copy_from_slice(name);
            w += reclen;
            *pos += 1;
        }
        write(&self.mem, buf, &out[..w])?;
        ok(w)
    }

    fn lseek(&self, fd: u64, off: i64, whence: u32) -> R<Flow> {
        let f = self.fd(fd)?;
        match &f.kind {
            FileKind::Stdio(_) if !f.is_tty() => return Err(ESPIPE),
            FileKind::Pipe(_) => return Err(ESPIPE),
            FileKind::Stdio(_) | FileKind::Dev(_) => return ok(0),
            FileKind::Dir { snap, .. } => {
                if whence != SEEK_SET || off < 0 {
                    return Err(EINVAL);
                }
                if off == 0 {
                    *snap.lock().unwrap() = None;
                }
                *f.pos.lock().unwrap() = off as u64;
                return ok(off);
            }
            _ => {}
        }
        let mut pos = f.pos.lock().unwrap();
        let size = f.size() as i64;
        let new = match whence {
            SEEK_SET => off,
            SEEK_CUR => *pos as i64 + off,
            SEEK_END => size + off,
            3 if off < size => off,  // SEEK_DATA
            4 if off < size => size, // SEEK_HOLE
            3 | 4 => return Err(ENXIO),
            _ => return Err(EINVAL),
        };
        if new < 0 {
            return Err(EINVAL);
        }
        *pos = new as u64;
        ok(new)
    }

    pub(crate) fn rw_vec(
        &self,
        fd: u64,
        iov: u64,
        cnt: u64,
        off: Option<u64>,
        is_write: bool,
    ) -> R<Flow> {
        let f = self.fd(fd)?;
        if cnt > 1024 {
            return Err(EINVAL);
        }
        let vs: Vec<Iovec> = (0..cnt)
            .map(|i| read_val::<Iovec>(&self.mem, iov + i * 16))
            .collect::<R<_>>()?;
        let sum: u64 = vs.iter().map(|v| v.iov_len).sum();
        // One operation for the whole vector, as on Linux: a datagram writev is
        // one datagram, a readv returns once some data arrived (not after the
        // first iovec blocks again). shortcut: above 4 MiB it goes iovec by iovec.
        if vs.len() > 1 && sum <= 4 << 20 {
            let mut buf = vec![0u8; sum as usize];
            if is_write {
                let mut at = 0;
                for v in &vs {
                    let l = v.iov_len as usize;
                    buf[at..at + l].copy_from_slice(slice(&self.mem, v.iov_base, l)?);
                    at += l;
                }
                return ok(f.write(&buf, off)?);
            }
            let n = f.read(&mut buf, off)?;
            let mut at = 0;
            for v in &vs {
                if at >= n {
                    break;
                }
                let l = (v.iov_len as usize).min(n - at);
                write(&self.mem, v.iov_base, &buf[at..at + l])?;
                at += l;
            }
            return ok(n);
        }
        let mut total = 0u64;
        for v in vs {
            if v.iov_len == 0 {
                continue;
            }
            let at = off.map(|o| o + total);
            let n = if is_write {
                let d = f.direct_io(true);
                drain(&self.mem, v.iov_base, v.iov_len as usize, d, |b| {
                    f.write(b, at)
                })
            } else {
                let d = f.direct_io(false);
                fill(&self.mem, v.iov_base, v.iov_len as usize, d, |b| {
                    f.read(b, at)
                })
            };
            let n = match n {
                Ok(n) => n as u64,
                Err(e) if total == 0 => return Err(e),
                Err(_) => break,
            };
            total += n;
            if n < v.iov_len {
                break;
            }
        }
        ok(total)
    }

    fn mmap(&self, a: [u64; 6]) -> R<Flow> {
        let (addr, len, prot, mut flags, fd, off) =
            (a[0], a[1], a[2] as u32, a[3] as u32, a[4] as i32, a[5]);
        if len == 0 || off & 0xfff != 0 {
            return Err(EINVAL);
        }
        // MAP_SHARED_VALIDATE (3) = MAP_SHARED, but MAP_SYNC needs a DAX file system:
        // EOPNOTSUPP (InnoDB probes it for its redo log, then uses plain MAP_SHARED).
        // Before this, 3 fell through to the private-copy path and writes were lost.
        const MAP_SHARED_VALIDATE: u32 = 3;
        const MAP_SYNC: u32 = 0x80000;
        if flags & 3 == MAP_SHARED_VALIDATE {
            if flags & MAP_SYNC != 0 {
                return Err(EOPNOTSUPP);
            }
            flags = flags & !3 | MAP_SHARED;
        }
        let fixed = flags & MAP_FIXED != 0;
        let noreplace = flags & MAP_FIXED_NOREPLACE != 0;
        let shared = flags & 3 == MAP_SHARED && !fixed && !noreplace;
        if shared
            && (flags & MAP_ANONYMOUS != 0
                || matches!(self.fd(fd as u64)?.kind, FileKind::Dev(Dev::Zero)))
        {
            let name = if flags & MAP_ANONYMOUS != 0 {
                "/dev/zero (deleted)"
            } else {
                "/dev/zero"
            };
            let s = crate::shm::anon_section(page_up(len))?;
            let start = self
                .mem
                .map_shared(s, 0, len, prot, crate::shm::ACCESS_ALL, name)?;
            return self.mmap_exec(start, len, prot, name);
        }
        if shared && let FileKind::Host { file, .. } = &self.fd(fd as u64)?.kind {
            let f = self.fd(fd as u64)?;
            let size = f.size();
            if off < size {
                let name = String::from_utf8_lossy(&self.file_path(&f)).into_owned();
                let (s, access) = crate::shm::file_section(file, f.writable())?;
                if prot & PROT_WRITE != 0 && !f.writable() {
                    // SAFETY: closing the section we just created.
                    unsafe { windows_sys::Win32::Foundation::CloseHandle(s as _) };
                    return Err(EACCES);
                }
                // Only a writable section can be mapped beyond EOF (mem.rs map_view).
                // shortcut: a longer mapping of a read-only fd stops at EOF.
                let n = if f.writable() {
                    len
                } else {
                    len.min(size - off)
                };
                let start = self.mem.map_shared(s, off, n, prot, access, &name)?;
                return self.mmap_exec(start, n, prot, &name);
            }
        }
        if flags & MAP_ANONYMOUS != 0 {
            // MAP_STACK (thread stacks) is unnamed on Linux: only the main stack is
            // "[stack]", and musl Ruby takes the first "[stack]" line as its own.
            return ok(self.mem.map(addr, len, prot, fixed, noreplace, "")?);
        }
        let f = self.fd(fd as u64)?;
        if !f.readable() {
            return Err(EACCES);
        }
        if matches!(
            f.kind,
            FileKind::Dir { .. } | FileKind::Stdio(_) | FileKind::Pipe(_)
        ) {
            return Err(ENODEV);
        }
        // shortcut: MAP_SHARED|MAP_FIXED, shared mappings of virtual files and of
        // ranges past EOF are private copies (no write-back).
        let name = String::from_utf8_lossy(&self.file_path(&f)).into_owned();
        let start = self
            .mem
            .map(addr, len, PROT_READ | PROT_WRITE, fixed, noreplace, &name)?;
        if matches!(f.kind, FileKind::Host { .. }) {
            let backing = engine_cpu::mem::Backing {
                file: f.clone(),
                offset: off,
            };
            self.mem.set_backing(start, backing);
        }
        let n = (len as usize).min(f.size().saturating_sub(off) as usize);
        if n > 0 {
            let (mut done, d) = (0, f.direct_io(false));
            while done < n {
                let at = Some(off + done as u64);
                match fill(&self.mem, start + done as u64, n - done, d, |b| {
                    f.read(b, at)
                })? {
                    0 => break,
                    k => done += k,
                }
            }
        }
        if prot & PROT_EXEC != 0 {
            self.rewrite_exec(start, page_up(len), Some((&f, off)))
                .map_err(|e| {
                    eprintln!("winlinux: rewrite of {name} failed: {e}");
                    ENOMEM
                })?;
        }
        if prot != PROT_READ | PROT_WRITE {
            self.mem.protect(start, page_up(len), prot)?;
        }
        ok(start)
    }

    /// Rewrites newly executable code; of a file mapping only its SHF_EXECINSTR
    /// sections, since an executable segment may also hold .dynstr/.rela/.rodata
    /// that the linear sweep would corrupt (D98).
    fn rewrite_exec(
        &self,
        start: u64,
        len: u64,
        file: Option<(&OpenFile, u64)>,
    ) -> Result<(), String> {
        let read =
            |f: &OpenFile, at: u64, b: &mut [u8]| f.read(b, Some(at)).is_ok_and(|n| n == b.len());
        let parts = file
            .and_then(|(f, off)| engine_cpu::elf::code_ranges(&|at, b| read(f, at, b), off, len))
            .unwrap_or_else(|| vec![(0, len)]);
        for (a, b) in parts {
            self.cpu.on_exec_mapping(&self.mem, start + a, b - a)?;
        }
        Ok(())
    }

    fn mmap_exec(&self, start: u64, len: u64, prot: u32, name: &str) -> R<Flow> {
        if prot & PROT_EXEC != 0 {
            self.mem
                .protect(start, page_up(len), PROT_READ | PROT_WRITE)?;
            self.cpu
                .on_exec_mapping(&self.mem, start, page_up(len))
                .map_err(|e| {
                    eprintln!("winlinux: rewrite of {name} failed: {e}");
                    ENOMEM
                })?;
            self.mem.protect(start, page_up(len), prot)?;
        }
        ok(start)
    }

    fn mprotect(&self, addr: u64, len: u64, prot: u32) -> R<Flow> {
        if addr & 0xfff != 0 {
            return Err(EINVAL);
        }
        let len = page_up(len);
        if !self.mem.check_mapped(addr, len) {
            return Err(ENOMEM);
        }
        if prot & PROT_EXEC != 0 {
            // Newly executable loaded code (loader without PROT_EXEC at mmap time):
            // rewrite only the pieces that hold it; JIT/stack memory and code that is
            // already executable are left alone (D-G4/D-G5, mem.rs exec_sweep_ranges).
            for (lo, hi) in self.mem.exec_sweep_ranges(addr, len) {
                self.mem.protect(lo, hi - lo, PROT_READ | PROT_WRITE)?;
                let file = self.mem.vma_at(lo).and_then(|(s, v)| {
                    let b = v.backing?;
                    let f = b.file.downcast::<OpenFile>().ok()?;
                    Some((f, b.offset + (lo - s)))
                });
                self.rewrite_exec(lo, hi - lo, file.as_ref().map(|(f, o)| (&**f, *o)))
                    .map_err(|e| {
                        eprintln!("winlinux: rewrite at {lo:#x} failed: {e}");
                        ENOMEM
                    })?;
            }
        }
        self.mem.protect(addr, len, prot)?;
        ok(0)
    }

    /// msync(2): writes shared file views in the range back to their files.
    fn msync(&self, addr: u64, len: u64, flags: u64) -> R<Flow> {
        const MS_ASYNC: u64 = 1;
        const MS_SYNC: u64 = 4;
        if addr & 0xfff != 0
            || flags & !7 != 0
            || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
        {
            return Err(EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
        self.mem.sync(addr, end)?;
        ok(0)
    }

    /// mincore(2): one byte per page, 1 = resident (every committed page is).
    fn mincore(&self, addr: u64, len: u64, vec: u64) -> R<Flow> {
        if addr & 0xfff != 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
        let v = self.mem.residency(addr, end)?;
        crate::guest::write(&self.mem, vec, &v)?;
        ok(0)
    }

    /// madvise(2). Only the advice that changes contents does anything; the rest are
    /// hints (eager commit makes WILLNEED/POPULATE_* true already).
    fn madvise(&self, addr: u64, len: u64, advice: i32) -> R<Flow> {
        if addr & 0xfff != 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(EINVAL)?;
        if len == 0 {
            return ok(0);
        }
        match advice {
            // DONTNEED, FREE, DONTNEED_LOCKED
            MADV_DONTNEED | MADV_FREE | 24 => {
                let refill = &mut |dst: &mut [u8], b: &engine_cpu::mem::Backing, off: u64| {
                    let Some(f) = b.file.downcast_ref::<OpenFile>() else {
                        return;
                    };
                    let mut done = 0;
                    while done < dst.len() {
                        match f.read(&mut dst[done..], Some(off + done as u64)) {
                            Ok(k) if k > 0 => done += k,
                            _ => break, // past EOF stays zero
                        }
                    }
                };
                self.mem.discard(addr, end, advice == MADV_FREE, refill)?;
                ok(0)
            }
            // REMOVE needs hole punching in a shared mapping; Linux returns EINVAL for
            // private ones and file systems without support, which callers handle.
            // shortcut: EINVAL also for shared mappings; implement if a user needs it.
            9 => Err(EINVAL),
            // NORMAL..WILLNEED, DONTFORK..COLLAPSE (WIPEONFORK/DONTFORK are accepted but
            // not honoured by fork; shortcut: record them in the VMA when fork.rs can).
            0..=3 | 10..=23 | 25 => {
                if !self.mem.check_mapped(addr, end - addr) {
                    return Err(ENOMEM);
                }
                ok(0)
            }
            100 | 101 => Err(EPERM), // HWPOISON / SOFT_OFFLINE need CAP_SYS_ADMIN
            _ => Err(EINVAL),
        }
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
        if let FileKind::Pty(t) = &f.kind
            && let Some(r) = crate::pty::ioctl(self, t, req, arg)
        {
            return r.map(Flow::Ret);
        }
        let tty = f.is_tty();
        if (0x8910..=0x8950).contains(&req)
            && matches!(
                f.kind,
                FileKind::Socket(_) | FileKind::Netlink(_) | FileKind::Unix(_)
            )
        {
            return crate::netlink::ifreq_ioctl(self, req, arg).map(Flow::Ret);
        }
        match req {
            TCGETS if tty => {
                write_val(&self.mem, arg, &crate::tty::get())?;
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
            FIONBIO => {
                let on: i32 = read_val(&self.mem, arg)?;
                if on != 0 {
                    f.flags.fetch_or(O_NONBLOCK, Ordering::Relaxed);
                } else {
                    f.flags.fetch_and(!O_NONBLOCK, Ordering::Relaxed);
                }
                ok(0)
            }
            // FIOASYNC (O_ASYNC). shortcut: accepted, but no SIGIO is ever sent; nginx
            // sets it on its master/worker channel and only uses it as a wakeup hint.
            0x5452 => ok(0),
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
            l => (s + l, Some(s)),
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
        if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW | 36..=38) {
            return self.record_lock(&f, cmd, arg); // never under the fd table lock: may block
        }
        let mut t = self.fds.lock().unwrap();
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => ok(t.insert_from(
                arg as usize,
                FdEntry {
                    file: f,
                    cloexec: cmd == F_DUPFD_CLOEXEC,
                },
            )?),
            F_GETFD => ok(t.fds[fd as usize].as_ref().is_some_and(|e| e.cloexec) as u64),
            F_SETFD => {
                if let Some(e) = t.fds[fd as usize].as_mut() {
                    e.cloexec = arg & FD_CLOEXEC as u64 != 0;
                }
                ok(0)
            }
            F_GETFL => ok(f.flags.load(Ordering::Relaxed) & !O_CLOEXEC),
            F_SETFL => {
                let keep = f.flags.load(Ordering::Relaxed) & !(O_APPEND | O_NONBLOCK);
                f.flags.store(
                    keep | (arg as u32 & (O_APPEND | O_NONBLOCK)),
                    Ordering::Relaxed,
                );
                ok(0)
            }
            // F_SETPIPE_SZ / F_GETPIPE_SZ: our pipes have a 64 KiB buffer (Linux's
            // default). shortcut: a larger request is reported as granted (rounded
            // to a power-of-two page count, as Linux) but the host buffer stays 64 KiB, which only costs speed.
            1031 => match f.kind {
                FileKind::Pipe(_) if arg <= 1 << 20 => ok(arg.max(4096).next_power_of_two()),
                FileKind::Pipe(_) => Err(EPERM),
                _ => Err(EBADF),
            },
            1032 => match f.kind {
                FileKind::Pipe(_) => ok(1 << 16),
                _ => Err(EBADF),
            },
            1033 | 1034 => ok(0), // F_ADD_SEALS / F_GET_SEALS: shortcut: seals are not enforced
            // F_SETOWN/F_GETOWN/F_SETSIG/F_GETSIG/F_SETOWN_EX/F_GETOWN_EX. shortcut: no
            // SIGIO/SIGURG delivery for O_ASYNC, so the owner is not recorded.
            8 | 10 | 15 => ok(0),
            9 | 11 => ok(0),
            16 => {
                write_val(&self.mem, arg, &[0u32; 2])?;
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
        let t = match self.lookup(dirfd as i32, &path, false)? {
            Target::Ov { node, .. } => self.vfs.ov.read_link(&node)?,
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

    fn set_times(&self, comps: &[Vec<u8>], times: u64) -> R<Flow> {
        let n = now();
        let mtime = if times == 0 {
            self.may_touch(comps)?;
            Some((n.as_secs() as i64, n.subsec_nanos()))
        } else {
            let t: [Timespec; 2] = read_val(&self.mem, times)?;
            // explicit times: owner/CAP_FOWNER; only NOW/OMIT: write access suffices
            match (t[0].tv_nsec, t[1].tv_nsec) {
                (UTIME_OMIT, UTIME_OMIT) => {}
                (UTIME_NOW | UTIME_OMIT, UTIME_NOW | UTIME_OMIT) => self.may_touch(comps)?,
                _ => drop(self.may_own(comps)?),
            }
            match t[1].tv_nsec {
                UTIME_OMIT => None,
                UTIME_NOW => Some((n.as_secs() as i64, n.subsec_nanos())),
                ns if (0..1_000_000_000).contains(&ns) => Some((t[1].tv_sec, ns as u32)),
                _ => return Err(EINVAL),
            }
        };
        if let Some((s, ns)) = mtime {
            self.vfs
                .ov
                .set_meta(comps, |i| (i.mtime, i.mtime_nsec) = (s, ns))?;
            crate::inotify::attrib(comps);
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
        // read readv accept accept4 recvfrom recvmsg recvmmsg
        0 | 19 | 43 | 45 | 47 | 288 | 299 => edge(a[0], 0),
        // write sendto
        1 | 44 if short(Ok(a[2] as usize)) => edge(a[0], 1),
        20 if short(crate::net::iov_total(p, a[1], a[2])) => edge(a[0], 1), // writev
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
fn prlimit(p: &Arc<Process>, pid: u32, res: u64, new: u64, old: u64) -> R<Flow> {
    if pid != 0 && pid != p.pid && pid != crate::current_tid() {
        // shortcut: other processes' limits live in their own address space.
        return Err(if crate::proctab::get(pid).is_some() {
            EPERM
        } else {
            ESRCH
        });
    }
    let cur = crate::rlimit::get(res)?;
    if new != 0 {
        let caps = p.cred.lock().unwrap().caps.eff;
        crate::rlimit::set(res, read_val(&p.mem, new)?, caps)?;
        crate::rlimit::start(p);
    }
    if old != 0 {
        write_val(&p.mem, old, &cur)?;
    }
    ok(0)
}

fn call(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match nr {
        0 => {
            let f = p.fd(a[0])?;
            let n = a[2].min(0x7fff_f000) as usize;
            ok(fill(m, a[1], n, f.direct_io(false), |b| f.read(b, None))?)
        }
        1 => {
            let f = p.fd(a[0])?;
            let n = a[2].min(0x7fff_f000) as usize;
            ok(drain(m, a[1], n, f.direct_io(true), |b| f.write(b, None))?)
        }
        2 => p.openat(AT_FDCWD as u64, a[0], a[1] as u32, a[2] as u32),
        // creat(path, mode) = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
        85 => p.openat(
            AT_FDCWD as u64,
            a[0],
            O_CREAT | O_WRONLY | O_TRUNC,
            a[1] as u32,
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
            let old = if nr == 271 { swap_mask(p, a[3])? } else { None };
            let r = (|| -> R<Flow> {
                let timeout = if nr == 7 {
                    (a[2] as i32 >= 0).then(|| Duration::from_millis(a[2] as i32 as u64))
                } else if a[2] != 0 {
                    Some(read_ts(p, a[2])?)
                } else {
                    None
                };
                if a[1] > 1 << 20 {
                    return Err(EINVAL); // nfds above RLIMIT_NOFILE's hard limit
                }
                let nfds = a[1];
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
            restore_mask(old, &r);
            r
        }
        8 => p.lseek(a[0], a[1] as i64, a[2] as u32),
        9 => p.mmap(a),
        10 => p.mprotect(a[0], a[1], a[2] as u32),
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
        11 => {
            p.mem.unmap(a[0], a[1])?;
            p.cpu.on_code_invalidate(a[0], a[1]);
            ok(0)
        }
        12 => ok(p.mem.brk(a[0])),
        13 => {
            let sig = a[0] as usize;
            if !(1..=64).contains(&sig) || (a[1] != 0 && (sig == 9 || sig == 19)) {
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
            ok(0)
        }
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
            write_val(m, a[0], &(p.pending_set() & crate::signal::mask()))?;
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
        16 => p.ioctl(a[0], a[1] as u32, a[2]),
        17 => {
            let f = p.fd(a[0])?;
            let n = a[2].min(0x7fff_f000) as usize;
            ok(fill(m, a[1], n, f.direct_io(false), |b| {
                f.read(b, Some(a[3]))
            })?)
        }
        18 => {
            let f = p.fd(a[0])?;
            let n = a[2].min(0x7fff_f000) as usize;
            ok(drain(m, a[1], n, f.direct_io(true), |b| {
                f.write(b, Some(a[3]))
            })?)
        }
        19 => p.rw_vec(a[0], a[1], a[2], None, false),
        20 => p.rw_vec(a[0], a[1], a[2], None, true),
        295 => p.rw_vec(a[0], a[1], a[2], Some(a[3]), false),
        296 => p.rw_vec(a[0], a[1], a[2], Some(a[3]), true),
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
            let ss = if nr == 270 && a[5] != 0 {
                read_val::<[u64; 2]>(m, a[5])?[0]
            } else {
                0
            };
            let old = swap_mask(p, ss)?;
            let r = (|| -> R<Flow> {
                let nfds = (a[0] as usize).min(1024);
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
                let (rin, win) = (load(a[1])?, load(a[2])?);
                for fd in 0..nfds {
                    for set in [&rin, &win] {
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
                        (
                            fd as i32,
                            has(&rin, fd) as u32 | (has(&win, fd) as u32) << 2,
                        )
                    })
                    .filter(|(_, ev)| *ev != 0)
                    .collect();
                let n = wait_ready(p, timeout, |set| {
                    let mut n = 0;
                    let mut outs = Vec::new();
                    let ready = p.poll_fds(&fds, set);
                    // HUP makes a file readable, ERR both
                    for (set, ev, bits) in [(a[1], 1, 0x19), (a[2], 4, 0xc)] {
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
                    if n > 0 && a[3] != 0 {
                        for w in 0..words {
                            write_val(m, a[3] + w as u64 * 8, &0u64)?;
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
            restore_mask(old, &r);
            r
        }
        24 => {
            std::thread::yield_now();
            ok(0)
        }
        25 => {
            if a[3] & MREMAP_FIXED as u64 != 0 {
                return Err(EINVAL);
            }
            ok(p.mem
                .remap(a[0], a[1], a[2], a[3] & MREMAP_MAYMOVE as u64 != 0)?)
        }
        26 => p.msync(a[0], a[1], a[2]),
        27 => p.mincore(a[0], a[1], a[2]),
        // mlock, munlock, mlock2: succeed on mapped ranges (RLIMIT_MEMLOCK reports
        // unlimited). No VirtualLock: it fails past the small default working-set
        // quota, and "never swapped" means little on a pageable host anyway.
        149 | 150 | 325 => {
            if nr == 325 && a[2] & !1 != 0 {
                return Err(EINVAL); // only MLOCK_ONFAULT
            }
            let lo = engine_cpu::mem::page_down(a[0]);
            let len = page_up((a[0] - lo).checked_add(a[1]).ok_or(EINVAL)?);
            if !p.mem.check_mapped(lo, len) {
                return Err(ENOMEM);
            }
            ok(0)
        }
        // mlockall: MCL_CURRENT | MCL_FUTURE [| MCL_ONFAULT]; munlockall
        151 if a[0] & !7 != 0 || a[0] & 3 == 0 => Err(EINVAL),
        151 | 152 => ok(0),
        28 => p.madvise(a[0], a[1], a[2] as i32),
        32 => {
            let f = p.fd(a[0])?;
            ok(p.fds.lock().unwrap().insert(f, false)?)
        }
        33 | 292 => {
            let f = p.fd(a[0])?;
            if a[0] == a[1] {
                return if nr == 292 { Err(EINVAL) } else { ok(a[1]) };
            }
            if a[1] as i32 as usize >= crate::rlimit::nofile() || (a[1] as i32) < 0 {
                return Err(EBADF);
            }
            p.fds.lock().unwrap().set(
                a[1] as i32,
                FdEntry {
                    file: f,
                    cloexec: nr == 292 && a[2] as u32 & O_CLOEXEC != 0,
                },
            );
            ok(a[1])
        }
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
            // timer_create(clock, sigevent*, *id): SIGEV_SIGNAL 0, NONE 1, THREAD_ID 4
            if a[0] as u32 > 11 {
                return Err(EINVAL);
            }
            let (sig, value) = if a[1] == 0 {
                (14, None)
            } else {
                let ev: [u64; 2] = read_val(m, a[1])?;
                let (signo, notify) = (ev[1] as u32, (ev[1] >> 32) as u32);
                match notify {
                    1 => (0, Some(ev[0])),
                    0 | 4 if (1..=64).contains(&signo) => (signo, Some(ev[0])),
                    _ => return Err(EINVAL),
                }
            };
            let id = p.timers.create(a[0] as u32, sig, value)?;
            write_val(m, a[2], &id)?;
            ok(0)
        }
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
                O_RDONLY | (flags & O_NONBLOCK),
            );
            ok(p.fds.lock().unwrap().insert(f, flags & O_CLOEXEC != 0)?)
        }
        39 => ok(p.pid),
        186 => ok(crate::current_tid()),
        40 => {
            // sendfile(out, in, *off, count)
            let (out, inp) = (p.fd(a[0])?, p.fd(a[1])?);
            let mut buf = vec![0u8; a[3].min(1 << 20) as usize];
            let off = if a[2] != 0 {
                Some(read_val::<u64>(m, a[2])?)
            } else {
                None
            };
            // The input advances only by what was sent: a short write or EAGAIN on
            // a nonblocking socket must not lose the unsent bytes.
            let file_in = matches!(
                inp.kind,
                FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Mem { .. }
            );
            if !file_in {
                return Err(EINVAL); // Linux: in_fd must be a file (not a pipe/socket)
            }
            let start = off.unwrap_or_else(|| *inp.pos.lock().unwrap());
            let n = inp.read(&mut buf, Some(start))?;
            if n == 0 {
                return ok(0);
            }
            let w = out.write(&buf[..n], None)?;
            match off {
                Some(o) => write_val(m, a[2], &(o + w as u64))?,
                None => *inp.pos.lock().unwrap() = start + w as u64,
            }
            ok(w)
        }
        41..=55 | 288 | 299 | 307 => crate::net::call(p, nr, a),
        275 | 276 | 326 => crate::splice::call(p, nr, a),
        // vmsplice: user pages into (or out of) a pipe = writev (readv on a read end)
        278 => p.rw_vec(a[0], a[1], a[2], None, p.fd(a[0])?.writable()),
        56 => {
            use crate::fork::CLONE_PIDFD;
            if a[0] & crate::fork::CLONE_THREAD != 0 {
                if a[0] & CLONE_PIDFD != 0 {
                    return Err(EINVAL);
                }
                return ok(clone_thread(p, ctx, a)?);
            }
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
        57 | 58 => ok(crate::fork::fork(p, ctx, 0, 0, 0, 0, 0, 0)?),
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
        424 => {
            // pidfd_send_signal(pidfd, sig, info, flags)
            // shortcut: siginfo (a[2]) must be NULL, until rt_sigqueueinfo-style payloads (B-G15).
            if a[2] != 0 || a[3] != 0 || a[1] > 64 {
                return Err(EINVAL);
            }
            let f = p.fd(a[0])?;
            let FileKind::PidFd(pf) = &f.kind else {
                return Err(EBADF);
            };
            let (pid, sig) = (pf.pid, a[1] as u32);
            if pid == p.pid {
                if sig != 0 {
                    p.raise(crate::signal::SigInfo::user(sig, p.pid));
                }
            } else {
                crate::sigbox::send(p, pid, sig)
                    .or_else(|e| crate::fork::kill_child(p, pid, sig as u64).map_err(|_| e))?;
            }
            ok(0)
        }
        // shortcut: pidfd_getfd (needs a handle-level fd transfer between processes), until asked for.
        438 => Err(EPERM),
        22 | 293 => {
            let flags = if nr == 293 { a[1] as u32 } else { 0 };
            if flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT) != 0 {
                return Err(EINVAL);
            }
            let (r, w) = crate::pipe::pipe()?;
            let fl = flags & O_NONBLOCK;
            let (fr, fw) = {
                let mut t = p.fds.lock().unwrap();
                let fr = t.insert(
                    OpenFile::new(FileKind::Pipe(r), O_RDONLY | fl),
                    flags & O_CLOEXEC != 0,
                )?;
                let fw = t.insert(
                    OpenFile::new(FileKind::Pipe(w), O_WRONLY | fl),
                    flags & O_CLOEXEC != 0,
                )?;
                (fr, fw)
            };
            write_val(m, a[0], &[fr, fw])?;
            ok(0)
        }
        59 | 322 => {
            let (dirfd, pathp, argv, envp) = if nr == 59 {
                (AT_FDCWD as u64, a[0], a[1], a[2])
            } else {
                (a[0], a[1], a[2], a[3])
            };
            let mut path = p.path_arg(pathp)?;
            if path.first() != Some(&b'/') && dirfd as i32 != AT_FDCWD {
                let base = match &p.fd(dirfd)?.kind {
                    FileKind::Dir { comps, .. } => join(comps),
                    _ => return Err(ENOTDIR),
                };
                path = [base, b"/".to_vec(), path].concat();
            }
            let argv = guest::str_array(m, argv)?;
            let envp = guest::str_array(m, envp)?;
            Ok(Flow::Exec(p.exec(&path, argv, envp)?))
        }
        60 => Ok(Flow::ThreadExit((a[0] & 0xff) as i32)),
        231 => Ok(Flow::Exit((a[0] & 0xff) as i32)),
        61 => {
            // WNOHANG|WUNTRACED|WCONTINUED|__WNOTHREAD|__WALL|__WCLONE
            if a[2] & !0xe000_000b != 0 {
                return Err(EINVAL);
            }
            use crate::fork::Sel;
            let sel = match a[0] as i32 {
                -1 => Sel::Any,
                0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
                n if n < 0 => Sel::Pgrp(n.unsigned_abs()),
                n => Sel::Pid(n as u32),
            };
            let (pid, status) = crate::fork::wait(p, sel, a[2] & 1 != 0, false, true, a[2] & 0xa)?;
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
            let o = a[3];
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
                o & 0xa,
            )?;
            if cpid == 0 && pidfd_nb && o & 1 == 0 {
                return Err(EAGAIN);
            }
            if a[2] != 0 {
                let mut si = [0u8; 128];
                if cpid != 0 {
                    let (code, st) = if status == 0xffff {
                        (6i32, 18) // CLD_CONTINUED by SIGCONT
                    } else if status & 0xff == 0x7f {
                        (5, (status >> 8) & 0xff) // CLD_STOPPED
                    } else if status & 0x7f == 0 {
                        (1, (status >> 8) & 0xff)
                    } else {
                        (2, status & 0x7f)
                    };
                    si[0..4].copy_from_slice(&17i32.to_le_bytes());
                    si[8..12].copy_from_slice(&code.to_le_bytes());
                    si[16..20].copy_from_slice(&cpid.to_le_bytes());
                    si[24..28].copy_from_slice(&st.to_le_bytes());
                }
                write(m, a[2], &si)?;
            }
            ok(0)
        }
        62 | 200 | 234 => {
            let (pid, sig) = if nr == 234 {
                (a[1] as i32, a[2])
            } else {
                (a[0] as i32, a[1])
            };
            if sig > 64 {
                return Err(EINVAL);
            }
            let own_thread = nr != 62 && p.gthreads.lock().unwrap().contains_key(&(pid as u32));
            let to_self = own_thread
                || pid == p.pid as i32
                || (nr != 62 && (pid as u32 == crate::current_tid() || pid == 1 && p.pid == 1));
            // Linux pid-namespace rule: init only gets kill()s it has a handler for
            // (or blocks: sigwait/signalfd).
            let init_ignores = |s: u64| {
                p.pid == 1
                    && s != 0
                    && crate::signal::mask() & crate::signal::bit(s as u32) == 0
                    && p.sig.lock().unwrap().actions[s as usize].handler == 0
            };
            if to_self || (nr == 234 && a[0] as u32 == p.pid) {
                if sig != 0 && !(nr == 62 && init_ignores(sig)) {
                    if nr == 62 {
                        p.raise(crate::signal::SigInfo::user(sig as u32, p.pid));
                    } else {
                        let tid = if nr == 234 { a[1] } else { a[0] } as u32;
                        p.raise_tid(tid, sig as u32)?;
                    }
                }
                return ok(0);
            }
            // Another process of the container: its mailbox; a just-forked child
            // without one yet is terminated the old way.
            let send = |pid: u32| {
                crate::sigbox::send(p, pid, sig as u32)
                    .or_else(|e| crate::fork::kill_child(p, pid, sig).map_err(|_| e))
            };
            if pid <= 0 {
                // 0 = own group, -1 = every process but init and self, -N = group N.
                let my_pgid = crate::proctab::my_ids(p).0;
                let want = |i: &crate::proctab::Info| match pid {
                    0 => i.pgid == my_pgid,
                    -1 => i.pid != 1 && i.pid != p.pid,
                    _ => i.pgid == pid.unsigned_abs(),
                };
                let targets: Vec<u32> = crate::proctab::list()
                    .iter()
                    .filter(|i| want(i))
                    .map(|i| i.pid)
                    .collect();
                if targets.is_empty() && pid != -1 {
                    return Err(ESRCH);
                }
                for t in targets {
                    if t == p.pid {
                        if sig != 0 && !init_ignores(sig) {
                            p.raise(crate::signal::SigInfo::user(sig as u32, p.pid));
                        }
                    } else {
                        let _ = send(t);
                    }
                }
                return ok(0);
            }
            send(if nr == 234 { a[0] as u32 } else { pid as u32 })?;
            ok(0)
        }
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
                (&mut u.machine, b"x86_64"),
                (&mut u.domainname, b"(none)"),
            ] {
                dst[..src.len()].copy_from_slice(src);
            }
            write_val(m, a[0], &u)?;
            ok(0)
        }
        72 => p.fcntl(a[0], a[1] as u32, a[2]),
        73 => {
            // flock(fd, LOCK_SH 1 | LOCK_EX 2 | LOCK_UN 8, LOCK_NB 4)
            let f = p.fd(a[0])?;
            let wr = match a[1] & !4 {
                1 => Some(false),
                2 => Some(true),
                8 => None,
                _ => return Err(EINVAL),
            };
            crate::locks::set(&f, true, false, wr, 0, crate::locks::EOF, a[1] & 4 == 0)?;
            ok(0)
        }
        74 | 75 => {
            fsync(&*p.fd(a[0])?, nr == 75)?;
            ok(0)
        }
        // shortcut: sync/syncfs/sync_file_range don't flush (would need every open
        // upper file); fadvise/readahead are hints
        162 | 306 | 277 | 221 | 187 => ok(0),
        76 => {
            let comps = p.ov_comps(AT_FDCWD as u64, a[0], true, false)?;
            let node = p.vfs.ov.walk(&comps)?;
            p.may(&node.inode, MAY_WRITE)?;
            let f = p.vfs.open_node(comps, node, O_WRONLY)?;
            truncate(&f, a[1])
        }
        77 => truncate(&*p.fd(a[0])?, a[1]),
        79 => {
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
            let comps = match &p.fd(a[0])?.kind {
                FileKind::Dir { comps, node, .. } => {
                    if let Some(n) = node {
                        p.may(&n.inode, MAY_EXEC)?;
                    }
                    comps.clone()
                }
                _ => return Err(ENOTDIR),
            };
            *p.cwd.lock().unwrap() = comps;
            ok(0)
        }
        82 | 264 | 316 => {
            let (od, op, nd, np, fl) = if nr == 82 {
                (AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)
            } else {
                (a[0], a[1], a[2], a[3], if nr == 316 { a[4] } else { 0 })
            };
            if fl & !1 != 0 {
                return Err(EINVAL); // only RENAME_NOREPLACE
            }
            let (sp, sn, sexists) = p.parent_of(od, op)?;
            if !sexists {
                return Err(ENOENT);
            }
            p.may_delete(&sp, &sn)?;
            let (dp, dn, dexists) = p.parent_of(nd, np)?;
            if dexists {
                p.may_delete(&dp, &dn)?;
            } else {
                p.may_dir(&dp)?;
            }
            let (src, dst) = (
                crate::inotify::probe(&sp, &sn),
                crate::inotify::probe(&dp, &dn),
            );
            p.vfs.ov.rename(&sp, &sn, &dp, &dn, fl & 1 != 0)?;
            crate::inotify::renamed(&sp, &sn, &dp, &dn, src, dst);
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
                .parent_of(d, pp)
                .map_err(|e| if e == EBUSY || e == EPERM { EEXIST } else { e })?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let mut i = Inode::dir(mode as u32 & !p.umask.load(Ordering::Relaxed));
            i.mtime = crate::vfs::now_secs();
            p.create(&parent, &name, i)?;
            ok(0)
        }
        133 | 259 => {
            // mknod / mknodat: FIFOs (named pipe, pipe::open_fifo), regular files, sockets.
            let (d, pp, mode) = if nr == 133 {
                (AT_FDCWD as u64, a[0], a[1] as u32)
            } else {
                (a[0], a[1], a[2] as u32)
            };
            let (parent, name, exists) = p.new_parent_of(d, pp)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let kind = match mode & S_IFMT {
                0 => S_IFREG,
                k @ (S_IFREG | S_IFIFO | S_IFSOCK) => k,
                S_IFCHR | S_IFBLK => return Err(EPERM), // shortcut: no device nodes
                _ => return Err(EINVAL),
            };
            let data = if kind == S_IFIFO {
                engine_vfs::inode::Data::Inline(crate::pipe::fifo_name().into_bytes())
            } else {
                Default::default()
            };
            p.create(
                &parent,
                &name,
                Inode {
                    mode: kind | (mode & 0o7777 & !p.umask.load(Ordering::Relaxed)),
                    nlink: 1,
                    mtime: crate::vfs::now_secs(),
                    data,
                    ..Default::default()
                },
            )?;
            ok(0)
        }
        319 => {
            // memfd_create: an unlinked file in /dev/shm (MFD_CLOEXEC = 1).
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = vec![b"dev".to_vec(), b"shm".to_vec()];
            let name = format!(
                ".memfd-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            )
            .into_bytes();
            let node = p.vfs.create_file(&dir, &name, 0o600, p.owner())?;
            let mut comps = dir.clone();
            comps.push(name.clone());
            let f = p.vfs.open_node(comps, node, O_RDWR)?;
            p.vfs.ov.remove(&dir, &name, false)?;
            ok(p.fds.lock().unwrap().insert(f, a[1] & 1 != 0)?)
        }
        84 | 87 | 263 => {
            let (d, pp, dir) = match nr {
                84 => (AT_FDCWD as u64, a[0], true),
                87 => (AT_FDCWD as u64, a[0], false),
                _ => (a[0], a[1], a[2] as u32 & AT_REMOVEDIR != 0),
            };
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
            let src = p.ov_comps(od, op, fl & AT_SYMLINK_FOLLOW != 0, fl & AT_EMPTY_PATH != 0)?;
            let (dp, dn, exists) = p.new_parent_of(nd, np)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&dp)?;
            p.may_link(&src)?;
            p.vfs.ov.link(&src, &dp, &dn)?;
            crate::inotify::created(&dp, &dn, false);
            crate::inotify::attrib(&src);
            ok(0)
        }
        88 | 266 => {
            let (target, d, np) = if nr == 88 {
                (a[0], AT_FDCWD as u64, a[1])
            } else {
                (a[0], a[1], a[2])
            };
            let target = p.path_arg(target)?;
            let (parent, name, exists) = p.new_parent_of(d, np)?;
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
        90 | 91 | 268 | 452 => {
            let fl = if nr == 452 { a[3] as u32 } else { 0 };
            if fl & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                return Err(EINVAL);
            }
            let (comps, mode) = match nr {
                90 => (p.ov_comps(AT_FDCWD as u64, a[0], true, false)?, a[1]),
                91 => (p.fd_comps(a[0])?, a[1]),
                _ => {
                    let follow = fl & AT_SYMLINK_NOFOLLOW == 0;
                    let empty = fl & AT_EMPTY_PATH != 0;
                    if !follow && p.stat_at(a[0], a[1], fl)?.st_mode & S_IFMT == S_IFLNK {
                        return Err(EOPNOTSUPP); // symlinks have no mode of their own
                    }
                    (p.ov_comps(a[0], a[1], follow, empty)?, a[2])
                }
            };
            let bits = p.chmod_bits(&comps, mode as u32)?;
            p.vfs
                .ov
                .set_meta(&comps, |i| i.mode = (i.mode & S_IFMT) | bits)?;
            crate::inotify::attrib(&comps);
            ok(0)
        }
        92 | 93 | 94 | 260 => {
            let (comps, uid, gid) = match nr {
                92 | 94 => (
                    p.ov_comps(AT_FDCWD as u64, a[0], nr == 92, false)?,
                    a[1] as u32,
                    a[2] as u32,
                ),
                93 => (p.fd_comps(a[0])?, a[1] as u32, a[2] as u32),
                _ => {
                    let fl = a[4] as u32;
                    (
                        p.ov_comps(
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
            let kill = p.chown_check(&comps, uid, gid)?;
            p.vfs.ov.set_meta(&comps, |i| {
                if let Some(m) = kill {
                    i.mode = m;
                }
                if uid != u32::MAX {
                    i.uid = uid;
                }
                if gid != u32::MAX {
                    i.gid = gid;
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
            ok(0)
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
                uptime: crate::timer::mono().as_secs() as i64,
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
            let (r, e) = (a[0] as u32, a[1] as u32);
            let s = if r != u32::MAX || e != u32::MAX {
                if e != u32::MAX { e } else { u32::MAX }
            } else {
                u32::MAX
            };
            c.set(nr == 114, [r, e, s])?;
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
        122 => ok(p.cred.lock().unwrap().uid[1]), // setfsuid: returns old fsuid (= euid)
        123 => ok(p.cred.lock().unwrap().gid[1]),
        141 | 203 | 324 => ok(0), // setpriority sched_setaffinity membarrier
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
        135 => ok(0), // personality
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
        140 => ok(20),
        143 | 145 => ok(0), // sched_getparam (priority 0) / sched_getscheduler (SCHED_OTHER)
        // sched_get_priority_max/min: SCHED_FIFO (1) / SCHED_RR (2) span 1..=99
        146 => ok(if matches!(a[0], 1 | 2) { 99 } else { 0 }),
        147 => ok(if matches!(a[0], 1 | 2) { 1 } else { 0 }),
        142 | 144 => {
            // sched_setparam(pid, param) / sched_setscheduler(pid, policy, param):
            // normal policies with priority 0 are allowed; real-time needs
            // CAP_SYS_NICE, which Docker does not grant.
            let (policy, param) = if nr == 144 { (a[1], a[2]) } else { (0, a[1]) };
            let prio: i32 = read_val(m, param)?;
            match policy & !0x4000_0000 {
                // SCHED_RESET_ON_FORK masked
                0 | 3 | 5 if prio == 0 => ok(0),
                0 | 3 | 5 => Err(EINVAL),
                1 | 2 => Err(EPERM),
                _ => Err(EINVAL),
            }
        }
        // mount/umount2/pivot_root/unshare/setns need CAP_SYS_ADMIN: Docker's
        // default profile answers EPERM (callers such as unshare(1) expect that).
        155 | 165 | 166 | 272 | 308 => Err(EPERM),
        157 => match a[0] {
            // PR_SET_NAME names the calling thread; the process comm (ps, pidof,
            // /proc/<pid>/comm) is the main thread's (B-G18).
            // shortcut: no /proc/<pid>/task/<tid>/comm, and a new thread starts with the
            // process comm rather than its creator's name.
            15 => {
                let name: Vec<u8> = cstr(m, a[1], 16)?.into_iter().take(15).collect();
                if crate::current_tid() == p.pid {
                    *p.comm.lock().unwrap() = name;
                    crate::proctab::update(p);
                } else {
                    THREAD_COMM.set(Some((p.epoch.load(Ordering::SeqCst), name)));
                }
                ok(0)
            }
            16 => {
                let mut c = match THREAD_COMM.take() {
                    Some((ep, n)) if ep == p.epoch.load(Ordering::SeqCst) => {
                        THREAD_COMM.set(Some((ep, n.clone())));
                        n
                    }
                    _ => p.comm.lock().unwrap().clone(),
                };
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
            4 | 36 => ok(0), // SET_DUMPABLE, CHILD_SUBREAPER
            3 => ok(1),      // GET_DUMPABLE
            7 => ok(p.cred.lock().unwrap().caps.keep as u64),
            8 if a[1] <= 1 => {
                p.cred.lock().unwrap().caps.keep = a[1] == 1;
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
            38 if a[1] == 1 => {
                p.cred.lock().unwrap().caps.nnp = true; // one-way, kept over fork/exec
                ok(0)
            }
            39 => ok(p.cred.lock().unwrap().caps.nnp as u64),
            21 => ok(crate::seccomp::mode() as u64),
            22 => match a[1] {
                1 => crate::seccomp::strict().map(|_| Flow::Ret(0)),
                2 => seccomp_filter(p, 0, a[2]),
                _ => Err(EINVAL),
            },
            // GET/SET_SECUREBITS (libcap-ng needs it). shortcut: only SECBIT_KEEP_CAPS exists.
            27 => ok((p.cred.lock().unwrap().caps.keep as u64) << 4),
            28 => {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.eff & CAP_SETPCAP == 0 || a[1] & !0x10 != 0 {
                    return Err(EPERM);
                }
                k.keep = a[1] != 0;
                ok(0)
            }
            29 => ok(0),     // SET_TIMERSLACK
            30 => ok(50000), // GET_TIMERSLACK (ns)
            // PR_CAP_AMBIENT: shortcut: no ambient set; RAISE fails, the rest are empty.
            47 => match a[1] {
                1 | 3 | 4 => ok(0),
                2 => Err(EPERM),
                _ => Err(EINVAL),
            },
            _ => Err(EINVAL),
        },
        158 => match a[0] {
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
            _ => Err(EINVAL),
        },
        191..=193 => {
            let name = cstr(m, a[1], 255)?;
            let node = xattr_node(p, nr - 191, a[0])?;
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
            let node = xattr_node(p, nr - 194, a[0])?;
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
        188..=190 | 197..=199 => Err(EOPNOTSUPP),
        201 => {
            let t = now().as_secs();
            if a[0] != 0 {
                write_val(m, a[0], &t)?;
            }
            ok(t)
        }
        202 => futex(p, a),
        204 => {
            let n = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(1024);
            let size = n.div_ceil(64) * 8;
            if (a[1] as usize) < size {
                return Err(EINVAL);
            }
            let mut mask = vec![0u8; size];
            for i in 0..n {
                mask[i / 8] |= 1 << (i % 8);
            }
            write(m, a[2], &mask)?;
            ok(size)
        }
        217 => p.getdents64(a[0], a[1], a[2]),
        218 => {
            crate::set_clear_tid(a[0]);
            ok(crate::current_tid())
        }
        228 => {
            let d = match a[0] as u32 {
                CLOCK_REALTIME | CLOCK_REALTIME_COARSE => now(),
                CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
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
            };
            write_val(m, a[1], &ts(d))?;
            ok(0)
        }
        229 => {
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
            let d = read_ts(p, a[2])?;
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
        257 => p.openat(a[0], a[1], a[2] as u32, a[3] as u32),
        262 => {
            let s = p.stat_at(a[0], a[1], a[3] as u32)?;
            write_val(m, a[2], &s)?;
            ok(0)
        }
        332 => {
            let s = p.stat_at(a[0], a[1], a[2] as u32)?;
            write_val(m, a[4], &stat_to_statx(&s))?;
            ok(0)
        }
        235 | 261 | 280 => {
            // utimes / futimesat (timeval) or utimensat (timespec)
            if nr == 280 {
                let comps = p.ov_comps(a[0], a[1], a[3] as u32 & AT_SYMLINK_NOFOLLOW == 0, true)?;
                p.set_times(&comps, a[2])
            } else {
                let (d, pp, tv) = if nr == 235 {
                    (AT_FDCWD as u64, a[0], a[1])
                } else {
                    (a[0], a[1], a[2])
                };
                let comps = p.ov_comps(d, pp, true, false)?;
                if tv == 0 {
                    return p.set_times(&comps, 0);
                }
                let t: [Timeval; 2] = read_val(m, tv)?;
                p.may_own(&comps)?;
                p.vfs.ov.set_meta(&comps, |i| {
                    (i.mtime, i.mtime_nsec) = (t[1].tv_sec, t[1].tv_usec as u32 * 1000)
                })?;
                crate::inotify::attrib(&comps);
                ok(0)
            }
        }
        273 => ok(0),
        213 | 291 => {
            if nr == 291 && a[0] as u32 & !O_CLOEXEC != 0 {
                return Err(EINVAL);
            }
            let f = OpenFile::new(FileKind::Epoll(Default::default()), O_RDWR);
            ok(p.fds
                .lock()
                .unwrap()
                .insert(f, nr == 291 && a[0] as u32 & O_CLOEXEC != 0)?)
        }
        233 => {
            let (ep, op, fd) = (p.fd(a[0])?, a[1], a[2] as i32);
            let FileKind::Epoll(e) = &ep.kind else {
                return Err(EINVAL);
            };
            let target = p.fd(fd as u64)?;
            if Arc::ptr_eq(&ep, &target) {
                return Err(EINVAL);
            }
            // files without a poll method (regular files, dirs, /dev/null|zero|full,
            // stdio redirected from a disk file) cannot be watched: EPERM, which
            // libuv & co. use to pick a fallback. (/proc files stay allowed: some,
            // like mountinfo, are pollable.)
            let disk_stdio = matches!(&target.kind, FileKind::Stdio(s)
                // SAFETY: GetFileType on our own std handle.
                if unsafe { windows_sys::Win32::Storage::FileSystem::GetFileType(crate::vfs::std_handle(*s)) }
                    == windows_sys::Win32::Storage::FileSystem::FILE_TYPE_DISK);
            if op == 1
                && (disk_stdio
                    || matches!(
                        target.kind,
                        FileKind::Host { .. }
                            | FileKind::Empty { .. }
                            | FileKind::Dir { .. }
                            | FileKind::Dev(Dev::Null | Dev::Zero | Dev::Full)
                    ))
            {
                return Err(EPERM);
            }
            match op {
                1 | 3 => {
                    let ev: [u32; 3] = read_val(&p.mem, a[3])?; // struct epoll_event is packed: u32 + u64
                    let data = ev[1] as u64 | (ev[2] as u64) << 32;
                    let m = e.interest.lock().unwrap();
                    if op == 1 && m.get(&fd).is_some_and(|i| i.file.strong_count() > 0) {
                        return Err(EEXIST);
                    }
                    if op == 3 && !m.contains_key(&fd) {
                        return Err(ENOENT);
                    }
                    drop(m);
                    e.insert(fd, &target, ev[0], data);
                }
                2 => {
                    let gone = e.interest.lock().unwrap().remove(&fd);
                    gone.ok_or(ENOENT)?;
                }
                _ => return Err(EINVAL),
            }
            ok(0)
        }
        232 | 281 | 441 => {
            let old = if nr == 232 { None } else { swap_mask(p, a[4])? };
            let r = (|| -> R<Flow> {
                let (ep, evs, max) = (p.fd(a[0])?, a[1], a[2] as i32);
                let FileKind::Epoll(e) = &ep.kind else {
                    return Err(EINVAL);
                };
                if max <= 0 {
                    return Err(EINVAL);
                }
                let timeout = if nr == 441 {
                    if a[3] == 0 {
                        None
                    } else {
                        Some(read_ts(p, a[3])?)
                    }
                } else {
                    (a[3] as i32 >= 0).then(|| Duration::from_millis(a[3] as i32 as u64))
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
                    let rec = [*ev, *data as u32, (*data >> 32) as u32];
                    write_val(m, evs + i as u64 * 12, &rec)?;
                }
                ok(ready.len())
            })();
            restore_mask(old, &r);
            r
        }
        284 | 290 => {
            let fl = if nr == 290 { a[1] as u32 } else { 0 };
            let e = crate::events::EventFd {
                count: std::sync::Mutex::new(a[0] as u32 as u64),
                semaphore: fl & 1 != 0,
            };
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
            if mask & 0xfff == 0 {
                return Err(EINVAL);
            }
            let key = match p.lookup(AT_FDCWD, &path, mask & IN_DONT_FOLLOW == 0)? {
                Target::Ov { node, .. } => {
                    if mask & IN_ONLYDIR != 0 && !node.inode.is_dir() {
                        return Err(ENOTDIR);
                    }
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
            ok(0)
        }
        285 => {
            // fallocate: mode 0 extends (sparse), KEEP_SIZE is a no-op; holes/zero-range unsupported.
            let f = p.fd(a[0])?;
            match a[1] {
                0 => match &f.kind {
                    FileKind::Host { file, .. } if f.writable() => {
                        let end = a[2].checked_add(a[3]).ok_or(EFBIG)?;
                        let cur = file
                            .metadata()
                            .map_err(|e| engine_vfs::overlay::io_errno(&e))?
                            .len();
                        if end > cur {
                            return truncate(&f, end);
                        }
                        ok(0)
                    }
                    FileKind::Host { .. } => Err(EBADF),
                    _ => Err(ENODEV),
                },
                1 => ok(0),
                _ => Err(EOPNOTSUPP),
            }
        }
        302 => prlimit(p, a[0] as u32, a[1], a[2], a[3]),
        309 => {
            for at in [a[0], a[1]] {
                if at != 0 {
                    write_val(m, at, &0u32)?;
                }
            }
            ok(0)
        }
        // seccomp(op, flags, args): strict, filter, GET_ACTION_AVAIL, GET_NOTIF_SIZES
        317 => match a[0] {
            0 if a[1] != 0 || a[2] != 0 => Err(EINVAL),
            0 => crate::seccomp::strict().map(|_| Flow::Ret(0)),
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
        318 => {
            let n = a[1].min(1 << 25) as usize;
            ok(fill(m, a[0], n, false, |b| {
                getrandom(b);
                Ok(b.len())
            })?)
        }
        436 => {
            let mut t = p.fds.lock().unwrap();
            let hi = (a[1] as usize).min(t.fds.len().saturating_sub(1));
            for fd in a[0] as usize..=hi {
                if let Some(slot) = t.fds.get_mut(fd) {
                    if a[2] & 4 != 0 {
                        if let Some(e) = slot.as_mut() {
                            e.cloexec = true;
                        }
                    } else if let Some(e) = slot.take() {
                        crate::locks::fd_closed(&e.file);
                    }
                }
            }
            ok(0)
        }
        _ => {
            if p.strace || std::env::var_os("WINLINUX_WARN").is_some() {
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
    if flags & CLONE_VM == 0 {
        return Err(EINVAL);
    }
    crate::rlimit::check_nproc(p)?;
    let tid = p.next_tid.fetch_add(1, Ordering::Relaxed);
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
    p.spawn_thread(c, tid, clear)?;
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
    // shortcut: set_tid, CLONE_INTO_CGROUP (1<<33) and CLONE_CLEAR_SIGHAND (1<<32) are
    // EINVAL, until a workload needs them (glibc and musl use none).
    if flags >> 32 != 0 || f(8) != 0 || f(9) != 0 || f(10) != 0 {
        return Err(EINVAL);
    }
    // exit_signal is a separate field here; it must be a signal and absent for threads.
    if flags & 0xff != 0 || exit_sig > 64 {
        return Err(EINVAL);
    }
    if (stack == 0) != (stack_size == 0) {
        return Err(EINVAL);
    }
    let newsp = stack.wrapping_add(stack_size);
    if flags & crate::fork::CLONE_THREAD != 0 {
        if exit_sig != 0 || flags & CLONE_PIDFD != 0 {
            return Err(EINVAL);
        }
        return ok(clone_thread(p, ctx, [flags, newsp, ptid, ctid, tls, 0])?);
    }
    // shortcut: the child's exit signal is always SIGCHLD, until a non-SIGCHLD parent notice is needed.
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

thread_local! {
    /// prctl(PR_SET_NAME) of a non-main thread, tagged with the exec epoch.
    static THREAD_COMM: std::cell::Cell<Option<(u32, Vec<u8>)>> = const { std::cell::Cell::new(None) };
}

fn futex(p: &Process, a: [u64; 6]) -> R<Flow> {
    use crate::futex::Cross;
    use std::sync::atomic::AtomicU32;
    let (addr, op, val) = (a[0], a[1] as u32, a[2] as u32);
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    slice_mut(&p.mem, addr, 4)?;
    // SAFETY: the 4-byte aligned word is mapped writable (checked above); guest threads
    // access it atomically as well.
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
    let shared = |addr: u64| -> Option<Cross> {
        let offset = p.mem.shared_offset(addr).filter(|_| op & 128 == 0)?;
        let table = crate::futex_shared::table(&p.hostname);
        Some(Cross { table, offset })
    };
    // Second futex word at a[4] (requeue, wake_op, requeue_pi), checked writable.
    let word2 = || -> R<&AtomicU32> {
        if a[4] & 3 != 0 {
            return Err(EINVAL);
        }
        slice_mut(&p.mem, a[4], 4)?;
        // SAFETY: aligned and mapped writable (checked above), accessed atomically.
        Ok(unsafe { AtomicU32::from_ptr(a[4] as *mut u32) })
    };
    // PI owner check: a private futex's owner tid must be one of our threads.
    let alive = |t: u32| p.gthreads.lock().unwrap().contains_key(&t);
    let owner_alive =
        |cross: Option<Cross>| cross.is_none().then_some(&alive as &dyn Fn(u32) -> bool);
    match op & 0x7f {
        0 | 9 => {
            let bitset = if op & 0x7f == 9 { a[5] as u32 } else { !0 };
            let deadline = if op & 0x7f == 0 && a[3] != 0 {
                crate::signal::deadline(Some(read_ts(p, a[3])?)) // FUTEX_WAIT: relative
            } else {
                abs_deadline(realtime)?
            };
            p.futex.wait(
                addr,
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
            let n = p.futex.wake(addr, val, bitset);
            ok(Cross::wake_more(shared(addr), n, val))
        }
        3 | 4 => {
            word2()?;
            let cmp = (op & 0x7f == 4).then_some(a[5] as u32);
            let n = p.futex.requeue(addr, word, cmp, val, a[4], a[3] as u32)?;
            // waiters in other processes are woken instead of moved
            let all = val.saturating_add(a[3] as u32);
            ok(Cross::wake_more(shared(addr), n, all))
        }
        5 => {
            let n2 = a[3] as u32;
            let n = p
                .futex
                .wake_op(addr, val, a[4], word2()?, n2, a[5] as u32)?;
            let n = Cross::wake_more(shared(addr), n, val.saturating_add(n2));
            ok(Cross::wake_more(shared(a[4]), n, val.saturating_add(n2)))
        }
        // LOCK_PI (absolute CLOCK_REALTIME timeout), TRYLOCK_PI, LOCK_PI2 (clock per flag)
        6 | 8 | 13 => {
            let deadline = abs_deadline(op & 0x7f == 6 || realtime)?;
            let cross = shared(addr);
            p.futex.lock_pi(
                addr,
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
            p.futex.unlock_pi(addr, word)?;
            Cross::wake_more(shared(addr), 0, 1);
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
                .wait(addr, word, val, deadline, !0, &intr, shared(addr))?;
            p.futex.lock_pi(
                a[4],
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
            ok(p.futex.requeue(addr, word, Some(a[5] as u32), n, a[4], 0)?)
        }
        _ => Err(ENOSYS),
    }
}

fn truncate(f: &OpenFile, len: u64) -> R<Flow> {
    match &f.kind {
        FileKind::Host {
            file,
            node,
            comps,
            quota,
        } if f.writable() => {
            crate::rlimit::check_fsize(len)?;
            if let Some(q) = quota {
                q.resize(f.size(), len)?;
            }
            file.set_len(len)
                .map_err(|e| engine_vfs::overlay::io_errno(&e))?;
            crate::inotify::event_at(crate::inotify::IN_MODIFY, comps, node.st_ino(), false);
            ok(0)
        }
        FileKind::Dir { .. } => Err(EISDIR),
        _ => Err(EINVAL),
    }
}

/// Node for the xattr calls: variant 0 = path (follow), 1 = lpath, 2 = fd.
fn xattr_node(p: &Process, variant: u64, arg: u64) -> R<engine_vfs::Node> {
    if variant == 2 {
        return match &p.fd(arg)?.kind {
            FileKind::Host { node, .. }
            | FileKind::Empty { node, .. }
            | FileKind::Dir {
                node: Some(node), ..
            } => Ok(node.clone()),
            _ => Err(ENODATA),
        };
    }
    let path = p.path_arg(arg)?;
    match p.lookup(AT_FDCWD, &path, variant == 0)? {
        Target::Ov { node, .. } => Ok(node),
        Target::OvMissing { .. } => Err(ENOENT),
        Target::Virt { .. } => Err(EOPNOTSUPP),
    }
}

/// PR_SET_PDEATHSIG: a thread waits for the parent process to exit, then sends
/// the signal to ourselves through our own mailbox (same path as kill()).
/// shortcut: Linux fires when the parent *thread* that forked us exits; we
/// watch the whole parent process (they differ only for multi-threaded parents).
fn watch_parent_death(p: &Arc<Process>) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    let Some(parent) = crate::proctab::get(crate::proctab::ppid(p)) else {
        return;
    };
    // SAFETY: synchronize-only handle, closed by the watcher.
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent.winpid) } as usize;
    if h == 0 {
        return; // already gone: Linux does not signal retroactively
    }
    let weak = Arc::downgrade(p);
    std::thread::spawn(move || {
        // SAFETY: our handle, waited on then closed.
        unsafe {
            WaitForSingleObject(h as _, INFINITE);
            CloseHandle(h as _);
        }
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
pub(crate) fn swap_mask(p: &Process, ptr: u64) -> R<Option<u64>> {
    if ptr == 0 {
        return Ok(None);
    }
    let tmp: u64 = read_val(&p.mem, ptr)?;
    let old = crate::signal::mask();
    crate::signal::set_mask(tmp);
    Ok(Some(old))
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

/// fsync/fdatasync: FlushFileBuffers on the host file (durability for databases).
pub(crate) fn fsync(f: &OpenFile, data_only: bool) -> R<()> {
    if let FileKind::Host { file, .. } = &f.kind
        && f.writable()
    {
        let r = if data_only {
            file.sync_data()
        } else {
            file.sync_all()
        };
        r.map_err(|e| engine_vfs::overlay::io_errno(&e))?;
    }
    Ok(())
}

/// SECCOMP_SET_MODE_FILTER (seccomp(2) and PR_SET_SECCOMP): needs no_new_privs or
/// CAP_SYS_ADMIN; `uprog` is a struct sock_fprog.
fn seccomp_filter(p: &Process, flags: u64, uprog: u64) -> R<Flow> {
    // TSYNC, LOG, SPEC_ALLOW, TSYNC_ESRCH; NEW_LISTENER (8) is not supported
    if flags & !(1 | 2 | 4 | 16) != 0 {
        return Err(EINVAL);
    }
    let caps = p.cred.lock().unwrap().caps;
    if !caps.nnp && caps.eff & (1 << 21) == 0 {
        return Err(EACCES);
    }
    let m = &p.mem;
    let len = read_val::<u16>(m, uprog)? as usize;
    let ptr = read_val::<u64>(m, uprog + 8)?;
    if len == 0 || len > 4096 {
        return Err(EINVAL);
    }
    let prog = crate::guest::copy(m, ptr, len * 8)?;
    crate::seccomp::install(&prog)?;
    ok(0)
}
