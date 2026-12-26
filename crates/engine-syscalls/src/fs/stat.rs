//! stat and its relatives: statx, access, statfs.
use crate::guest::write_val;
use crate::sys::ok;
use crate::vfs::{Dev, FileKind, OpenFile, Target, VNode, join, stat_to_statx, virt_stat};
use crate::{Flow, Process, R};
use engine_abi::Stat;
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_vfs::inode::Inode;
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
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
            FileKind::Unix(_)
            | FileKind::Socket(_)
            | FileKind::Netlink(_)
            | FileKind::Packet(_) => {
                let mut s = virt_stat(&self.file_path(f), &VNode::File(Vec::new()));
                s.st_mode = S_IFSOCK
                    | match &f.kind {
                        FileKind::Unix(u) => u.mode.load(Ordering::Relaxed),
                        _ => 0o777,
                    };
                match &f.kind {
                    FileKind::Unix(u) => s.st_ino = u.ino(),
                    FileKind::Socket(k) => s.st_ino = k.ino(),
                    FileKind::Packet(k) => s.st_ino = k.sock.ino(),
                    _ => {}
                }
                s
            }
            FileKind::Epoll(_)
            | FileKind::EventFd(_)
            | FileKind::TimerFd(_)
            | FileKind::PidFd(_)
            | FileKind::Inotify(_)
            | FileKind::Uring(_)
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

    /// Does the file that access() asks for lie on a read-only mount?
    /// shortcut: not asked for a descriptor (AT_EMPTY_PATH)
    fn on_read_only(&self, dirfd: u64, pathp: u64, flags: u32) -> R<bool> {
        if pathp == 0 {
            return Ok(false);
        }
        let path = self.path_arg(pathp)?;
        if path.is_empty() {
            return Ok(false);
        }
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        Ok(match self.lookup(dirfd as i32, &path, follow)? {
            Target::Ov { comps, .. } => self.vfs.ov.read_only(&comps),
            Target::OvMissing { .. } => false,
            Target::Virt { path, .. } => read_only_path(&path),
        })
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
}

/// stat (4), lstat (6)
pub(crate) fn sys_stat(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let s = p.stat_at(
        AT_FDCWD as u64,
        a[0],
        if nr == 6 { AT_SYMLINK_NOFOLLOW } else { 0 },
    )?;
    write_val(m, a[1], &s)?;
    ok(0)
}

pub(crate) fn sys_fstat(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let s = p.fstat_file(&*p.fd(a[0])?);
    write_val(m, a[1], &s)?;
    ok(0)
}

pub(crate) fn sys_newfstatat(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // NOFOLLOW, NO_AUTOMOUNT, EMPTY_PATH, the statx sync types
    if a[3] as u32 & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0 {
        return Err(EINVAL);
    }
    let s = p.stat_at(a[0], a[1], a[3] as u32)?;
    write_val(m, a[2], &s)?;
    ok(0)
}

pub(crate) fn sys_statx(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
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

/// access (21), faccessat (269), faccessat2 (439)
pub(crate) fn sys_access(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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
    // real ids unless faccessat2(AT_EACCESS)
    let c = match p.cred.lock().unwrap() {
        c if flags & AT_EACCESS != 0 => c.clone(),
        c => c.for_access(),
    };
    c.may(&i, mode as u32)?;
    // last: may it be written at all? A device, pipe or socket may, wherever it lies
    let kind = i.mode & S_IFMT;
    if mode as u32 & crate::perm::MAY_WRITE != 0
        && matches!(kind, S_IFREG | S_IFDIR | S_IFLNK)
        && p.on_read_only(dirfd, pathp, flags)?
    {
        return Err(EROFS);
    }
    ok(0)
}

/// Docker mounts these read-only.
pub(crate) fn read_only_path(path: &[u8]) -> bool {
    let below = |d: &[u8]| {
        path.strip_prefix(d)
            .is_some_and(|r| matches!(r, [] | [b'/', ..]))
    };
    below(b"/sys") || below(b"/proc/sys")
}

/// statfs (137), fstatfs (138)
pub(crate) fn sys_statfs(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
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
            FileKind::Unix(_)
            | FileKind::Socket(_)
            | FileKind::Netlink(_)
            | FileKind::Packet(_) => (0x534F_434B, 0, 0),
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
