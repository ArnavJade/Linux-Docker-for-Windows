//! stat and its relatives: statx, access, statfs.
use crate::vfs::{Dev, FileKind, OpenFile, Target, VNode, join, virt_stat};
use crate::{Process, R};
use engine_abi::Stat;
use engine_abi::errno::*;
use engine_abi::flags::*;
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
}
