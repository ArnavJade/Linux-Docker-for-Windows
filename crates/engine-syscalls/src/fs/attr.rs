//! chmod, chown and the utime calls: mode, owner and times of a file.
use crate::clock::now;
use crate::guest::read_val;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile, Target, VNode};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{Timespec, Timeval};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

impl Process {
    /// Is this a chmod or chown by path of something that keeps no owner and no mode here,
    /// though Linux lets one change them: a device of /dev, or a pipe or stdio stream
    /// (`/dev/stdout`)?
    pub(crate) fn ownerless(&self, nr: u64, a: &[u64; 6]) -> bool {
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

/// Files of the kernel that keep no owner and no mode here.
pub(crate) fn no_owner(f: &OpenFile) -> bool {
    use FileKind::*;
    // an open FIFO has those of its name
    f.fifo.get().is_none() && matches!(f.kind, Pipe(_) | Stdio(_) | Dev(_) | Pty(_))
}

/// chmod (90), fchmod (91), fchmodat (268), fchmodat2 (452)
pub(crate) fn sys_chmod(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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
        && (p.fd(a[0])?.seals.as_ref()).is_some_and(|s| s.get() & crate::memfd::SEAL_EXEC != 0)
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

/// chown (92), fchown (93), lchown (94), fchownat (260)
pub(crate) fn sys_chown(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

pub(crate) fn sys_utime(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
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
