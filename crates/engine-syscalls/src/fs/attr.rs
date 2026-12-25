//! chmod, chown and the utime calls: mode, owner and times of a file.
use crate::clock::now;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile, Target, VNode};
use crate::{Flow, Process, R};
use engine_abi::Timespec;
use engine_abi::errno::*;
use engine_abi::flags::*;

const UTIME_NOW: i64 = 0x3fff_ffff;
pub(crate) const UTIME_OMIT: i64 = 0x3fff_fffe;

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

    pub(crate) fn set_times(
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
