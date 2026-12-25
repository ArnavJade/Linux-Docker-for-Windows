//! Names in directories: mkdir, mknod, link, symlink, readlink, rename, unlink.
use crate::guest::write;
use crate::sys::ok;
use crate::vfs::{Target, VNode};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_vfs::inode::{Data, Inode};
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
    pub(crate) fn readlinkat(&self, dirfd: u64, pathp: u64, buf: u64, size: u64) -> R<Flow> {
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
}

/// mkdir (83), mkdirat (258)
pub(crate) fn sys_mkdir(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

pub(crate) fn sys_mknod(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

/// link (86), linkat (265)
pub(crate) fn sys_link(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

/// symlink (88), symlinkat (266)
pub(crate) fn sys_symlink(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

/// rename (82), renameat (264), renameat2 (316)
pub(crate) fn sys_rename(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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
    let under =
        |a: &[Vec<u8>], n: &Vec<u8>, b: &[Vec<u8>]| b.starts_with(a) && b.get(a.len()) == Some(n);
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

/// rmdir (84), unlink (87), unlinkat (263)
pub(crate) fn sys_unlink(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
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

pub(crate) fn sys_name_to_handle_at(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    p.stat_at(a[0], a[1], AT_SYMLINK_NOFOLLOW)?;
    Err(EOPNOTSUPP)
}
