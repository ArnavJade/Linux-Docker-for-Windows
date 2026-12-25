//! getdents, and the directories a process stands in: cwd and root.
use crate::guest::write;
use crate::perm::MAY_EXEC;
use crate::sys::ok;
use crate::vfs::{FileKind, join};
use crate::{Flow, Process, R};
use engine_abi::DIRENT64_NAME_OFFSET;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::Arc;

impl Process {
    /// getdents64 and, with `old`, getdents: d_type in the last byte of the record.
    pub(crate) fn getdents(&self, fd: u64, buf: u64, count: u64, old: bool) -> R<Flow> {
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
}

pub(crate) fn sys_getcwd(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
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

pub(crate) fn sys_chdir(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let path = p.path_arg(a[0])?;
    p.set_cwd(&path)?;
    ok(0)
}

pub(crate) fn sys_fchdir(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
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

pub(crate) fn sys_chroot(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let path = p.path_arg(a[0])?;
    p.set_root(&path)?;
    ok(0)
}
