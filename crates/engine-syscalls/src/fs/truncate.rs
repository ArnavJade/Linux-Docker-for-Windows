//! truncate and ftruncate.
use crate::perm::MAY_WRITE;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R, memory};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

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

pub(crate) fn sys_truncate(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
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
