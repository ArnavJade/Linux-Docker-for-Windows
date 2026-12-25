//! truncate and ftruncate.
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::{Flow, Process, R, memory};
use engine_abi::errno::*;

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
