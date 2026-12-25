//! Names in directories: mkdir, mknod, link, symlink, readlink, rename, unlink.
use crate::guest::write;
use crate::sys::ok;
use crate::vfs::{Target, VNode};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;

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
