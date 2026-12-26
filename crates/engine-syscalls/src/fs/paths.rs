//! From the arguments of a call to the file: descriptors, paths, the parent and name of a path.
use crate::guest::path as gpath;
use crate::vfs::{FileKind, OpenFile, Target, VNode};
use crate::{Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::Arc;

impl Process {
    pub(crate) fn fd(&self, fd: u64) -> R<Arc<OpenFile>> {
        if fd as i32 == crate::uring::HELD
            && let Some(f) = crate::uring::held()
        {
            return Ok(f);
        }
        self.fds.lock().unwrap().get(fd as i32)
    }

    pub(crate) fn path_arg(&self, addr: u64) -> R<Vec<u8>> {
        gpath(&self.mem, addr)
    }

    /// The overlay object of an fd (as it is now), for fchmod/fchown/futimens.
    pub(crate) fn fd_node(&self, fd: u64) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        self.file_node(&*self.fd(fd)?)
    }

    /// The file behind a /proc/<pid>/fd link; another process's takes ptrace access.
    pub(crate) fn link_file(&self, (pid, fd): crate::vfs::FdRef) -> R<Arc<OpenFile>> {
        if pid == 0 {
            return self.fd(fd as u64);
        }
        let i = crate::proctab::get(pid).ok_or(ENOENT)?;
        if !crate::procself::may_access(self, &i) {
            return Err(EACCES);
        }
        crate::procask::file(self, pid, fd as u64)
    }

    pub(crate) fn file_node(&self, f: &OpenFile) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        if let Some((comps, node)) = f.fifo.get() {
            let live = self.vfs.ov.refresh(comps, node);
            return Ok((comps.clone(), live.unwrap_or_else(|| node.clone())));
        }
        match &f.kind {
            FileKind::Host { node, .. }
            | FileKind::Empty { node, .. }
            | FileKind::Dir {
                node: Some(node), ..
            } => {
                let comps = f.comps().unwrap_or_default();
                let live = self.vfs.ov.refresh(&comps, node);
                Ok((comps, live.unwrap_or_else(|| node.clone())))
            }
            _ => Err(EPERM),
        }
    }

    /// Overlay object for (dirfd, path) for metadata updates; virtual files refuse.
    pub(crate) fn ov_node(
        &self,
        dirfd: u64,
        pathp: u64,
        follow: bool,
        empty_ok: bool,
    ) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
        let path = if pathp == 0 {
            Vec::new()
        } else {
            self.path_arg(pathp)?
        };
        if path.is_empty() && empty_ok {
            if dirfd as i32 == AT_FDCWD {
                let comps = self.cwd.lock().unwrap().clone();
                let node = self.vfs.ov.walk(&comps)?;
                return Ok((comps, node));
            }
            return self.fd_node(dirfd);
        }
        match self.lookup(dirfd as i32, &path, follow)? {
            Target::Ov { comps, node } => Ok((comps, node)),
            Target::OvMissing { .. } => Err(ENOENT),
            // /proc/self/fd/N: glibc's fchmodat/fchownat on an O_PATH descriptor
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } if follow => self.file_node(&*self.link_file(fd)?),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// (parent, name) of a path whose last component must be in the overlay.
    pub(crate) fn parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        let path = self.path_arg(pathp)?;
        let found = self.lookup(dirfd as i32, &path, false);
        match found.map_err(|e| self.sys_is_ro(dirfd, &path, e))? {
            Target::Ov { mut comps, .. } => {
                let name = comps.pop().ok_or(EBUSY)?;
                Ok((comps, name, true))
            }
            Target::OvMissing { parent, name } => Ok((parent, name, false)),
            Target::Virt { .. } => Err(EPERM),
        }
    }

    /// A path that ends in "." or ".." names a directory by what is in it, so there is no
    /// name to create, remove or rename: 1 or 2, else 0. Errors of the walk come first.
    pub(crate) fn dot_end(&self, dirfd: u64, pathp: u64) -> R<u8> {
        let path = self.path_arg(pathp)?;
        let dots = match path.rsplit(|&b| b == b'/').find(|c| !c.is_empty()) {
            Some(b".") => 1,
            Some(b"..") => 2,
            _ => return Ok(0),
        };
        self.lookup(dirfd as i32, &path, false)?;
        Ok(dots)
    }

    /// `parent_of` for a path about to be created: a virtual entry already exists.
    pub(crate) fn new_parent_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        if self.dot_end(dirfd, pathp)? != 0 {
            return Err(EEXIST);
        }
        self.parent_of(dirfd, pathp)
            .map_err(|e| if e == EPERM { EEXIST } else { e })
    }

    /// `new_parent_of` for what is not a directory: "name/" names none.
    pub(crate) fn new_name_of(&self, dirfd: u64, pathp: u64) -> R<(Vec<Vec<u8>>, Vec<u8>, bool)> {
        let found = self.new_parent_of(dirfd, pathp)?;
        if !found.2 && self.path_arg(pathp)?.ends_with(b"/") {
            return Err(ENOENT);
        }
        Ok(found)
    }

    /// /sys is mounted read-only: a name that is not there cannot be made.
    pub(crate) fn sys_is_ro(&self, dirfd: u64, path: &[u8], e: i32) -> i32 {
        let dir = path.rsplitn(2, |&b| b == b'/').nth(1).unwrap_or(b"");
        if e == ENOENT
            && path.starts_with(b"/sys/")
            && matches!(
                self.lookup(dirfd as i32, dir, true),
                Ok(Target::Virt { .. })
            )
        {
            EROFS
        } else {
            e
        }
    }
}
