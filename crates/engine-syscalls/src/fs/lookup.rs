//! Path lookup.
use crate::vfs::{FileKind, Target};
use crate::{Process, R, moves, perm};
use engine_abi::errno::*;

impl Process {
    /// Resolves `path` relative to `dirfd` (AT_FDCWD = cwd).
    pub fn lookup(&self, dirfd: i32, path: &[u8], follow: bool) -> R<Target> {
        self.lookup_resolve(dirfd, path, follow, 0)
    }

    /// `lookup` under the `resolve` bits of openat2.
    pub fn lookup_resolve(&self, dirfd: i32, path: &[u8], follow: bool, resolve: u64) -> R<Target> {
        use engine_vfs::overlay::{RESOLVE_BENEATH, RESOLVE_IN_ROOT};
        if path.is_empty() {
            return Err(ENOENT);
        }
        moves::catch_up(self);
        // a scoped walk starts at `dirfd` even for an absolute path, and may not leave it
        let scoped = resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) != 0;
        let base = if path[0] == b'/' && !scoped {
            Vec::new()
        } else if dirfd == engine_abi::flags::AT_FDCWD {
            self.cwd.lock().unwrap().clone()
        } else {
            let f = self.fds.lock().unwrap().get(dirfd)?;
            match &f.kind {
                FileKind::Dir { .. } => f.comps().unwrap_or_default(),
                _ => return Err(ENOTDIR),
            }
        };
        // The guard must be gone before the walk: proc_info() (virtual /proc, /dev
        // lookups) locks `cred` again. (Shadowing a guard does not drop it.)
        let (c, uid) = {
            let g = self.cred.lock().unwrap();
            let c = (!g.cap(crate::perm::CAP_DAC_OVERRIDE)).then(|| g.clone());
            (c, g.fs_id(false))
        };
        use engine_vfs::inode::Inode;
        let may = |dir: &Inode, link: Option<&Inode>| match (link, &c) {
            (Some(l), _) => perm::may_follow(uid, dir, l),
            (None, Some(c)) => c.may(dir, perm::MAY_EXEC),
            (None, None) => Ok(()),
        };
        let root = match scoped {
            true => base.clone(),
            false => self.root.lock().unwrap().clone(),
        };
        let info = || self.proc_info();
        self.vfs
            .resolve_as(&root, &base, path, follow, &info, &may, resolve)
    }
}
