//! Files and directories of the container, as its setup and `chroot` make them.
use crate::vfs::{self, Target, VNode};
use crate::{Process, R, proctab};
use engine_abi::errno::*;

impl Process {
    /// mkdir -p in the overlay (bypassing virtual mounts), for container setup.
    pub fn ensure_dir(&self, comps: &[&[u8]], mode: u32) -> R<()> {
        for i in 0..comps.len() {
            let parent: Vec<Vec<u8>> = comps[..i].iter().map(|c| c.to_vec()).collect();
            let dir = self.vfs.ov.walk(&parent)?;
            if self.vfs.ov.lookup(&dir, comps[i])?.is_none() {
                let mut ino = engine_vfs::inode::Inode::dir(mode);
                ino.mtime = vfs::now_secs();
                self.create(&parent, comps[i], ino)?;
            }
        }
        Ok(())
    }

    /// (euid, egid): the owner of files this process creates.
    /// shortcut: a setgid parent directory's group is not inherited.
    pub fn owner(&self) -> (u32, u32) {
        let c = self.cred.lock().unwrap();
        (c.fs_id(false), c.fs_id(true))
    }

    /// Creates an overlay node owned by this process's euid/egid.
    pub fn create(
        &self,
        parent: &[Vec<u8>],
        name: &[u8],
        mut i: engine_vfs::inode::Inode,
    ) -> R<engine_vfs::Node> {
        (i.uid, i.gid) = self.owner();
        let dir = i.is_dir();
        let n = self.vfs.ov.create(parent, name, i)?;
        crate::inotify::created(parent, name, dir);
        Ok(n)
    }

    /// Creates or truncates a container file and writes `data` (resolv.conf etc.), but
    /// never a file of the host: with `-v FILE:/etc/hosts` the container sees the user's.
    pub fn put_file(&self, path: &[u8], data: &[u8]) -> R<()> {
        use engine_abi::flags::{O_TRUNC, O_WRONLY};
        let f = match self.vfs.resolve(&[], path, true, &|| self.proc_info())? {
            Target::Ov { comps, .. } if self.vfs.ov.mount_of(&comps).is_some() => return Ok(()),
            Target::Ov { comps, node } => self.vfs.open_node(comps, node, O_WRONLY | O_TRUNC)?,
            Target::OvMissing { parent, .. } if self.vfs.ov.mount_of(&parent).is_some() => {
                return Ok(());
            }
            Target::OvMissing { parent, name } => {
                let node = self
                    .vfs
                    .create_file(&parent, &name, 0o644, 0, self.owner())?;
                let mut comps = parent;
                comps.push(name);
                self.vfs.open_node(comps, node, O_WRONLY)?
            }
            Target::Virt { .. } => return Err(EROFS),
        };
        f.write(data, Some(0))?;
        Ok(())
    }

    pub fn set_cwd(&self, path: &[u8]) -> R<()> {
        match self.lookup(engine_abi::flags::AT_FDCWD, path, true)? {
            Target::Ov { comps, node } if node.inode.is_dir() => {
                self.may(&node.inode, crate::perm::MAY_EXEC)?;
                *self.cwd.lock().unwrap() = comps
            }
            Target::Virt {
                path,
                node: VNode::Dir(_),
            } => *self.cwd.lock().unwrap() = engine_vfs::overlay::split(&path).collect(),
            Target::OvMissing { .. } => return Err(ENOENT),
            _ => return Err(ENOTDIR),
        }
        proctab::update(self);
        Ok(())
    }

    /// chroot(2)
    pub fn set_root(&self, path: &[u8]) -> R<()> {
        match self.lookup(engine_abi::flags::AT_FDCWD, path, true)? {
            Target::Ov { comps, node } if node.inode.is_dir() => {
                self.may(&node.inode, crate::perm::MAY_EXEC)?;
                if !self.cred.lock().unwrap().cap(crate::perm::CAP_SYS_CHROOT) {
                    return Err(EPERM);
                }
                *self.root.lock().unwrap() = comps;
                proctab::update(self);
                Ok(())
            }
            Target::OvMissing { .. } => Err(ENOENT),
            _ => Err(ENOTDIR),
        }
    }
}
