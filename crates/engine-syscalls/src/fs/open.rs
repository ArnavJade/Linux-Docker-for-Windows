//! open, openat, openat2, creat.
use crate::guest::read_val;
use crate::sys::ok;
use crate::vfs::{Dev, FileKind, OpenFile, Target, VNode, virt_stat};
use crate::{Flow, Process, R, memory};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Not a Linux errno: the file was replaced while it was opened (`openat`).
const REPLACED: i32 = -1225;

impl Process {
    /// openat2(dirfd, path, struct open_how {flags, mode, resolve}, size).
    pub(crate) fn openat2(&self, dirfd: u64, pathp: u64, how: u64, size: u64) -> R<Flow> {
        const VALID_FLAGS: u64 = 0x7f_ffc3;
        const TMPFILE: u64 = 0o20000000;
        const RESOLVE_CACHED: u64 = 0x20;
        if size < 24 {
            return Err(EINVAL);
        }
        if size > 4096 {
            return Err(E2BIG);
        }
        let [flags, mode, resolve]: [u64; 3] = read_val(&self.mem, how)?;
        // a longer struct of a newer kernel is fine as long as we miss nothing
        if crate::guest::copy(&self.mem, how + 24, size as usize - 24)?
            .iter()
            .any(|&b| b != 0)
        {
            return Err(E2BIG);
        }
        let has = |f: u32| flags & f as u64 != 0;
        let creat = has(O_CREAT) || flags & TMPFILE != 0;
        let path_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
        if flags & !VALID_FLAGS != 0
            || resolve & !0x3f != 0
            || resolve & 0x18 == 0x18
            || mode & !if creat { 0o7777 } else { 0 } != 0
            || has(O_PATH) && flags & !(path_flags as u64) != 0
            || has(O_CREAT) && has(O_DIRECTORY)
        {
            return Err(EINVAL);
        }
        if resolve & RESOLVE_CACHED != 0 && (creat || has(O_TRUNC)) {
            return Err(EAGAIN);
        }
        self.openat(dirfd, pathp, flags as u32, mode as u32, resolve)
    }

    pub(crate) fn openat(
        &self,
        dirfd: u64,
        pathp: u64,
        flags: u32,
        mode: u32,
        resolve: u64,
    ) -> R<Flow> {
        for _ in 0..200 {
            match self.open_once(dirfd, pathp, flags, mode, resolve) {
                Err(REPLACED) => std::thread::sleep(std::time::Duration::from_millis(1)),
                r => return r,
            }
        }
        Err(EIO)
    }

    fn open_once(&self, dirfd: u64, pathp: u64, flags: u32, mode: u32, resolve: u64) -> R<Flow> {
        let path = self.path_arg(pathp)?;
        // O_PATH ignores every other flag but these
        let flags = match flags & O_PATH {
            0 => flags,
            _ => flags & (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC),
        };
        // __O_TMPFILE, the bit of O_TMPFILE that is not O_DIRECTORY
        if flags & (O_TMPFILE & !O_DIRECTORY) != 0 {
            return crate::files::tmpfile(self, dirfd, &path, flags, mode);
        }
        // a 64-bit kernel sets O_LARGEFILE on every open(2), and F_GETFL shows it
        let flags = flags | if flags & O_PATH == 0 { O_LARGEFILE } else { 0 };
        let creat = flags & O_CREAT != 0;
        let excl = creat && flags & O_EXCL != 0;
        let follow = flags & O_NOFOLLOW == 0 && !excl;
        let found = self.lookup_resolve(dirfd as i32, &path, follow, resolve);
        let found = found.map_err(|e| match creat {
            true => self.sys_is_ro(dirfd, &path, e),
            false => e,
        });
        let file = match found? {
            Target::Ov { comps, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if node.inode.is_symlink() && flags & O_DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                if node.inode.is_symlink() && flags & O_PATH == 0 {
                    return Err(ELOOP);
                }
                self.may(&node.inode, crate::perm::open_mask(flags))?;
                if flags & O_NOATIME != 0 {
                    self.may_own(&node.inode)?;
                }
                let ours = node.layer != engine_vfs::hostfs::HOST;
                match memory::open_node(self, comps, node, flags) {
                    // Replaced or unlinked since the lookup: the name says what it is now.
                    // We may do as we like to files of ours, so EACCES is no answer.
                    Err(ENOENT | EACCES) if ours => return Err(REPLACED),
                    r => r?,
                }
            }
            Target::OvMissing { parent, name } => {
                if !creat {
                    return Err(ENOENT);
                }
                if path.ends_with(b"/") {
                    return Err(EISDIR);
                }
                self.may_dir(&parent)?;
                let umask = self.umask.load(Ordering::Relaxed);
                let made = (self.vfs).create_file(&parent, &name, mode, umask, self.owner());
                let node = match made {
                    // another process created it since the lookup: plain O_CREAT opens it
                    Err(EEXIST) if !excl => return self.openat(dirfd, pathp, flags, mode, resolve),
                    r => r?,
                };
                let mut comps = parent;
                comps.push(name);
                self.vfs.open_node(comps, node, flags & !O_TRUNC)?
            }
            Target::Virt {
                node: VNode::FdLink(fd, _),
                ..
            } => {
                let f = self.link_file(fd)?;
                if flags & O_NOFOLLOW != 0 && flags & O_PATH == 0 {
                    return Err(ELOOP);
                }
                if flags & O_DIRECTORY != 0 && !matches!(f.kind, FileKind::Dir { .. }) {
                    return Err(ENOTDIR);
                }
                let socket = matches!(
                    f.kind,
                    FileKind::Socket(_)
                        | FileKind::Unix(_)
                        | FileKind::Netlink(_)
                        | FileKind::Packet(_)
                );
                if socket && flags & O_PATH == 0 {
                    return Err(ENXIO);
                }
                // the file behind /proc/self/fd/N is opened anew, with these flags
                if f.seals.is_some() && flags & O_PATH == 0 {
                    crate::memfd::reopen(self, &f, flags)?
                } else if flags & O_PATH == 0
                    && let Ok((comps, node)) = self.file_node(&f)
                {
                    if node.inode.is_symlink() {
                        return Err(ELOOP);
                    }
                    self.may(&node.inode, crate::perm::open_mask(flags))?;
                    memory::open_node(self, comps, node, flags)?
                } else {
                    // shortcut: a pipe, terminal or device keeps its description and flags
                    f
                }
            }
            Target::Virt { path, node } => {
                if excl {
                    return Err(EEXIST);
                }
                if flags & O_DIRECTORY != 0 && !matches!(node, VNode::Dir(_)) {
                    return Err(ENOTDIR);
                }
                if matches!(node, VNode::File(_)) && flags & O_PATH == 0 {
                    let write = flags & (O_ACCMODE | O_TRUNC) != 0;
                    // Docker mounts them read-only
                    if write && (path.starts_with(b"/sys/") || path.starts_with(b"/proc/sys/")) {
                        return Err(EROFS);
                    }
                    let s = virt_stat(&path, &node);
                    let i = engine_vfs::inode::Inode {
                        mode: s.st_mode,
                        uid: s.st_uid,
                        gid: s.st_gid,
                        ..Default::default()
                    };
                    self.may(&i, crate::perm::open_mask(flags))?;
                }
                self.open_virt(path, node, flags)?
            }
        };
        ok(self
            .fds
            .lock()
            .unwrap()
            .insert(file, flags & O_CLOEXEC != 0)?)
    }

    /// Opens a virtual node; ptys and /dev/tty depend on the container and session.
    fn open_virt(&self, path: Vec<u8>, node: VNode, flags: u32) -> R<Arc<OpenFile>> {
        use crate::pty::{Pty, ctty_of, open_slave};
        let pty = match node {
            VNode::Ptmx => Pty::create(&self.hostname)?,
            VNode::Pts(n) => open_slave(self, n, flags & O_NOCTTY != 0)?,
            // /dev/tty of a session whose controlling terminal is a pty
            VNode::Dev(Dev::Tty) if path == b"/dev/tty" => {
                match ctty_of(&self.hostname, crate::proctab::my_ids(self).1) {
                    Some(n) => {
                        let mut t = Pty::attach(&self.hostname, n, false, false)?;
                        t.ctty = true;
                        t
                    }
                    None => return self.vfs.open_virt(path, node, flags),
                }
            }
            _ => return self.vfs.open_virt(path, node, flags),
        };
        Ok(OpenFile::new(FileKind::Pty(pty), flags))
    }
}

/// creat(path, mode) = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
pub(crate) fn sys_creat(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    p.openat(
        AT_FDCWD as u64,
        a[0],
        O_CREAT | O_WRONLY | O_TRUNC,
        a[1] as u32,
        0,
    )
}
