//! DAC permission checks (C1): Linux `generic_permission` with the capability
//! overrides Docker's default set grants root (DAC_OVERRIDE, FOWNER, CHOWN...).
//! Checks run in the syscall layer; the overlay stays credential-agnostic and the
//! engine's own writes (put_file) are exempt. `WINLINUX_NO_DAC=1` turns every
//! check off (escape hatch).
//! shortcut: no search (x) check on the directories a path traverses yet; it
//! needs a hook in the path walk (Overlay::resolve), see HANDOFF C1.
use crate::{Cred, Process, R};
use engine_abi::errno::*;
use engine_vfs::inode::Inode;

pub const MAY_EXEC: u32 = 1;
pub const MAY_WRITE: u32 = 2;
pub const MAY_READ: u32 = 4;
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_SETFCAP: u32 = 31;
pub const CAP_WAKE_ALARM: u32 = 35;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

fn disabled() -> bool {
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| std::env::var_os("WINLINUX_NO_DAC").is_some_and(|v| v == "1"))
}

impl Cred {
    pub fn cap(&self, c: u32) -> bool {
        disabled() || self.caps.eff >> c & 1 != 0
    }

    pub fn in_group(&self, g: u32) -> bool {
        self.fs_id(true) == g || self.groups.contains(&g)
    }

    pub fn owns(&self, i: &Inode) -> bool {
        disabled() || self.fs_id(false) == i.uid
    }

    /// `generic_permission`: one class (owner, group, other) decides, then caps.
    pub fn may(&self, i: &Inode, mask: u32) -> R<()> {
        let mode = i.mode;
        let uid = self.fs_id(false);
        // a list whose mask is empty gives nothing
        let listed = || engine_vfs::acl::allows(i, uid, |g| self.in_group(g), mask);
        let bits = if uid == i.uid {
            mode >> 6
        } else if mode & 0o070 != 0
            && let Some(yes) = listed()
        {
            yes as u32 * 7
        } else if self.in_group(i.gid) {
            mode >> 3
        } else {
            mode
        };
        if mask & !bits & 7 == 0 || disabled() {
            return Ok(());
        }
        let dir = mode & S_IFMT == S_IFDIR;
        // DAC_OVERRIDE: everything, but exec of a file only if some x bit is set.
        if self.cap(CAP_DAC_OVERRIDE) && (dir || mask & MAY_EXEC == 0 || mode & 0o111 != 0) {
            return Ok(());
        }
        // DAC_READ_SEARCH: read files, read and search directories.
        let rs = if dir { MAY_READ | MAY_EXEC } else { MAY_READ };
        if mask & !rs == 0 && self.cap(CAP_DAC_READ_SEARCH) {
            return Ok(());
        }
        Err(EACCES)
    }

    /// The credentials access(2) checks with: real ids; root's effective caps
    /// become its permitted set, everyone else's are cleared.
    pub fn for_access(&self) -> Cred {
        let mut c = self.clone();
        c.uid[1] = c.uid[0];
        c.gid[1] = c.gid[0];
        c.fs = [None; 2];
        c.caps.eff = if c.uid[0] == 0 { c.caps.perm } else { 0 };
        c
    }
}

/// fs.protected_symlinks=1: in a sticky directory that everybody may write to, only one's own
/// links and those of the directory's owner are followed. No capability overrides this.
pub fn may_follow(uid: u32, dir: &Inode, link: &Inode) -> R<()> {
    const OPEN: u32 = S_ISVTX | 0o002;
    if link.uid == uid || dir.mode & OPEN != OPEN || dir.uid == link.uid || disabled() {
        return Ok(());
    }
    Err(EACCES)
}

/// Mask an open(2) needs on an existing file.
pub fn open_mask(flags: u32) -> u32 {
    use engine_abi::flags::*;
    if flags & O_PATH != 0 {
        return 0;
    }
    let m = match flags & O_ACCMODE {
        O_RDONLY => MAY_READ,
        O_WRONLY => MAY_WRITE,
        _ => MAY_READ | MAY_WRITE,
    };
    if flags & O_TRUNC != 0 {
        m | MAY_WRITE
    } else {
        m
    }
}

impl Process {
    fn creds(&self) -> crate::cred::Guard<'_> {
        self.cred.lock().unwrap()
    }

    pub fn may(&self, i: &Inode, mask: u32) -> R<()> {
        self.creds().may(i, mask)
    }

    /// Add or remove entries in directory `dir`: write + search on it.
    pub fn may_dir(&self, dir: &[Vec<u8>]) -> R<()> {
        let c = self.creds();
        if c.cap(CAP_DAC_OVERRIDE) {
            return Ok(());
        }
        c.may(&self.vfs.ov.walk(dir)?.inode, MAY_WRITE | MAY_EXEC)
    }

    /// Remove (or rename away / replace) `dir/name`: `may_dir` + the sticky rule
    /// (only the file's or the directory's owner, or CAP_FOWNER).
    pub fn may_delete(&self, dir: &[Vec<u8>], name: &[u8]) -> R<()> {
        let c = self.creds();
        if c.cap(CAP_DAC_OVERRIDE) && c.cap(CAP_FOWNER) {
            return Ok(());
        }
        let d = self.vfs.ov.walk(dir)?.inode;
        c.may(&d, MAY_WRITE | MAY_EXEC)?;
        if d.mode & S_ISVTX != 0 && !c.cap(CAP_FOWNER) && !c.owns(&d) {
            let mut p = dir.to_vec();
            p.push(name.to_vec());
            if !c.owns(&self.vfs.ov.walk(&p)?.inode) {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    /// May the caller change the owner (`owner`) or the mode of what is not its own?
    pub fn may_change_any(&self, owner: bool) -> R<()> {
        let c = self.creds();
        let may = c.cap(if owner { CAP_CHOWN } else { CAP_FOWNER });
        may.then_some(()).ok_or(EPERM)
    }

    /// chmod and explicit utimes: the owner or CAP_FOWNER (EPERM).
    pub fn may_own(&self, i: &Inode) -> R<()> {
        let c = self.creds();
        if c.owns(i) || c.cap(CAP_FOWNER) {
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    /// chmod: new mode bits; S_ISGID is dropped when the caller is not in the
    /// file's group and lacks CAP_FSETID (as Linux does).
    pub fn chmod_bits(&self, i: &Inode, mode: u32) -> R<u32> {
        self.may_own(i)?;
        let c = self.creds();
        let mut m = mode & 0o7777;
        if !c.in_group(i.gid) && !c.cap(CAP_FSETID) {
            m &= !S_ISGID;
        }
        Ok(m)
    }

    /// chown: changing the owner needs CAP_CHOWN; the owner may change the group
    /// to one of its own groups. Returns the mode with set-id bits cleared (Linux
    /// clears them on any chown of a non-directory).
    pub fn chown_check(&self, i: &Inode, uid: u32, gid: u32) -> R<Option<u32>> {
        let c = self.creds();
        if uid != u32::MAX && !(c.owns(i) && uid == i.uid) && !c.cap(CAP_CHOWN) {
            return Err(EPERM);
        }
        if gid != u32::MAX && !(c.owns(i) && (gid == i.gid || c.in_group(gid))) && !c.cap(CAP_CHOWN)
        {
            return Err(EPERM);
        }
        let dir = i.mode & S_IFMT == S_IFDIR;
        if dir || (uid == u32::MAX && gid == u32::MAX) {
            return Ok(None);
        }
        let mut m = i.mode & !S_ISUID;
        if m & 0o010 != 0 {
            m &= !S_ISGID;
        }
        Ok((m != i.mode).then_some(m))
    }

    /// utimensat with NULL / UTIME_NOW: owner, CAP_FOWNER or write access.
    pub fn may_touch(&self, i: &Inode) -> R<()> {
        let c = self.creds();
        if c.owns(i) || c.cap(CAP_FOWNER) {
            return Ok(());
        }
        c.may(i, MAY_WRITE)
    }

    /// link(2) source with fs.protected_hardlinks=1 (Docker hosts): owner,
    /// CAP_FOWNER, or a regular non-set-id file the caller can read and write.
    pub fn may_link(&self, i: &Inode) -> R<()> {
        let c = self.creds();
        if c.owns(i) || c.cap(CAP_FOWNER) {
            return Ok(());
        }
        let setid = i.mode & S_ISUID != 0 || i.mode & (S_ISGID | 0o010) == S_ISGID | 0o010;
        if i.is_reg() && !setid && c.may(i, MAY_READ | MAY_WRITE).is_ok() {
            return Ok(());
        }
        Err(EPERM)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(mode: u32, uid: u32, gid: u32) -> Inode {
        Inode {
            mode: 0o100000 | mode,
            uid,
            gid,
            ..Default::default()
        }
    }

    fn user(uid: u32, gid: u32, groups: &[u32]) -> Cred {
        let mut c = Cred {
            uid: [uid; 3],
            gid: [gid; 3],
            groups: groups.to_vec(),
            ..Default::default()
        };
        if uid != 0 {
            c.caps.eff = 0;
            c.caps.perm = 0;
        }
        c
    }

    #[test]
    fn classes_and_caps() {
        let (root, u, g) = (user(0, 0, &[]), user(1000, 1000, &[]), user(1001, 50, &[7]));
        let f = file(0o640, 1000, 7);
        assert!(u.may(&f, MAY_READ | MAY_WRITE).is_ok());
        assert_eq!(u.may(&f, MAY_EXEC), Err(EACCES));
        assert!(g.may(&f, MAY_READ).is_ok()); // supplementary group
        assert_eq!(g.may(&f, MAY_WRITE), Err(EACCES));
        assert_eq!(user(2, 2, &[]).may(&f, MAY_READ), Err(EACCES));
        // owner class decides alone: owner denied even though "other" allows
        assert_eq!(u.may(&file(0o077, 1000, 1000), MAY_READ), Err(EACCES));
        // root: DAC_OVERRIDE, but exec needs some x bit
        assert!(root.may(&file(0o000, 5, 5), MAY_READ | MAY_WRITE).is_ok());
        assert_eq!(root.may(&file(0o644, 5, 5), MAY_EXEC), Err(EACCES));
        assert!(root.may(&file(0o100, 5, 5), MAY_EXEC).is_ok());
        let dir = Inode {
            mode: 0o040000,
            ..Default::default()
        };
        assert!(root.may(&dir, MAY_EXEC | MAY_WRITE).is_ok());
        assert_eq!(u.may(&dir, MAY_EXEC), Err(EACCES));
        // access(2) of a setuid-root process (real uid 1000) uses the real ids
        let mut s = root.clone();
        s.uid[0] = 1000;
        assert_eq!(
            s.for_access().may(&file(0o600, 0, 0), MAY_READ),
            Err(EACCES)
        );
        assert_eq!(
            open_mask(engine_abi::flags::O_WRONLY | engine_abi::flags::O_TRUNC),
            MAY_WRITE
        );
    }
}
