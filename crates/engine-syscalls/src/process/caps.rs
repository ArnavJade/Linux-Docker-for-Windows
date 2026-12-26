//! Capability sets and credentials.
use crate::R;
use engine_abi::errno::EPERM;

/// Docker's default capability set (bit n = CAP_n).
pub const DOCKER_CAPS: u64 = 0xa80425fb;
/// The names of the capabilities, by number.
pub const CAP_NAMES: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];
/// CAP_LAST_CAP (CAP_CHECKPOINT_RESTORE) on current kernels.
pub const CAP_LAST: u64 = 40;
pub const CAP_SETPCAP: u64 = 1 << 8;

/// Capability sets, keepcaps and no_new_privs; root starts with Docker's set.
/// shortcut: no ambient set, no file capabilities (security.capability) on exec, and
/// only prctl/capset/uid changes consult them, until C1 permission checks exist.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Caps {
    pub eff: u64,
    pub perm: u64,
    pub inh: u64,
    pub bnd: u64,
    /// The ambient set.
    pub amb: u64,
    /// Securebits: `SEC_*` and their locks (the bit above each).
    pub sec: u32,
    pub nnp: bool,
    /// The set the container was made with (--cap-add, --cap-drop, --privileged).
    pub container: u64,
}

impl Caps {
    /// Root's, in a container made with the set `c`.
    pub fn of(c: u64) -> Caps {
        Caps {
            eff: c,
            perm: c,
            inh: 0,
            bnd: c,
            amb: 0,
            sec: 0,
            nnp: false,
            container: c,
        }
    }
}

impl Default for Caps {
    fn default() -> Self {
        Caps::of(DOCKER_CAPS)
    }
}

pub const SEC_NOROOT: u32 = 1;
pub const SEC_NO_SETUID_FIXUP: u32 = 1 << 2;
pub const SEC_KEEP_CAPS: u32 = 1 << 4;
pub const SEC_NO_AMBIENT_RAISE: u32 = 1 << 6;

/// [real, effective, saved] uid and gid + supplementary groups.
#[derive(Default, Clone, Debug, PartialEq)]
pub struct Cred {
    pub uid: [u32; 3],
    pub gid: [u32; 3],
    pub groups: Vec<u32>,
    pub caps: Caps,
    /// setfsuid, setfsgid: the ids files are accessed with. None = the effective ones, as
    /// after every change of those.
    pub fs: [Option<u32>; 2],
}

impl Cred {
    /// What other processes see of it (/proc/PID/status, capget), for the process table.
    pub fn save(&self) -> Vec<u8> {
        let k = &self.caps;
        let caps = [k.eff, k.perm, k.inh, k.bnd, k.amb].map(|c| [c as u32, (c >> 32) as u32]);
        (self.uid.iter().chain(&self.gid))
            .chain(&[self.fs_id(false), self.fs_id(true)])
            .chain(caps.as_flattened())
            .chain(&self.groups)
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }

    /// The reverse of `save`; the table may have cut off the last groups.
    pub fn load(b: &[u8]) -> Cred {
        let words = b.as_chunks::<4>().0;
        let mut v = words.iter().map(|w| u32::from_le_bytes(*w));
        let mut next = || v.next().unwrap_or(0);
        let [uid, gid] = std::array::from_fn(|_| std::array::from_fn(|_| next()));
        let fs = std::array::from_fn(|_| Some(next()));
        let mut set = || next() as u64 | (next() as u64) << 32;
        let caps = Caps {
            eff: set(),
            perm: set(),
            inh: set(),
            bnd: set(),
            amb: set(),
            ..Default::default()
        };
        Cred {
            uid,
            gid,
            groups: v.collect(),
            caps,
            fs,
        }
    }

    /// CAP_SETGID / CAP_SETUID.
    pub fn may_set(&self, gid: bool) -> bool {
        self.caps.eff & (if gid { 1 << 6 } else { 1 << 7 }) != 0
    }

    /// setres[ug]id semantics: u32::MAX = unchanged; unprivileged callers may only
    /// pick among their current real/effective/saved ids.
    pub fn set(&mut self, gid: bool, new: [u32; 3]) -> R<()> {
        let privileged = self.may_set(gid);
        let old = self.uid;
        let cur = if gid { &mut self.gid } else { &mut self.uid };
        if !privileged && new.iter().any(|&v| v != u32::MAX && !cur.contains(&v)) {
            return Err(EPERM);
        }
        for (c, v) in cur.iter_mut().zip(new) {
            if v != u32::MAX {
                *c = v;
            }
        }
        self.fs[gid as usize] = None;
        if !gid {
            self.uid_changed(old);
        }
        Ok(())
    }

    /// The user (group with `gid`) id files are accessed with.
    pub fn fs_id(&self, gid: bool) -> u32 {
        self.fs[gid as usize].unwrap_or(if gid { self.gid[1] } else { self.uid[1] })
    }

    /// setfsuid/setfsgid: the old id; an id the caller may not take changes nothing.
    pub fn set_fs(&mut self, gid: bool, new: u32) -> u32 {
        /// CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, LINUX_IMMUTABLE, MKNOD
        const FILES: u64 = 0x0800_021f;
        let old = self.fs_id(gid);
        let mine = if gid { self.gid } else { self.uid };
        if new == u32::MAX || !(self.may_set(gid) || mine.contains(&new) || new == old) {
            return old;
        }
        self.fs[gid as usize] = Some(new);
        if !gid && old == 0 && new != 0 {
            self.caps.eff &= !FILES;
        } else if !gid && old != 0 && new == 0 {
            self.caps.eff |= self.caps.perm & FILES;
        }
        old
    }

    /// setreuid/setregid: without the capability the real id may become the real or
    /// effective one, the effective id any of the three. The saved id follows the
    /// effective one if the real one is set or the effective one is not the old real one.
    pub fn set_re(&mut self, gid: bool, r: u32, e: u32) -> R<()> {
        let old = if gid { self.gid } else { self.uid };
        if !self.may_set(gid)
            && (r != u32::MAX && !old[..2].contains(&r) || e != u32::MAX && !old.contains(&e))
        {
            return Err(EPERM);
        }
        let follows = r != u32::MAX || e != u32::MAX && e != old[0];
        let before = self.uid;
        let now = if gid { &mut self.gid } else { &mut self.uid };
        if r != u32::MAX {
            now[0] = r;
        }
        if e != u32::MAX {
            now[1] = e;
        }
        if follows {
            now[2] = now[1];
        }
        self.fs[gid as usize] = None;
        if !gid {
            self.uid_changed(before);
        }
        Ok(())
    }

    /// capabilities(7) "Effect of user ID changes on capabilities".
    fn uid_changed(&mut self, old: [u32; 3]) {
        let c = &mut self.caps;
        if c.sec & SEC_NO_SETUID_FIXUP != 0 {
            return;
        }
        if old.contains(&0) && !self.uid.contains(&0) {
            c.amb = 0;
            if c.sec & SEC_KEEP_CAPS == 0 {
                (c.perm, c.eff) = (0, 0);
            }
        }
        if old[1] == 0 && self.uid[1] != 0 {
            c.eff = 0;
        } else if old[1] != 0 && self.uid[1] == 0 {
            c.eff = c.perm;
        }
    }

    /// execve: root gets its bounding set (+ inheritable), others lose everything
    /// (no file caps, see Caps); keepcaps is cleared.
    pub fn exec(&mut self) {
        let c = &mut self.caps;
        // a set-user/group-ID program gets no ambient capabilities
        if self.uid[1] != self.uid[0] || self.gid[1] != self.gid[0] {
            c.amb = 0;
        }
        let root = c.sec & SEC_NOROOT == 0;
        if root && (self.uid[0] == 0 || self.uid[1] == 0) {
            c.perm = c.inh | c.bnd;
            c.eff = if self.uid[1] == 0 { c.perm } else { c.amb };
        } else {
            c.perm = c.amb;
            c.eff = c.amb;
        }
        c.sec &= !SEC_KEEP_CAPS;
        self.fs = [None; 2];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn others_see_the_same_credentials() {
        let mut c = Cred {
            uid: [1, 2, 3],
            gid: [4, 5, 6],
            groups: (0..100).collect(),
            ..Default::default()
        };
        (c.caps.eff, c.caps.inh, c.caps.amb) = (1 << 40 | 1, 1 << 33, 1 << 10);
        let (b, resolved) = (c.save(), [Some(2), Some(5)]);
        let want = Cred {
            fs: resolved,
            ..c.clone()
        };
        assert_eq!(Cred::load(&b), want);
        // as much as the table has room for
        let part = Cred::load(&b[..256]);
        assert_eq!((part.caps, part.fs), (c.caps, resolved));
        assert_eq!(part.groups[..], c.groups[..part.groups.len()]);
        assert_eq!(part.groups.len(), 46);
        assert_eq!(Cred::load(&[]).uid, [0; 3]);
    }
}
