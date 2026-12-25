//! Linux syscall personality on top of engine-cpu (execution) and engine-vfs (rootfs).
//! One `Process` = one container init process (fork/threads arrive in S3).
#[path = "fs/aio.rs"]
pub mod aio;
pub mod arm64;
#[path = "fs/attr.rs"]
mod attr;
#[path = "net/bridge.rs"]
pub mod bridge;
#[path = "proc/cgroup.rs"]
pub mod cgroup;
#[path = "time/clock.rs"]
mod clock;
#[path = "process/clone.rs"]
mod clone;
#[path = "process/cred.rs"]
mod cred;
#[path = "net/dest.rs"]
mod dest;
#[path = "fs/dirs.rs"]
mod dirs;
#[path = "net/errqueue.rs"]
mod errqueue;
#[path = "fs/eventfd.rs"]
mod eventfd;
#[path = "fs/events.rs"]
pub mod events;
#[path = "fs/fcntl.rs"]
mod fcntl;
#[path = "fs/files.rs"]
mod files;
#[path = "process/fork.rs"]
pub mod fork;
#[path = "fs/fpos.rs"]
pub mod fpos;
#[path = "ipc/futex.rs"]
pub mod futex;
#[path = "ipc/futex_call.rs"]
mod futex_call;
#[path = "ipc/futex_shared.rs"]
pub mod futex_shared;
pub mod guest;
#[path = "net/icmp.rs"]
pub mod icmp;
#[path = "fs/inotify.rs"]
pub mod inotify;
#[path = "fs/ioctl.rs"]
mod ioctl;
#[path = "fs/locks.rs"]
pub mod locks;
#[path = "fs/memfd.rs"]
mod memfd;
pub mod memory;
#[path = "fs/moves.rs"]
mod moves;
#[path = "ipc/mqueue.rs"]
pub mod mqueue;
#[path = "fs/names.rs"]
mod names;
pub mod net;
#[path = "net/netlink.rs"]
pub mod netlink;
#[path = "fs/open.rs"]
mod open;
#[path = "fs/paths.rs"]
mod paths;
#[path = "fs/perm.rs"]
pub mod perm;
#[path = "process/pidfd.rs"]
pub mod pidfd;
#[path = "ipc/pipe.rs"]
pub mod pipe;
#[path = "fs/poll.rs"]
mod poll;
#[path = "net/ports.rs"]
pub mod ports;
#[path = "proc/procask.rs"]
mod procask;
#[path = "process/procctl.rs"]
pub mod procctl;
#[path = "proc/procfs.rs"]
pub mod procfs;
#[path = "proc/procnet.rs"]
mod procnet;
#[path = "proc/procself.rs"]
pub mod procself;
#[path = "process/proctab.rs"]
pub mod proctab;
#[path = "process/ptrace.rs"]
pub mod ptrace;
#[path = "fs/pty.rs"]
pub mod pty;
#[path = "fs/relay.rs"]
pub mod relay;
#[path = "ipc/ring.rs"]
pub mod ring;
#[path = "process/rlimit.rs"]
pub mod rlimit;
#[path = "process/rusage.rs"]
pub mod rusage;
#[path = "process/sched.rs"]
mod sched;
#[path = "process/seccomp.rs"]
pub mod seccomp;
#[path = "process/seccomp_profile.rs"]
pub mod seccomp_profile;
#[path = "process/session.rs"]
mod session;
#[path = "memory/shm.rs"]
pub mod shm;
#[path = "net/shutdown.rs"]
mod shutdown;
#[path = "signal/sigbox.rs"]
pub mod sigbox;
#[path = "signal/sigcalls.rs"]
mod sigcalls;
pub mod signal;
#[path = "signal/sigsend.rs"]
pub mod sigsend;
#[path = "net/sockopt.rs"]
mod sockopt;
#[path = "fs/splice.rs"]
pub mod splice;
#[path = "fs/stat.rs"]
mod stat;
mod strace;
pub mod sys;
#[path = "proc/sysinfo.rs"]
mod sysinfo;
#[path = "ipc/sysvipc.rs"]
pub mod sysvipc;
#[path = "ipc/sysvshm.rs"]
pub mod sysvshm;
#[path = "net/tcp.rs"]
mod tcp;
#[path = "time/timer.rs"]
pub mod timer;
#[path = "fs/truncate.rs"]
mod truncate;
#[path = "fs/tty.rs"]
pub mod tty;
#[path = "net/udp.rs"]
mod udp;
#[path = "net/unix.rs"]
pub mod unix;
#[path = "fs/vfs.rs"]
pub mod vfs;
#[path = "process/wait.rs"]
mod wait;
pub mod waiter;
#[path = "process/window.rs"]
mod window;
#[path = "fs/xattr.rs"]
mod xattr;

use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_abi::flags::{
    AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID, PROT_EXEC, PROT_READ, PROT_WRITE,
};
pub use engine_cpu::ThreadCtx;
use engine_cpu::a64::{self, Arm64Backend};
use engine_cpu::elf::{self, brk_base_after, build_stack, load_elf};
use engine_cpu::mem::FileId;
use engine_cpu::section::Object;
use engine_cpu::{CpuBackend, CpuStopReason, GuestMemory, NativeRewriterBackend};
use engine_vfs::Overlay;
use engine_vfs::overlay::Comps;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use vfs::{FdTable, FileKind, OpenFile, ProcInfo, Stdio, Target, VNode, Vfs, join};

pub type R<T> = Result<T, i32>;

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

pub struct Signals {
    pub actions: [KSigaction; 65],
}

pub struct Process {
    pub mem: Arc<GuestMemory>,
    pub cpu: Box<dyn CpuBackend>,
    pub vfs: Vfs,
    pub fds: Mutex<FdTable>,
    pub cwd: Mutex<Comps>,
    /// chroot(2) directory (canonical; empty = the container's root).
    pub root: Mutex<Comps>,
    pub exe: Mutex<Vec<u8>>,
    pub cmdline: Mutex<Vec<u8>>,
    pub comm: Mutex<Vec<u8>>,
    /// The envp of the last execve, NUL-separated (/proc/self/environ).
    pub environ: Mutex<Vec<u8>>,
    pub umask: AtomicU32,
    /// Credentials. shortcut: tracked and reported only; file permission checks are
    /// not enforced (every process acts as root on the overlay).
    pub cred: cred::Creds,
    pub sig: Mutex<Signals>,
    pub hostname: Vec<u8>,
    /// prctl(PR_SET_PDEATHSIG) signal (0 = none); not inherited by fork.
    pub pdeathsig: std::sync::atomic::AtomicU32,
    pub strace: bool,
    pub start: std::time::Instant,
    /// Linux pid: 1 for the container's init, else the Windows pid of this process.
    pub pid: u32,
    pub ppid: u32,
    pub children: fork::Children,
    /// Opaque strings a forked child needs to re-mount the same rootfs (set by the CLI).
    pub mount_args: Vec<String>,
    /// Memory that is to be given back to the parent.
    pub loan: Mutex<Option<fork::Loan>>,
    pub futex: futex::Futexes,
    /// Live guest threads.
    pub threads: AtomicUsize,
    /// Ends the whole host process when a non-main thread (or main with others
    /// alive) exits the group: docker code for init, win code for forked children.
    pub hard_exit: fn(Exit) -> !,
    /// Process-directed pending signals (bit sig-1) and their siginfo.
    pub sig_pending: std::sync::atomic::AtomicU64,
    /// Those of them that the main thread takes (`reserve_for_leader`).
    sig_reserved: std::sync::atomic::AtomicU64,
    pub sig_info: Mutex<signal::Queue>,
    pub timers: timer::Timers,
    /// Live guest threads by tid (signal targeting, async injection).
    pub gthreads: Mutex<std::collections::BTreeMap<u32, signal::GThread>>,
    /// Bumped by execve: threads of an older image must end (see `zapped`).
    pub epoch: AtomicU32,
    /// Job control (SIGSTOP/SIGCONT).
    pub stop: signal::Stop,
    /// Linux AIO contexts; not inherited by fork.
    pub aio: aio::Contexts,
    /// prctl and personality settings.
    pub attrs: procctl::Attrs,
}

/// How the guest process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    /// `docker run` convention: 128 + signal.
    pub fn docker_code(self) -> i32 {
        match self {
            Exit::Code(c) => c & 0xff,
            Exit::Signal(s) => 128 + (s & 0x7f),
        }
    }
    /// Exit code of a forked winlinux child process (decoded by fork::wait_status).
    pub fn win_code(self) -> u32 {
        match self {
            Exit::Code(c) => (c & 0xff) as u32,
            Exit::Signal(s) => fork::SIGNALED | s as u32,
        }
    }
}

/// What the run loop does after a syscall.
pub enum Flow {
    Ret(u64),
    /// exit_group
    Exit(i32),
    /// SYS_exit (this thread only)
    ThreadExit(i32),
    Killed(i32),
    Exec(Box<ThreadCtx>),
    /// rt_sigreturn: registers were restored wholesale; do not touch rax.
    Resume,
    /// rt_sigreturn of an SA_RESTART frame: registers restored, now redo syscall N.
    Restart(u64),
}

impl Process {
    pub fn new(ov: Overlay, hostname: &str, strace: bool) -> Result<Process, String> {
        if !engine_cpu::cpu::has_fsgsbase() {
            return Err("CPU/OS does not expose FSGSBASE (rdfsbase/wrfsbase)".into());
        }
        let mut fds = FdTable::default();
        for (i, s) in [Stdio::In, Stdio::Out, Stdio::Err].into_iter().enumerate() {
            let flags = if i == 0 {
                engine_abi::flags::O_RDONLY
            } else {
                engine_abi::flags::O_WRONLY
            };
            fds.insert(OpenFile::new(FileKind::Stdio(s), flags), false)
                .unwrap();
        }
        cgroup::set_oom_file(ov.store.container_dir(hostname).join(cgroup::OOM_FILE));
        Ok(Process {
            mem: Arc::new(GuestMemory::new()?),
            cpu: Box::new(NativeRewriterBackend),
            vfs: Vfs { ov },
            fds: Mutex::new(fds),
            cwd: Mutex::new(Vec::new()),
            root: Mutex::new(Vec::new()),
            exe: Mutex::new(Vec::new()),
            cmdline: Mutex::new(Vec::new()),
            comm: Mutex::new(Vec::new()),
            environ: Mutex::new(Vec::new()),
            umask: AtomicU32::new(0o022),
            cred: Default::default(),
            sig: Mutex::new(Signals {
                actions: [KSigaction::default(); 65],
            }),
            hostname: hostname.as_bytes().to_vec(),
            pdeathsig: Default::default(),
            strace,
            start: std::time::Instant::now(),
            pid: 1,
            ppid: 0,
            children: Default::default(),
            mount_args: Vec::new(),
            loan: Default::default(),
            futex: Default::default(),
            threads: AtomicUsize::new(0),

            hard_exit: exit_docker,
            sig_pending: Default::default(),
            sig_reserved: Default::default(),
            sig_info: Default::default(),
            timers: Default::default(),
            gthreads: Default::default(),
            epoch: AtomicU32::new(0),
            stop: Default::default(),
            aio: Default::default(),
            attrs: Default::default(),
        })
    }

    /// What runs this process's threads.
    pub fn cpu(&self) -> &dyn CpuBackend {
        if a64::active() {
            &Arm64Backend
        } else {
            &*self.cpu
        }
    }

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

    pub fn proc_info(&self) -> ProcInfo {
        let mounts = self.vfs.ov.mounted();
        let fd_paths = {
            let t = self.fds.lock().unwrap();
            t.fds
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|e| (i as i32, self.file_path(&e.file))))
                .collect()
        };
        let vsize = self.mem.vmas().iter().map(|(s, v)| v.end - s).sum();
        let (pgid, sid) = crate::proctab::my_ids(self);
        let row = crate::proctab::get(self.pid).unwrap_or_default();
        let state = |s: bool| if s { proctab::SLEEPING } else { 0 };
        let tids: std::collections::BTreeMap<_, _> = (self.gthreads.lock().unwrap().iter())
            .map(|(&t, e)| {
                let t = vfs::Thread {
                    tid: t,
                    state: state(e.sig.asleep.load(Ordering::SeqCst)),
                    blocked: e.sig.mask.load(Ordering::SeqCst),
                    comm: e.sig.comm.lock().unwrap().clone(),
                };
                (t.tid, t)
            })
            .collect();
        // bit N-1 of each: signal N is ignored, has a handler
        let mut sigs = [0u64; 3];
        for (n, a) in self.sig.lock().unwrap().actions.iter().enumerate().skip(1) {
            match a.handler {
                0 => {}
                1 => sigs[1] |= 1 << (n - 1),
                _ => sigs[2] |= 1 << (n - 1),
            }
        }
        sigs[0] = tids.get(&self.pid).map_or(0, |t| t.blocked);
        let c = self.cred.leader();
        let me = crate::proctab::Info {
            pid: self.pid,
            winpid: std::process::id(),
            ppid: crate::proctab::ppid(self),
            pgid,
            sid,
            uid: c.uid[1],
            gid: c.gid[1],
            threads: self.threads.load(Ordering::SeqCst) as u32,
            start_ns: row.start_ns,
            comm: self.comm.lock().unwrap().clone(),
            cmdline: Vec::new(),
            job: 0, // a stopped process cannot read its own /proc
            state: tids.get(&self.pid).map_or(0, |t| t.state),
            cred: Some(c.clone()),
            sigs,
            ..row
        };
        ProcInfo {
            me,
            vsize,
            exe: self.exe.lock().unwrap().clone(),
            cmdline: self.cmdline.lock().unwrap().clone(),
            environ: self.environ.lock().unwrap().clone(),
            hostname: self.hostname.clone(),
            fd_paths,
            tids,
            mem: self.mem.clone(),
            cwd: join(&self.cwd.lock().unwrap()),
            mounts,
        }
    }

    /// PR_GET_NAME of thread `tid`.
    pub fn comm_of(&self, tid: u32) -> Vec<u8> {
        let own = match self.gthreads.lock().unwrap().get(&tid) {
            Some(t) if tid != self.pid => t.sig.comm.lock().unwrap().clone(),
            _ => Vec::new(),
        };
        if own.is_empty() {
            return self.comm.lock().unwrap().clone();
        }
        own
    }

    /// PR_SET_NAME of thread `tid`: the main thread's is the name of the process.
    /// shortcut: a thread cannot have an empty name.
    pub fn set_comm(&self, tid: u32, name: &[u8]) {
        if tid == self.pid {
            *self.comm.lock().unwrap() = name.to_vec();
            proctab::update(self);
        } else if let Some(t) = self.gthreads.lock().unwrap().get(&tid) {
            *t.sig.comm.lock().unwrap() = name.to_vec();
        }
    }

    /// Path of an open file as /proc/self/fd shows it.
    pub fn file_path(&self, f: &OpenFile) -> Vec<u8> {
        match &f.kind {
            FileKind::Host { node, .. } | FileKind::Empty { node, .. } => {
                let comps = &f.comps().unwrap_or_default();
                let mut p = match memfd::name_of(comps) {
                    Some(n) => [b"/memfd:", n].concat(),
                    None => join(comps),
                };
                // the path no longer names this inode (unlinked, or replaced): as Linux
                if !matches!(self.vfs.ov.walk(comps), Ok(n) if (n.layer, n.ino) == (node.layer, node.ino))
                {
                    p.extend_from_slice(b" (deleted)");
                }
                p
            }
            FileKind::Dir { .. } => join(&f.comps().unwrap_or_default()),
            FileKind::Mem { path, .. } => path.clone(),
            FileKind::Dev(d) => format!("/dev/{}", format!("{d:?}").to_lowercase()).into_bytes(),
            FileKind::Stdio(_) if f.is_tty() => b"/dev/pts/0".to_vec(),
            FileKind::Stdio(s) => format!("pipe:[{}]", *s as u32 + 1).into_bytes(),
            FileKind::Pipe(h) => match f.fifo.get() {
                Some((comps, _)) => join(comps),
                None => format!("pipe:[{}]", h.id().unwrap_or(0)).into_bytes(),
            },
            FileKind::Epoll(_) => b"anon_inode:[eventpoll]".to_vec(),
            FileKind::Unix(u) => format!("socket:[{}]", u.ino()).into_bytes(),
            FileKind::Socket(s) => format!("socket:[{}]", s.ino()).into_bytes(),
            FileKind::Netlink(n) => format!("socket:[{}]", n.ino).into_bytes(),
            FileKind::EventFd(_) => b"anon_inode:[eventfd]".to_vec(),
            FileKind::TimerFd(_) => b"anon_inode:[timerfd]".to_vec(),
            FileKind::SignalFd(_) => b"anon_inode:[signalfd]".to_vec(),
            FileKind::PidFd(_) => b"anon_inode:[pidfd]".to_vec(),
            FileKind::Inotify(_) => b"anon_inode:inotify".to_vec(),
            FileKind::Mq(m) => m.path(),
            FileKind::Pty(t) if t.master => b"/dev/ptmx".to_vec(),
            FileKind::Pty(t) if t.ctty => b"/dev/tty".to_vec(),
            FileKind::Pty(t) => format!("/dev/pts/{}", t.n).into_bytes(),
        }
    }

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

    fn program(&self, node: &engine_vfs::Node, path: &[u8]) -> R<Program> {
        let ov = &self.vfs.ov;
        let path = String::from_utf8_lossy(path).into_owned();
        let id = FileId {
            dev: Overlay::device(node),
            ino: node.st_ino(),
            offset: 0,
        };
        if node.inode.size >= memory::SHOWN
            && let Some(f) = memory::image_file(self, node)
        {
            return Ok(Program {
                bytes: Box::new(f.bytes),
                blob: Some(f.blob),
                image: f.large,
                path,
                id,
            });
        }
        Ok(Program {
            bytes: Box::new(ov.read_data(node)?),
            blob: None,
            image: None,
            path,
            id,
        })
    }

    /// An executable's bytes, canonical path and inode (for set-id bits). `flags`: as
    /// execveat's.
    fn read_whole(
        &self,
        dirfd: i32,
        path: &[u8],
        flags: u32,
    ) -> R<(Program, Vec<u8>, engine_vfs::inode::Inode)> {
        use engine_abi::flags::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW};
        let of_node = |n| match n {
            Ok((comps, node)) => Ok(Target::Ov { comps, node }),
            Err(EPERM) => Err(EACCES), // not a regular file
            Err(e) => Err(e),
        };
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        let target = match path {
            b"" if flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD => {
                of_node(self.fd_node(dirfd as u64))?
            }
            _ => match self.lookup(dirfd, path, follow)? {
                Target::Virt {
                    node: vfs::VNode::FdLink(fd, _),
                    ..
                } if follow => of_node(self.file_node(&*self.link_file(fd)?))?,
                t => t,
            },
        };
        match target {
            Target::Ov { comps, node } => {
                if node.inode.is_symlink() {
                    return Err(ELOOP);
                }
                if !node.inode.is_reg() {
                    return Err(EACCES);
                }
                self.may(&node.inode, crate::perm::MAY_EXEC)?;
                let path = join(&comps);
                let data = self.program(&node, &path)?;
                use crate::inotify::*;
                for mask in [IN_OPEN, IN_ACCESS, IN_CLOSE_NOWRITE] {
                    event_at(mask, &comps, node.st_ino(), false);
                }
                Ok((data, path, node.inode.clone()))
            }
            Target::OvMissing { .. } => Err(ENOENT),
            Target::Virt { .. } => Err(EACCES),
        }
    }

    pub fn exec(&self, path: &[u8], argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>) -> R<Box<ThreadCtx>> {
        if self.strace {
            // the first program: no call of a guest's starts it
            let path = String::from_utf8_lossy(path);
            // its first thread has the process's number, and is not this one yet
            strace::line_of(self, self.pid, &format!("execve({path:?}) = 0 (exec)"));
        }
        self.execveat(engine_abi::flags::AT_FDCWD, path, argv, envp, 0)
    }

    /// execve: replaces the process image. Errors before the point of no return
    /// leave the old image intact.
    pub fn execveat(
        &self,
        dirfd: i32,
        path: &[u8],
        mut argv: Vec<Vec<u8>>,
        envp: Vec<Vec<u8>>,
        flags: u32,
    ) -> R<Box<ThreadCtx>> {
        use engine_abi::flags::AT_FDCWD;
        if argv.is_empty() {
            argv.push(Vec::new()); // no program is started without argv[0] (Linux 5.18)
        }
        // what the program (and the interpreter of a script) gets as its name
        let named = match path {
            _ if dirfd == AT_FDCWD || path.starts_with(b"/") => path.to_vec(),
            b"" => format!("/dev/fd/{dirfd}").into_bytes(),
            _ => [format!("/dev/fd/{dirfd}/").as_bytes(), path].concat(),
        };
        let mut from = (dirfd, path.to_vec(), flags);
        let mut path = named;
        let mut data;
        let mut canon;
        let mut ino;
        let mut depth = 0;
        loop {
            (data, canon, ino) = self.read_whole(from.0, &from.1, from.2)?;
            if !data.starts_with(b"#!") {
                break;
            }
            // the interpreter could not open a descriptor that exec closes
            let closing = |t: &FdTable| {
                let e = t.fds.get(from.0 as usize);
                e.is_some_and(|e| e.as_ref().is_some_and(|e| e.cloexec))
            };
            if path != from.1 && closing(&self.fds.lock().unwrap()) {
                return Err(ENOENT);
            }
            depth += 1;
            if depth > 4 {
                return Err(ELOOP);
            }
            let line_end = data
                .iter()
                .position(|&c| c == b'\n')
                .unwrap_or(data.len())
                .min(256);
            let line = data[2..line_end].trim_ascii();
            let (interp, arg) = match line.iter().position(|c| c.is_ascii_whitespace()) {
                Some(i) => (&line[..i], Some(line[i..].trim_ascii())),
                None => (line, None),
            };
            if interp.is_empty() {
                return Err(ENOEXEC);
            }
            let mut na = vec![interp.to_vec()];
            na.extend(arg.filter(|a| !a.is_empty()).map(|a| a.to_vec()));
            na.push(path.clone());
            na.extend(argv.into_iter().skip(1));
            argv = na;
            path = interp.to_vec();
            from = (AT_FDCWD, path.clone(), 0);
        }
        if !data.starts_with(b"\x7fELF") {
            return Err(ENOEXEC);
        }
        // The first program says what this process is; later ones must be the same.
        let arm = elf::is_arm64(&data);
        let interp_data = match elf::check(&data)? {
            _ if arm != a64::active() && !self.exe.lock().unwrap().is_empty() => {
                return Err(ENOEXEC);
            }
            Some(ip) => {
                let d = self.read_whole(AT_FDCWD, &ip, 0)?.0;
                elf::check(&d).map_err(|_| ELIBBAD)?;
                if elf::is_arm64(&d) != arm {
                    return Err(ELIBBAD);
                }
                Some(d)
            }
            None => None,
        };
        // Point of no return: end the other threads (Linux de_thread), then tear
        // down the old image they could still be running in.
        self.zap_other_threads();
        self.cred.exec();
        *self.loan.lock().unwrap() = None; // the parent goes on
        for (s, v) in self.mem.vmas() {
            self.cpu().on_code_invalidate(s, v.end - s);
        }
        self.mem.clear();
        if arm {
            a64::activate();
        }
        sysvshm::sync(self);
        timing("exec: files read");
        let main = load_elf(&self.mem, self.cpu(), &data.source(), true)?;
        timing("exec: main ELF loaded + rewritten");
        let interp = match &interp_data {
            Some(d) => Some(load_elf(&self.mem, self.cpu(), &d.source(), false)?),
            None => None,
        };
        if interp.is_none() && !arm {
            self.mem.patch_late(); // the program is its own loader, if it loads anything
        }
        self.mem.set_brk_base(brk_base_after(&self.mem, main.hi));
        timing("exec: interpreter loaded + rewritten");
        let rsp = build_stack(&self.mem, &argv, &envp, &path, &main, interp.as_ref())?;
        {
            let mut t = self.fds.lock().unwrap();
            for fd in 0..t.fds.len() {
                if t.fds[fd].as_ref().is_some_and(|e| e.cloexec) {
                    let _ = t.close(fd as i32);
                }
            }
        }
        {
            let mut s = self.sig.lock().unwrap();
            for a in s.actions.iter_mut() {
                if a.handler > 1 {
                    *a = KSigaction::default();
                }
            }
        }
        {
            // Set-user/group-ID executables (su, sudo, passwd, ping): effective and
            // saved ids become the file's owner/group, unless no_new_privs. `ino` is
            // the ELF actually loaded: a #! script's own bits never count.
            let mut c = self.cred.lock().unwrap();
            if !c.caps.nnp {
                if ino.mode & crate::perm::S_ISUID != 0 {
                    (c.uid[1], c.uid[2]) = (ino.uid, ino.uid);
                }
                if ino.mode & (crate::perm::S_ISGID | 0o010) == crate::perm::S_ISGID | 0o010 {
                    (c.gid[1], c.gid[2]) = (ino.gid, ino.gid);
                }
            }
            c.exec();
            // what the C library asks to know if it runs set-user-ID (and then does not
            // trust LD_PRELOAD and the like)
            let at = rsp + 8 * (argv.len() + envp.len() + 3) as u64;
            self.attrs.auxv.store(at, Ordering::SeqCst);
            let secure = c.uid[1] != c.uid[0] || c.gid[1] != c.gid[0];
            let ids = [
                (AT_UID, c.uid[0]),
                (AT_EUID, c.uid[1]),
                (AT_GID, c.gid[0]),
                (AT_EGID, c.gid[1]),
                (AT_SECURE, secure as u32),
            ];
            for i in 0..32 {
                let k: u64 = guest::read_val(&self.mem, at + i * 16)?;
                if let Some((_, v)) = ids.iter().find(|(id, _)| *id == k) {
                    guest::write_val(&self.mem, at + i * 16 + 8, &(*v as u64))?;
                }
                if k == 0 {
                    break;
                }
            }
        }
        // the old image's signal stack is unmapped now
        signal::ALTSTACK.set(signal::NO_ALTSTACK);
        self.timers.clear_posix();
        self.aio.clear();
        self.attrs.dumpable.store(true, Ordering::SeqCst);
        *self.exe.lock().unwrap() = canon;
        *self.cmdline.lock().unwrap() = argv
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        *self.environ.lock().unwrap() = envp
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        signal::thread_sig().comm.lock().unwrap().clear();
        *self.comm.lock().unwrap() = path
            .rsplit(|&c| c == b'/')
            .next()
            .unwrap_or(&[])
            .iter()
            .take(15)
            .copied()
            .collect();
        crate::proctab::update(self);
        crate::proctab::set_state(crate::proctab::EXECED, true);
        let mut ctx = ThreadCtx::new();
        ctx.regs.rsp = rsp;
        ctx.regs.rip = interp.as_ref().unwrap_or(&main).entry;
        engine_vfs::faults::set_native(!arm);
        if arm {
            let vdso = signal::a64::trampoline(self)?;
            ctx.a64 = Some(a64::State::new(a64::Regs::at(ctx.regs.rip, rsp, vdso)));
        }
        Ok(ctx)
    }

    /// execve's de_thread: every other thread sees a pending wakeup (blocking syscalls
    /// return EINTR), is kicked out of guest code, and ends at its next loop turn
    /// without running guest code or touching guest memory.
    fn zap_other_threads(&self) {
        let ep = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        EPOCH.set(ep);
        let me = TID.get();
        for _ in 0..2000 {
            if self.threads.load(Ordering::SeqCst) <= 1 {
                return;
            }
            for (t, e) in self.gthreads.lock().unwrap().iter() {
                if *t != me {
                    e.sig.wake.set();
                    // SAFETY: entries are removed (under this lock) before their thread
                    // exits or frees its ctx, so handle and ctx are live.
                    unsafe { engine_cpu::cpu::interrupt(e.handle as _, e.ctx as *mut ThreadCtx) };
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // shortcut: a thread stuck in a host call that no event ends outlives exec (it still
        // never re-enters guest code).
        eprintln!("winlinux: execve: other threads did not stop within 2 s");
    }

    /// True on a thread whose image was replaced by another thread's execve.
    pub fn zapped(&self) -> bool {
        self.epoch.load(Ordering::SeqCst) != EPOCH.get()
    }

    /// Runs the guest's main thread until the process exits; returns how it ended.
    pub fn run(self: &Arc<Self>, ctx: Box<ThreadCtx>) -> Exit {
        TID.set(self.pid);
        self.cred.set_leader(self.pid);
        self.threads.fetch_add(1, Ordering::SeqCst);
        crate::tty::attach(self);
        crate::sigbox::listen(self);
        crate::inotify::bind(self);
        crate::proctab::register(self);
        crate::locks::init(&self.hostname, self.pid);
        crate::futex_shared::table(&self.hostname);
        match self.thread_loop(ctx) {
            ThreadEnd::Group(e) if self.threads.load(Ordering::SeqCst) <= 1 => self.ending(e),
            ThreadEnd::Group(e) => self.exit_now(e),
            ThreadEnd::Thread(code) | ThreadEnd::Zapped(code) => {
                // Main thread called SYS_exit (or another thread exec'd): the process
                // lives on until its last thread ends.
                self.thread_exit();
                while self.threads.load(Ordering::SeqCst) > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                self.ending(Exit::Code(code))
            }
        }
    }

    /// The process is about to end with `e`: its row becomes a zombie that knows why, and
    /// its children go to their new parent.
    fn ending(&self, mut e: Exit) -> Exit {
        self.robust_exit();
        // the other threads end with this one; their locks may be shared with other processes
        let others: Vec<_> = match self.gthreads.try_lock() {
            Ok(t) => t.iter().map(|(&tid, g)| (tid, g.sig.clone())).collect(),
            Err(_) => vec![],
        };
        for (tid, sig) in others {
            let head = sig.robust.swap(0, Ordering::SeqCst);
            if head != 0 {
                sys::robust_exit(self, tid, head);
            }
        }
        if let Exit::Signal(s) = e
            && self.dumps_core(s)
        {
            e = Exit::Signal(s | 0x80); // WCOREDUMP for whoever waits
        }
        self.vfs.ov.save_atimes();
        if self.pid == 1 {
            return e; // init: the container ends with it
        }
        // (after a crash of the engine itself the lock may be taken)
        if let Ok(mut l) = self.loan.try_lock()
            && let Some(l) = l.take()
        {
            l.give_back(self);
        }
        if let Some(to) = proctab::orphan(self.pid) {
            sigbox::notify_adopt(self, to);
        }
        proctab::set_exited(self.pid, e.win_code());
        e
    }

    /// Linux writes a core file named `core` (our core_pattern) into the working
    /// directory: for these signals, with RLIMIT_CORE and a directory we may write.
    /// shortcut: only the wait status says so, no file is written.
    fn dumps_core(&self, sig: i32) -> bool {
        matches!(sig, 3..=8 | 11 | 24 | 25 | 31)
            && rlimit::get(4).is_ok_and(|r| r.rlim_cur != 0)
            && self.attrs.dumpable.load(Ordering::Relaxed)
            && self
                .vfs
                .ov
                .walk(&self.cwd.lock().unwrap())
                .is_ok_and(|n| self.may(&n.inode, perm::MAY_WRITE).is_ok())
    }

    /// Kicks the other threads out of guest code; `ENDING` parks them there.
    fn stop_others(&self) {
        let me = TID.get();
        for _ in 0..50 {
            let mut retry = false;
            let Ok(g) = self.gthreads.try_lock() else {
                return;
            };
            for (_, e) in g.iter().filter(|(t, _)| **t != me) {
                // SAFETY: entries are removed (under this lock) before their thread exits
                // or frees its ctx, so handle and ctx are live.
                let k =
                    unsafe { engine_cpu::cpu::interrupt(e.handle as _, e.ctx as *mut ThreadCtx) };
                retry |= k == engine_cpu::cpu::Kick::Retry;
            }
            drop(g);
            if !retry {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Ends the whole process from any thread (exit_group with other threads alive,
    /// fatal signal). Closes the fds first: Windows resets sockets left open at
    /// ExitProcess (peer sees RST and loses unread data) instead of sending FIN (B-G10).
    pub fn exit_now(&self, e: Exit) -> ! {
        if ENDING.swap(true, Ordering::SeqCst) && !ENDER.get() {
            // Another thread is at it, and its `e` counts. shortcut: 5 s for that, so that
            // SIGKILL still ends a process whose exit hangs.
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        ENDER.set(true);
        if self.strace && e != Exit::Code(0) {
            strace::last_fault(self);
        }
        // as on Linux, the threads stop before what they hold is let go of
        self.stop_others();
        // Another thread may hold the table: give up after ~100 ms, never deadlock.
        for _ in 0..100 {
            let fds = match self.fds.try_lock() {
                Ok(mut t) => std::mem::take(&mut t.fds),
                Err(std::sync::TryLockError::Poisoned(g)) => {
                    std::mem::take(&mut g.into_inner().fds)
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
            };
            // shortcut: a file another thread still holds (blocked in recv) is not
            // closed here, until fds get an explicit close-on-exit.
            drop(fds); // closesocket (graceful), pipe ends, lock release
            break;
        }
        (self.hard_exit)(self.ending(e))
    }

    /// Starts a guest thread (clone with CLONE_THREAD) on a new host thread.
    /// `trace`: see `ptrace::child_of`.
    pub fn spawn_thread(
        self: &Arc<Self>,
        ctx: Box<ThreadCtx>,
        tid: u32,
        clear_tid: u64,
        trace: ptrace::Start,
    ) -> R<()> {
        let p = self.clone();
        let sig = Arc::new(signal::ThreadSig {
            mask: signal::mask().into(),
            comm: Mutex::new(self.comm_of(current_tid())),
            ..Default::default()
        });
        let epoch = EPOCH.get();
        self.threads.fetch_add(1, Ordering::SeqCst);
        self.cred.born(tid);
        // tgkill, /proc/PID/task ... know it as soon as clone returns
        self.gthreads.lock().unwrap().insert(
            tid,
            signal::GThread {
                handle: 0,
                ctx: 0,
                sig: sig.clone(),
            },
        );
        ptrace::start(self, tid, &sig, trace);
        std::thread::Builder::new()
            .name(format!("guest-{tid}"))
            .stack_size(1 << 20)
            .spawn(move || {
                TID.set(tid);
                signal::begin_thread(sig);
                CLEAR_TID.set(clear_tid);
                EPOCH.set(epoch);
                match p.thread_loop(ctx) {
                    ThreadEnd::Thread(_) | ThreadEnd::Zapped(_) => p.thread_exit(),
                    ThreadEnd::Group(e) => p.exit_now(e),
                }
            })
            .map(|_| ())
            .map_err(|_| {
                self.gthreads.lock().unwrap().remove(&tid);
                self.threads.fetch_sub(1, Ordering::SeqCst);
                self.cred.gone(tid);
                EAGAIN
            })
    }

    /// Lets go of the robust futexes of the calling thread.
    fn robust_exit(&self) {
        let head = signal::thread_sig().robust.swap(0, Ordering::SeqCst);
        if head != 0 {
            sys::robust_exit(self, TID.get(), head);
        }
    }

    /// CLONE_CHILD_CLEARTID handling + live-thread accounting for an exiting thread.
    fn thread_exit(&self) {
        self.robust_exit();
        let ct = CLEAR_TID.get();
        if ct != 0 && guest::write_val(&self.mem, ct, &0u32).is_ok() {
            sys::futex_wake(self, ct);
        }
        self.cred.gone(TID.get());
        self.threads.fetch_sub(1, Ordering::SeqCst);
    }

    fn thread_loop(self: &Arc<Self>, mut ctx: Box<ThreadCtx>) -> ThreadEnd {
        let end = self.guest_loop(&mut ctx);
        match end {
            ThreadEnd::Thread(c) => self.trace_exit(&mut ctx, (c & 0xff) << 8, true),
            ThreadEnd::Zapped(_) => self.trace_exit(&mut ctx, 0, true),
            ThreadEnd::Group(Exit::Code(c)) => self.trace_exit(&mut ctx, (c & 0xff) << 8, false),
            ThreadEnd::Group(Exit::Signal(s)) => self.trace_exit(&mut ctx, s, false),
        }
        end
    }

    fn guest_loop(self: &Arc<Self>, ctx: &mut Box<ThreadCtx>) -> ThreadEnd {
        signal::bind_thread(self);
        let tid = TID.get();
        self.gthreads.lock().unwrap().insert(
            tid,
            signal::GThread {
                handle: engine_cpu::cpu::current_thread_handle() as usize,
                ctx: &mut **ctx as *mut ThreadCtx as usize,
                sig: signal::thread_sig(),
            },
        );
        // Unregisters (under the lock) before the caller frees `ctx`.
        struct Unregister<'a>(&'a Process, u32);
        impl Drop for Unregister<'_> {
            fn drop(&mut self) {
                self.0.gthreads.lock().unwrap().remove(&self.1);
            }
        }
        let mut reg = Unregister(self, tid);
        if self.strace {
            strace::watch(self);
        }
        if ptrace::begin(self)
            && let Some(sig) = self.deliver_pending(ctx)
        {
            return ThreadEnd::Group(Exit::Signal(sig as i32));
        }
        // While another thread ends the process this one must not go on: it would see its
        // files closed (Go's sysmon then aborts, and that exit code could win).
        let halt = || {
            while ENDING.load(Ordering::Relaxed) {
                std::thread::park();
            }
        };
        loop {
            halt();
            if self.zapped() {
                CLEAR_TID.set(0); // the old image's memory is going away
                signal::thread_sig().robust.store(0, Ordering::SeqCst);
                return ThreadEnd::Zapped(0);
            }
            if engine_cpu::mem::STARVED.load(Ordering::Relaxed) {
                eprintln!("winlinux: out of memory, process {} killed", self.pid);
                cgroup::count_oom();
                return ThreadEnd::Group(Exit::Signal(signal::SIGKILL as i32));
            }
            // What comes after this look finds the thread in guest code, or tries again.
            ctx.entering.store(true, Ordering::SeqCst);
            if self.signal_pending() {
                ctx.entering.store(false, Ordering::SeqCst);
                if let Some(sig) = self.deliver_pending(ctx) {
                    return ThreadEnd::Group(Exit::Signal(sig as i32));
                }
                continue;
            }
            self.trace_step(ctx); // (not before: a signal frame would keep the trap flag)
            let stop = self.cpu().run_thread(ctx);
            ctx.entering.store(false, Ordering::SeqCst);
            match stop {
                CpuStopReason::Syscall { mut nr, mut args } => {
                    halt();
                    if ptrace::any() {
                        (nr, args) = self.trace_entry(ctx, nr);
                    }
                    let arm = ctx.a64.is_some();
                    // the x86-64 number of the same call
                    let x86 = |nr| if arm { arm64::x86_nr(nr) } else { nr };
                    match seccomp::check(arm, nr, x86(nr), ctx.regs.rip, &args) {
                        seccomp::Verdict::Allow => {}
                        seccomp::Verdict::Errno(e) => {
                            ctx.set_ret((-(e as i64)) as u64);
                            continue;
                        }
                        seccomp::Verdict::Trap(data) => {
                            // the handler sees the call's number in rax (Chromium checks it)
                            ctx.regs.rax = nr;
                            ctx.regs.r11 = ctx.regs.rflags;
                            let info = signal::SigInfo {
                                signo: 31,
                                code: 1, // SYS_SECCOMP
                                pid: 0,
                                status: nr as i32,
                                addr: engine_cpu::cpu::shown_rip(ctx.regs.rip),
                                value: data as u64,
                                uid: 0,
                            };
                            // forced: blocked or ignored SIGSYS kills, as on Linux
                            if signal::mask() & signal::bit(31) == 0
                                && self.deliver(ctx, info) == signal::Delivery::Handler
                            {
                                continue;
                            }
                            return ThreadEnd::Group(Exit::Signal(31));
                        }
                        seccomp::Verdict::Kill(s) => return ThreadEnd::Group(Exit::Signal(s)),
                    }
                    signal::begin_call();
                    let flow = loop {
                        let done = match nr as i64 {
                            ptrace::NO_CALL => Flow::Ret(ctx.regs.rax),
                            _ if arm => arm64::dispatch(self, ctx, nr, args),
                            _ => sys::dispatch(self, ctx, nr, args),
                        };
                        match done {
                            Flow::Restart(n) => {
                                let r = &ctx.regs;
                                (nr, args) = (n, [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9]);
                            }
                            Flow::Ret(v) if v == (-(engine_abi::errno::EINTR as i64)) as u64 => {
                                if !self.stopped_for() {
                                    ctx.set_ret(v);
                                    let sp = ctx.regs.rsp;
                                    signal::set_restart(x86(nr), &args);
                                    self.trace_restart(ctx, nr);
                                    let d = self.deliver_pending(ctx);
                                    signal::set_restart(u64::MAX, &args); // clear
                                    if let Some(sig) = d {
                                        return ThreadEnd::Group(Exit::Signal(sig as i32));
                                    }
                                    if ctx.regs.rsp != sp || self.zapped() {
                                        break Flow::Resume; // into the handler
                                    }
                                    if ptrace::any() {
                                        ctx.regs.rax = nr;
                                        (nr, args) = self.trace_entry(ctx, nr);
                                    }
                                }
                                signal::redo();
                            }
                            f => break f,
                        }
                    };
                    match flow {
                        Flow::Ret(v) => {
                            ctx.set_ret(v);
                            self.trace_done(ctx, nr);
                            if let Some(sig) = self.deliver_pending(ctx) {
                                return ThreadEnd::Group(Exit::Signal(sig as i32));
                            }
                        }
                        Flow::Restart(_) => unreachable!(),
                        Flow::Resume => {
                            if nr == 15 {
                                self.trace_done(ctx, nr); // rt_sigreturn, not a new handler
                            }
                            if let Some(sig) = self.deliver_pending(ctx) {
                                return ThreadEnd::Group(Exit::Signal(sig as i32));
                            }
                        }
                        Flow::ThreadExit(code) if self.threads.load(Ordering::SeqCst) > 1 => {
                            return ThreadEnd::Thread(code);
                        }
                        Flow::ThreadExit(code) | Flow::Exit(code) => {
                            return ThreadEnd::Group(Exit::Code(code));
                        }
                        Flow::Killed(sig) => return ThreadEnd::Group(Exit::Signal(sig)),
                        Flow::Exec(mut new) => {
                            let mut g = self.gthreads.lock().unwrap();
                            if let Some(mut e) = g.remove(&reg.1) {
                                e.ctx = &mut *new as *mut ThreadCtx as usize;
                                // The exec'ing thread becomes the leader (tid = pid).
                                g.insert(self.pid, e);
                            }
                            drop(g);
                            reg.1 = self.pid;
                            TID.set(self.pid);
                            CLEAR_TID.set(0);
                            signal::thread_sig().robust.store(0, Ordering::SeqCst);
                            *ctx = new; // the old ctx is freed after the registry moved on
                            self.trace_exec(ctx, tid);
                            if ptrace::any()
                                && let Some(sig) = self.deliver_pending(ctx)
                            {
                                return ThreadEnd::Group(Exit::Signal(sig as i32));
                            }
                        }
                    }
                }
                CpuStopReason::Interrupted => {
                    if self.strace && signal::thread_sig().show.swap(false, Ordering::SeqCst) {
                        strace::busy(self, tid, &self.where_is(ctx));
                    }
                    if let Some(sig) = self.deliver_pending(ctx) {
                        return ThreadEnd::Group(Exit::Signal(sig as i32));
                    }
                }
                CpuStopReason::Fault {
                    code,
                    addr,
                    access,
                    rip,
                } => {
                    let need = match access {
                        1 => PROT_WRITE,
                        8 => PROT_EXEC,
                        _ => PROT_READ | PROT_WRITE | PROT_EXEC,
                    };
                    let past_eof = match code {
                        0xC000_0005 => self.mem.fault_in(addr, need, rip),
                        _ => None,
                    };
                    if engine_cpu::mem::STARVED.load(Ordering::Relaxed) {
                        continue; // to its end
                    }
                    if code == 0xC000_0005 && past_eof.is_none() {
                        let limit = rlimit::get(3).map_or(0, |r| r.rlim_cur); // RLIMIT_STACK
                        if self.mem.grow_down(addr, limit) {
                            continue;
                        }
                    }
                    let (sig, si_code) = match past_eof {
                        Some(true) => continue,
                        Some(false) if need == PROT_EXEC && memory::first_run(self, addr) => {
                            continue;
                        }
                        Some(false) if memory::has_grown(self, addr) => continue,
                        Some(false) => (7, 2), // SIGBUS, BUS_ADRERR
                        None => signal::fault_signal(code, access),
                    };
                    let (si_code, si_addr) = match code {
                        // #GP: no address is known (Windows says -1 for a non-canonical one)
                        0xC000_0096 => (signal::SI_KERNEL, 0),
                        0xC000_0005 if addr == !0 => (signal::SI_KERNEL, 0),
                        0xC000_0005 if past_eof.is_none() && self.mem.vma_at(addr).is_some() => {
                            (2, addr) // SEGV_ACCERR
                        }
                        // STATUS_FLOAT_MULTIPLE_*: an SSE exception, named by MXCSR
                        0xC000_02B4 | 0xC000_02B5 => {
                            let x = &ctx.xsave[24..28];
                            let v = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
                            (signal::fpe_code(v & !(v >> 7)), addr)
                        }
                        0x8000_0003 if ctx.a64.is_some() => (1, addr), // TRAP_BRKPT
                        _ => (si_code, addr),
                    };
                    let info = signal::SigInfo {
                        signo: sig as i32,
                        code: si_code,
                        pid: 0,
                        status: 0,
                        addr: si_addr,
                        value: 0,
                        uid: 0,
                    };
                    let Some(info) = self.trace_signal(ctx, info) else {
                        continue;
                    };
                    let sig = info.signo as u32;
                    if self.strace {
                        let (code, at) = (info.code, info.addr);
                        let what = format!("signal {sig} code {code} address {at:#x}");
                        strace::fault(self, tid, &what, || self.where_is(ctx));
                    }
                    if signal::mask() & signal::bit(sig) == 0
                        && self.deliver(ctx, info) == signal::Delivery::Handler
                    {
                        continue; // guest handler (SIGSEGV-based runtimes: JVM, Go, wasm)
                    }

                    let vma = |a| self.place_of(a).unwrap_or_else(|| "unmapped".into());
                    if engine_cpu::a64::active()
                        && code == 0xC000_001D
                        && let Ok(i) = guest::read_val::<u32>(&self.mem, rip)
                    {
                        // programs also try such ones and handle the signal
                        eprintln!("winlinux: unknown arm64 instruction {i:#010x}");
                    }
                    eprintln!(
                        "winlinux: guest fault {code:#x} ({}) addr {addr:#x} [{}] at rip {rip:#x} [{}] (tid {})",
                        ["read", "write", "?", "?", "?", "?", "?", "?", "exec"]
                            .get(access as usize)
                            .unwrap_or(&"?"),
                        vma(addr),
                        vma(rip),
                        TID.get()
                    );
                    if std::env::var_os("WINLINUX_WARN").is_some() {
                        eprint!("{}", self.post_mortem(ctx));
                    }
                    return ThreadEnd::Group(Exit::Signal(sig as i32));
                }
            }
        }
    }
}

impl Process {
    /// `FILE +OFFSET`, with the offset in the file (not the address that objdump shows).
    fn place_of(&self, a: u64) -> Option<String> {
        let (s, v) = self.mem.vma_at(a)?;
        if let Some(base) = self.mem.windows_program(a) {
            let name = engine_cpu::userland::name(|at| guest::read_val(&self.mem, base + at).ok());
            return Some(format!("{} RVA {:#x}", name.unwrap_or_default(), a - base));
        }
        let off = v.backing.as_ref().map_or(0, |b| b.offset);
        Some(format!("{} +{:#x}", v.name, a - s + off))
    }

    /// The place, code and callers of a thread that is stopped in guest code.
    fn where_is(&self, ctx: &ThreadCtx) -> String {
        let rip = ctx.regs.rip;
        let place = self.place_of(rip).unwrap_or_else(|| "unmapped".into());
        let code: String = (rip..rip + 32)
            .map_while(|a| guest::read_val::<u8>(&self.mem, a).ok())
            .map(|b| format!(" {b:02x}"))
            .collect();
        let more = self.post_mortem(ctx);
        format!("computes at {rip:#x} [{place}], code{code}\n{more}")
    }

    /// What a debugger would show first of a thread that is about to end with its process:
    /// its registers, and who called.
    fn post_mortem(&self, ctx: &ThreadCtx) -> String {
        use std::fmt::Write;
        let r = &ctx.regs;
        let mut s = format!(
            "winlinux:   rax {:x} rbx {:x} rcx {:x} rdx {:x} rsi {:x} rdi {:x} rbp {:x} rsp {:x}\n\
             winlinux:   r8 {:x} r9 {:x} r10 {:x} r11 {:x} r12 {:x} r13 {:x} r14 {:x} r15 {:x}\n",
            r.rax,
            r.rbx,
            r.rcx,
            r.rdx,
            r.rsi,
            r.rdi,
            r.rbp,
            r.rsp, //
            r.r8,
            r.r9,
            r.r10,
            r.r11,
            r.r12,
            r.r13,
            r.r14,
            r.r15
        );
        let word = |a: u64| guest::read_val::<u64>(&self.mem, a).ok();
        // what is below belonged to those that have returned: after a wrong return, who it was
        for (what, from) in [("stack", 0), ("below the stack", -48i64), ("below", -24)] {
            let all = (from..from + if from == 0 { 12 } else { 24 }).map(|i| i * 8);
            let all = all.map_while(|o| word(r.rsp.wrapping_add_signed(o)));
            let all: Vec<String> = all.map(|w| format!("{w:x}")).collect();
            _ = writeln!(s, "winlinux:   {what}: {}", all.join(" "));
        }
        let mut by_frame = Vec::new();
        let mut fp = r.rbp;
        while by_frame.len() < 32
            && fp >= r.rsp
            && let (Some(up), Some(ret)) = (word(fp), word(fp.wrapping_add(8)))
        {
            by_frame.push(ret);
            if up <= fp {
                break;
            }
            fp = up;
        }
        // code without frame pointers: what on the stack looks like a way back
        let code = |a: u64| {
            self.mem
                .vma_at(a)
                .is_some_and(|(_, v)| v.prot & PROT_EXEC != 0)
        };
        let on_stack = (0..512).filter_map(|i| word(r.rsp.wrapping_add(i * 8)));
        let on_stack: Vec<u64> = on_stack.filter(|&a| code(a)).take(24).collect();
        for (what, list) in [("called from", by_frame), ("on the stack", on_stack)] {
            for a in list {
                let place = self.place_of(a).unwrap_or_else(|| "unmapped".into());
                _ = writeln!(s, "winlinux:   {what} {a:#x} [{place}]");
            }
        }
        s
    }
}

enum ThreadEnd {
    /// SYS_exit: only this thread ends.
    Thread(i32),
    /// Another thread's execve replaced the image: this thread ends quietly.
    Zapped(i32),
    /// exit_group / fatal signal: the whole process ends.
    Group(Exit),
}

/// A thread is in `exit_now`; `ENDER` on that thread.
static ENDING: AtomicBool = AtomicBool::new(false);

thread_local! {
    static ENDER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TID: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static CLEAR_TID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static EPOCH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Linux tid of the calling guest thread.
pub fn current_tid() -> u32 {
    TID.get()
}

pub fn set_clear_tid(addr: u64) {
    CLEAR_TID.set(addr);
}

/// A program file.
struct Program {
    bytes: Box<dyn std::ops::Deref<Target = [u8]>>,
    /// As in `memory::ImageFile`.
    blob: Option<[u8; 32]>,
    image: Option<Arc<Object>>,
    path: String,
    id: FileId,
}

impl Program {
    fn source(&self) -> elf::Source<'_> {
        elf::Source {
            data: self,
            name: &self.path,
            id: self.id,
            blob: self.blob.as_ref(),
            image: self.image.as_ref(),
        }
    }
}

impl std::ops::Deref for Program {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

fn exit_docker(e: Exit) -> ! {
    crate::relay::drain();
    crate::tty::restore_console();
    std::process::exit(e.docker_code())
}

/// The supervisor becomes our debugger, so that a fault on a used-up stack reaches the
/// handler on the other one (engine-vfs, faults.rs). Once for the process, also after exec.
pub(crate) fn watch_faults() {
    static WATCHED: AtomicBool = AtomicBool::new(false);
    // shortcut: without the sandbox there is nobody to ask
    if !engine_vfs::sandbox::active() || WATCHED.swap(true, Ordering::SeqCst) {
        return;
    }
    let [slot, code, moved] = engine_cpu::cpu::fault_entry();
    let e = engine_vfs::faults::Entry { slot, code, moved };
    if let Err(e) = e.ask(|board| engine_cpu::cpu::BOARD.store(board, Ordering::SeqCst)) {
        eprintln!("winlinux: a stack overflow will not reach its handler: errno {e}");
    }
    timing("faults watched");
}

/// Debug aid: with `WINLINUX_TIMING` set, prints `what` and the milliseconds since
/// this host process was created (includes CreateProcess + loader time).
pub fn timing(what: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("WINLINUX_TIMING").is_some()) {
        return;
    }
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut t = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 5];
    // SAFETY: plain queries into locals.
    unsafe {
        let [c, e, k, u, now] = &mut t;
        GetProcessTimes(GetCurrentProcess(), c, e, k, u);
        windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime(now);
    }
    let ft = |f: &FILETIME| (f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64;
    eprintln!(
        "[timing {}] {what} +{:.1} ms, at {:.1}",
        std::process::id(),
        (ft(&t[4]) - ft(&t[0])) as f64 / 1e4,
        (ft(&t[4]) % 1_000_000_000) as f64 / 1e4
    );
}
