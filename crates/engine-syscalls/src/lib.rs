//! Linux syscall personality on top of engine-cpu (execution) and engine-vfs (rootfs).
//! One `Process` = one container init process (fork/threads arrive in S3).
#[path = "fs/aio.rs"]
pub mod aio;
pub mod arm64;
#[path = "fs/attr.rs"]
mod attr;
#[path = "net/bpf.rs"]
mod bpf;
#[path = "net/bridge.rs"]
pub mod bridge;
#[path = "process/caps.rs"]
mod caps;
#[path = "proc/cgroup.rs"]
pub mod cgroup;
#[path = "time/clock.rs"]
mod clock;
#[path = "process/clone.rs"]
mod clone;
#[path = "net/cork.rs"]
mod cork;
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
#[path = "process/exec.rs"]
mod exec;
#[path = "process/exit.rs"]
mod exit;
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
#[path = "proc/info.rs"]
mod info;
#[path = "fs/inotify.rs"]
pub mod inotify;
#[path = "fs/ioctl.rs"]
mod ioctl;
#[path = "fs/locks.rs"]
pub mod locks;
#[path = "fs/lookup.rs"]
mod lookup;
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
#[path = "net/packet.rs"]
pub mod packet;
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
#[path = "process/postmortem.rs"]
mod postmortem;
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
#[path = "net/rest.rs"]
mod rest;
#[path = "ipc/ring.rs"]
pub mod ring;
#[path = "process/rlimit.rs"]
pub mod rlimit;
#[path = "process/run.rs"]
mod run;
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
#[path = "fs/setup.rs"]
mod setup;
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
#[path = "net/tap.rs"]
mod tap;
#[path = "process/task.rs"]
mod task;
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
#[path = "fs/uring.rs"]
pub mod uring;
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
pub use engine_cpu::ThreadCtx;
use engine_cpu::a64::{self, Arm64Backend};
use engine_cpu::{CpuBackend, GuestMemory, NativeRewriterBackend};
use engine_vfs::Overlay;
use engine_vfs::overlay::Comps;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use vfs::{FdTable, FileKind, OpenFile, Stdio, Vfs};

pub use caps::{
    CAP_LAST, CAP_NAMES, CAP_SETPCAP, Caps, Cred, DOCKER_CAPS, SEC_KEEP_CAPS, SEC_NO_AMBIENT_RAISE,
    SEC_NO_SETUID_FIXUP, SEC_NOROOT,
};

pub type R<T> = Result<T, i32>;

pub struct Signals {
    pub actions: [KSigaction; 65],
}

impl Signals {
    /// SigIgn and SigCgt of /proc/PID/status: bit N-1 for signal N.
    pub fn shown(&self) -> [u64; 2] {
        let mut sets = [0; 2];
        for (n, a) in self.actions.iter().enumerate().skip(1) {
            if a.handler != 0 {
                sets[(a.handler > 1) as usize] |= 1 << (n - 1);
            }
        }
        sets
    }
}

pub struct Process {
    pub mem: Arc<GuestMemory>,
    pub cpu: Box<dyn CpuBackend>,
    // `Arc`: a task (task.rs) shares these with its parent
    pub vfs: Arc<Vfs>,
    pub fds: Arc<Mutex<FdTable>>,
    pub cwd: Arc<Mutex<Comps>>,
    /// chroot(2) directory (canonical; empty = the container's root).
    pub root: Arc<Mutex<Comps>>,
    pub exe: Mutex<Vec<u8>>,
    pub cmdline: Mutex<Vec<u8>>,
    pub comm: Mutex<Vec<u8>>,
    /// The envp of the last execve, NUL-separated (/proc/self/environ).
    pub environ: Mutex<Vec<u8>>,
    pub umask: Arc<AtomicU32>,
    /// Credentials. shortcut: tracked and reported only; file permission checks are
    /// not enforced (every process acts as root on the overlay).
    pub cred: cred::Creds,
    pub sig: Arc<Mutex<Signals>>,
    pub hostname: Vec<u8>,
    /// prctl(PR_SET_PDEATHSIG) signal (0 = none); not inherited by fork.
    pub pdeathsig: std::sync::atomic::AtomicU32,
    pub strace: bool,
    pub start: std::time::Instant,
    /// Linux pid: 1 for the container's init, a number of `new_tid` for a task, else the
    /// Windows pid of this process.
    pub pid: u32,
    pub ppid: u32,
    pub children: fork::Children,
    /// The threads that this process traces.
    pub tracees: ptrace::Tracees,
    /// Where signals from other processes arrive.
    pub mail: std::sync::OnceLock<&'static sigbox::Mailbox>,
    /// Opaque strings a forked child needs to re-mount the same rootfs (set by the CLI).
    pub mount_args: Vec<String>,
    /// Memory that is to be given back to the parent.
    pub loan: Mutex<Option<fork::Loan>>,
    pub futex: Arc<futex::Futexes>,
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
            vfs: Arc::new(Vfs { ov }),
            fds: Arc::new(Mutex::new(fds)),
            cwd: Default::default(),
            root: Default::default(),
            exe: Mutex::new(Vec::new()),
            cmdline: Mutex::new(Vec::new()),
            comm: Mutex::new(Vec::new()),
            environ: Mutex::new(Vec::new()),
            umask: Arc::new(AtomicU32::new(0o022)),
            cred: Default::default(),
            sig: Arc::new(Mutex::new(Signals {
                actions: [KSigaction::default(); 65],
            })),
            hostname: hostname.as_bytes().to_vec(),
            pdeathsig: Default::default(),
            strace,
            start: std::time::Instant::now(),
            pid: 1,
            ppid: 0,
            children: Default::default(),
            tracees: Default::default(),
            mail: Default::default(),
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
