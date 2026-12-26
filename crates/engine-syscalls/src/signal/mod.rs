//! Signal delivery (x86-64 rt_sigframe ABI). Signals are delivered when a guest
//! thread returns from a syscall, faults, or is kicked out of guest code (D30);
//! blocking waits (poll family, epoll, futex, nanosleep, pause, pipe reads) notice
//! pending signals and return EINTR, which SA_RESTART handlers turn into a restart
//! at rt_sigreturn (`set_restart`). Ignored signals are discarded when generated.
pub mod a64;

use crate::guest::{read_val, write, write_val};
use crate::{Process, R};
use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_cpu::ThreadCtx;
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const SIGKILL: u32 = 9;
pub const SIGSTOP: u32 = 19;
pub const SIGCONT: u32 = 18;
/// SIGSTOP SIGTSTP SIGTTIN SIGTTOU.
const STOP_SET: u64 = 0xf << 18;

/// Job control: the signal that stopped the process (0 = running). Guest threads
/// park in `stop_point` at their delivery points until SIGCONT.
#[derive(Default)]
pub struct Stop {
    pub sig: std::sync::Mutex<u32>,
    pub cv: std::sync::Condvar,
}

pub const SIGCHLD: u32 = 17;
pub const SA_NOCLDSTOP: u64 = 1;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
/// uc_flags bit marking a frame whose syscall restarts at rt_sigreturn (SA_RESTART);
/// the syscall number sits in bits 32..48. Linux only uses the low bits.
const UC_RESTART: u64 = 1 << 63;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;
/// sizeof(kernel ucontext) = flags 8 + link 8 + stack_t 24 + sigcontext 256 + sigset 8.
const UC_SIZE: u64 = 304;
const UC_MCONTEXT: u64 = 40;
const UC_SIGMASK: u64 = 296;
const SIGINFO_SIZE: u64 = 128;
/// A signal frame without its XSAVE state, with room for the alignment of both.
const MIN_FRAME: u64 = 8 + UC_SIZE + SIGINFO_SIZE + 64 + 16;

/// Per-thread signal state, shared with the process's thread registry so other
/// threads can direct signals here (tgkill) and see the mask (async injection).
pub struct ThreadSig {
    pub pending: AtomicU64,
    pub mask: AtomicU64,
    /// Ends the thread's `waiter::sleep`.
    pub wake: Arc<crate::waiter::Wake>,
    /// Payload of pending thread signals that have one (rt_tgsigqueueinfo, timers).
    pub queued: std::sync::Mutex<Queue>,
    /// `set_robust_list`: address of the list head.
    pub robust: AtomicU64,
    /// It is in a blocking call: /proc shows S.
    pub asleep: std::sync::atomic::AtomicBool,
    /// PR_SET_NAME of a thread; the main thread's name is the process's.
    pub comm: std::sync::Mutex<Vec<u8>>,
    /// Who traces it (ptrace.rs), and that the tracer wants it to stop.
    pub trace: std::sync::Mutex<Option<Arc<crate::ptrace::Link>>>,
    pub trap: std::sync::atomic::AtomicBool,
    /// With --strace: how many calls it has made, the number of the one that it is in plus one
    /// (0: none), and that it shall say where it is (`strace::watch`).
    pub calls: AtomicU64,
    pub doing: AtomicU64,
    pub show: std::sync::atomic::AtomicBool,
}

impl Default for ThreadSig {
    fn default() -> ThreadSig {
        ThreadSig {
            pending: 0.into(),
            mask: 0.into(),
            wake: crate::waiter::Wake::thread(),
            queued: Default::default(),
            robust: 0.into(),
            asleep: false.into(),
            comm: Default::default(),
            trace: Default::default(),
            trap: false.into(),
            calls: 0.into(),
            doing: 0.into(),
            show: false.into(),
        }
    }
}

pub const NO_ALTSTACK: (u64, u64, i32) = (0, 0, SS_DISABLE);

thread_local! {
    static TSIG: Arc<ThreadSig> = GIVEN.take().unwrap_or_default();
    /// What `begin_thread` was given for this thread.
    static GIVEN: Cell<Option<Arc<ThreadSig>>> = const { Cell::new(None) };
    /// sigaltstack: (sp, size, flags)
    pub static ALTSTACK: Cell<(u64, u64, i32)> = const { Cell::new(NO_ALTSTACK) };
    /// rt_sigsuspend: the mask to restore after the handler (saved in the frame).
    static SUSPEND_RESTORE: Cell<Option<u64>> = const { Cell::new(None) };
    /// The syscall that just returned EINTR and may restart (see `set_restart`).
    static RESTART: Cell<Option<u64>> = const { Cell::new(None) };
    /// When the current syscall gives up, once it has asked (see `deadline`).
    static DEADLINE: Cell<Option<Option<Instant>>> = const { Cell::new(None) };
    /// The current syscall waits with a socket's SO_RCVTIMEO or SO_SNDTIMEO.
    static LIMITED: Cell<bool> = const { Cell::new(false) };
    /// The current syscall is being done again (see `redo`).
    static REDONE: Cell<bool> = const { Cell::new(false) };
}

thread_local! {
    /// The Process this thread runs (see `bind_thread`).
    static PROC: Cell<*const Process> = const { Cell::new(std::ptr::null()) };
}

/// Lets code without a `&Process` (blocking socket I/O, signalfd) see signals.
pub fn bind_thread(p: &Process) {
    PROC.set(p);
}

pub(crate) fn bound() -> Option<&'static Process> {
    let pp = PROC.get();
    // SAFETY: set by bind_thread from the Arc<Process> that this thread's loop holds
    // for as long as it runs guest code (the only time these helpers are called).
    (!pp.is_null()).then(|| unsafe { &*pp })
}

/// Same as `Process::signal_pending` for the Process bound to this thread.
pub fn interrupted() -> bool {
    bound().is_some_and(|p| p.signal_pending()) || tp() & !mask() != 0
}

/// signalfd: signals in `set` pending for this thread (blocked or not).
pub fn pending_in(set: u64) -> bool {
    bound().map_or(tp(), |p| p.pending_set()) & set != 0
}

/// signalfd read: claims one pending signal in `set`.
pub fn take_bound(set: u64) -> Option<SigInfo> {
    bound()?.take_pending(set)
}

impl SigInfo {
    /// struct signalfd_siginfo (128 bytes).
    pub fn signalfd_bytes(&self) -> [u8; 128] {
        let mut b = [0u8; 128];
        let mut put = |off: usize, v: &[u8]| b[off..off + v.len()].copy_from_slice(v);
        put(0, &self.signo.to_le_bytes());
        put(8, &self.code.to_le_bytes());
        if self.code == crate::timer::SI_TIMER {
            put(24, &self.pid.to_le_bytes()); // ssi_tid = timer id
            put(32, &(self.status as u32).to_le_bytes()); // ssi_overrun
        } else {
            put(12, &self.pid.to_le_bytes());
            put(16, &self.uid.to_le_bytes());
            put(40, &self.status.to_le_bytes());
        }
        put(44, &(self.value as i32).to_le_bytes()); // ssi_int
        put(48, &self.value.to_le_bytes()); // ssi_ptr
        put(72, &self.addr.to_le_bytes());
        b
    }
}

/// The syscall `nr` (with `args`) returned EINTR: if the handler about to run has
/// SA_RESTART and the call is one Linux restarts (ERESTARTSYS), rt_sigreturn redoes it.
pub fn set_restart(nr: u64, args: &[u64; 6]) {
    let restartable = match nr {
        _ if LIMITED.get() => false, // signal(7): not where a socket has a time limit
        // read write ioctl pread pwrite readv writev sendfile connect accept sendto recvfrom
        // sendmsg recvmsg wait4 fcntl(F_SETLKW) flock waitid accept4 preadv pwritev;
        // open openat openat2 (FIFO opens wait for a partner: ERESTARTSYS)
        0 | 1 | 2 | 16..=20 | 40 | 42..=47 | 61 | 73 | 247 | 257 | 288 | 295 | 296 | 437 => true,
        // mq_timedsend mq_timedreceive futex_waitv (their timeouts are absolute)
        242 | 243 | 449 => true,
        72 => args[1] == 7 || args[1] == 38, // F_SETLKW, F_OFD_SETLKW
        // futex WAIT / WAIT_BITSET without a timeout (with one: EINTR, like Linux)
        202 => matches!(args[1] & 0x7f, 0 | 9) && args[3] == 0,
        _ => false,
    };
    RESTART.set(restartable.then_some(nr));
}

/// What `set_restart` found.
pub fn restarts() -> bool {
    RESTART.get().is_some()
}

/// A new syscall begins on this thread.
pub fn begin_call() {
    DEADLINE.set(None);
    LIMITED.set(false);
    REDONE.set(false);
}

/// A syscall returned EINTR but no handler runs here: a stop signal, or another thread
/// took the signal. Linux does the call again, with the time that is left.
pub fn redo() {
    if let Some(m) = SUSPEND_RESTORE.take() {
        set_mask(m); // the call installs its temporary mask again
    }
    REDONE.set(true);
}

pub fn redone() -> bool {
    REDONE.get()
}

/// When a call that waits for `d` (None = forever) gives up: the same time when it is redone.
/// shortcut: recvmmsg with SO_RCVTIMEO shares one deadline between its messages.
pub fn deadline(d: Option<Duration>) -> Option<Instant> {
    let t = DEADLINE
        .get()
        .unwrap_or_else(|| d.and_then(|d| Instant::now().checked_add(d)));
    DEADLINE.set(Some(t));
    t
}

/// `deadline` of a socket with SO_RCVTIMEO or SO_SNDTIMEO `d`: see `set_restart`.
pub fn socket_deadline(d: Option<Duration>) -> Option<Instant> {
    if d.is_some() {
        LIMITED.set(true);
    }
    deadline(d)
}

/// rt_sigreturn: the syscall number to redo, if the frame asked for a restart.
pub fn restart_of(uc_flags: u64) -> Option<u64> {
    (uc_flags & UC_RESTART != 0).then_some((uc_flags >> 32) & 0xffff)
}

pub fn set_suspend_restore(m: Option<u64>) {
    SUSPEND_RESTORE.set(m);
}

pub fn mask() -> u64 {
    TSIG.with(|t| t.mask.load(Ordering::Relaxed))
}

pub fn set_mask(m: u64) {
    let m = m & !(bit(SIGKILL) | bit(SIGSTOP));
    TSIG.with(|t| t.mask.store(m, Ordering::SeqCst));
    crate::proctab::blocks(m);
}

/// This thread's signal state (registered in `Process::gthreads`).
pub fn thread_sig() -> Arc<ThreadSig> {
    TSIG.with(|t| t.clone())
}

fn tp() -> u64 {
    TSIG.with(|t| t.pending.load(Ordering::SeqCst))
}

pub fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// A handler frame was set up in the thread context.
    Handler,
    Ignored,
    /// This signal's default action terminates the process.
    Fatal(u32),
}

/// What pending signals say, by number: one of each standard signal, any number of each
/// real-time one, in the order they were sent.
pub type Queue = std::collections::BTreeMap<u32, std::collections::VecDeque<SigInfo>>;

/// Makes `info` pending. A standard signal that already is stays as it was; a timer whose
/// signal is still pending counts an overrun in it.
fn enqueue(q: &std::sync::Mutex<Queue>, pending: &AtomicU64, info: SigInfo) {
    let sig = info.signo as u32;
    let mut q = q.lock().unwrap();
    let list = q.entry(sig).or_default();
    if pending.load(Ordering::SeqCst) & bit(sig) == 0 {
        list.clear();
    } else if info.code == crate::timer::SI_TIMER
        && let Some(i) = (list.iter_mut()).find(|i| i.code == info.code && i.pid == info.pid)
    {
        i.status = i.status.saturating_add(info.status).saturating_add(1);
        return;
    } else if sig < 32 || list.len() as u64 >= crate::rlimit::sigpending() {
        return;
    }
    list.push_back(info);
    pending.fetch_or(bit(sig), Ordering::SeqCst);
}

/// Takes one pending `sig`: None = there is none, Some(None) = nothing is known about it.
fn dequeue(q: &std::sync::Mutex<Queue>, pending: &AtomicU64, sig: u32) -> Option<Option<SigInfo>> {
    let mut q = q.lock().unwrap();
    if pending.load(Ordering::SeqCst) & bit(sig) == 0 {
        return None;
    }
    let list = q.entry(sig).or_default();
    let info = list.pop_front();
    if list.is_empty() {
        pending.fetch_and(!bit(sig), Ordering::SeqCst);
    }
    Some(info)
}

/// Linux siginfo_t (128 bytes) with the fields we fill.
#[derive(Clone, Copy)]
pub struct SigInfo {
    pub signo: i32,
    pub code: i32,
    pub pid: u32,
    pub status: i32,
    pub addr: u64,
    /// si_value (POSIX timers, sigqueue)
    pub value: u64,
    /// si_uid: the sender's real uid (the child's for SIGCHLD).
    pub uid: u32,
}

impl SigInfo {
    /// A thread-directed signal: tgkill/tkill => SI_TKILL with si_pid = our tgid (glibc's
    /// pthread_cancel and SIGSETXID handlers check both); the kernel's own SIGPIPE is SI_USER.
    pub fn tkill(sig: u32, pid: u32) -> SigInfo {
        SigInfo {
            code: if sig == 13 { 0 } else { -6 },
            ..SigInfo::user(sig, pid)
        }
    }

    pub fn user(sig: u32, pid: u32) -> SigInfo {
        SigInfo {
            signo: sig as i32,
            code: 0,
            pid,
            status: 0,
            addr: 0,
            value: 0,
            uid: 0,
        } // SI_USER
    }
    pub(crate) fn bytes(&self) -> [u8; SIGINFO_SIZE as usize] {
        let mut b = [0u8; SIGINFO_SIZE as usize];
        b[0..4].copy_from_slice(&self.signo.to_le_bytes());
        b[8..12].copy_from_slice(&self.code.to_le_bytes());
        if self.code == crate::timer::SI_TIMER {
            // si_tid, si_overrun, si_value
            b[16..20].copy_from_slice(&self.pid.to_le_bytes());
            b[20..24].copy_from_slice(&self.status.to_le_bytes());
            b[24..32].copy_from_slice(&self.value.to_le_bytes());
        } else if self.signo == 31 && self.code == 1 {
            // SYS_SECCOMP: si_errno = RET_DATA, si_call_addr, si_syscall, si_arch
            b[4..8].copy_from_slice(&(self.value as i32).to_le_bytes());
            b[16..24].copy_from_slice(&self.addr.to_le_bytes());
            b[24..28].copy_from_slice(&self.status.to_le_bytes());
            b[28..32].copy_from_slice(&crate::seccomp::AUDIT_ARCH_X86_64.to_le_bytes());
        } else if self.addr != 0 {
            b[16..24].copy_from_slice(&self.addr.to_le_bytes()); // si_addr (SIGSEGV/SIGBUS/SIGILL/SIGFPE)
        } else {
            b[16..20].copy_from_slice(&self.pid.to_le_bytes());
            b[20..24].copy_from_slice(&self.uid.to_le_bytes());
            if self.value != 0 {
                b[24..32].copy_from_slice(&self.value.to_le_bytes());
            } else {
                b[24..28].copy_from_slice(&self.status.to_le_bytes());
            }
        }
        b
    }
}

/// A live guest thread, for signal targeting and async injection.
pub struct GThread {
    /// Real thread handle (SUSPEND_RESUME | GET/SET_CONTEXT), closed on drop; 0 like `ctx`
    /// until a new thread runs.
    pub handle: usize,
    /// The ThreadCtx it runs; updated before an old one is freed (execve).
    pub ctx: usize,
    pub sig: Arc<ThreadSig>,
}

impl Drop for GThread {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: handle from cpu::current_thread_handle, owned by this entry.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.handle as _) };
        }
    }
}

impl Process {
    /// Marks a process-directed signal pending (kill, SIGCHLD, timers) and makes a
    /// thread that does not block it notice even if it spins in guest code.
    pub fn raise(&self, info: SigInfo) {
        self.raise_timer(info, None);
    }

    /// The signal of a timer, to thread `tid` or the process.
    pub fn raise_timer(&self, info: SigInfo, tid: Option<u32>) {
        let sig = info.signo as u32;
        self.job_generate(sig);
        if self.discards(sig, tid) {
            return;
        }
        match tid {
            None => {
                self.reserve_for_leader(sig);
                enqueue(&self.sig_info, &self.sig_pending, info);
            }
            Some(t) => match self.gthreads.lock().unwrap().get(&t) {
                Some(g) => enqueue(&g.sig.queued, &g.sig.pending, info),
                None => return,
            },
        }
        self.kick(sig, tid);
    }

    /// tgkill/tkill to thread `tid` of this process.
    pub fn raise_tid(&self, tid: u32, sig: u32) -> R<()> {
        self.raise_tid_info(tid, sig, None)
    }

    /// `raise_tid` with a siginfo (rt_tgsigqueueinfo, SIGEV_THREAD_ID timers).
    pub fn raise_tid_info(&self, tid: u32, sig: u32, info: Option<SigInfo>) -> R<()> {
        self.job_generate(sig);
        if self.discards(sig, Some(tid)) {
            return if tid == crate::current_tid()
                || self.gthreads.lock().unwrap().contains_key(&tid)
            {
                Ok(())
            } else {
                Err(engine_abi::errno::ESRCH)
            };
        }
        if tid == crate::current_tid() {
            match info {
                Some(i) => TSIG.with(|t| enqueue(&t.queued, &t.pending, i)),
                None => raise_thread(sig),
            }
            return Ok(());
        }
        let g = self.gthreads.lock().unwrap();
        let t = g.get(&tid).ok_or(engine_abi::errno::ESRCH)?;
        match info {
            Some(i) => enqueue(&t.sig.queued, &t.sig.pending, i),
            None => _ = t.sig.pending.fetch_or(bit(sig), Ordering::SeqCst),
        }
        drop(g);
        self.kick(sig, Some(tid));
        Ok(())
    }

    /// Generation side of job control: SIGCONT resumes a stopped process (whatever
    /// its disposition) and drops pending stop signals; a stop signal drops a
    /// pending SIGCONT.
    fn job_generate(&self, sig: u32) {
        if STOP_SET & bit(sig) != 0 {
            self.sig_pending.fetch_and(!bit(SIGCONT), Ordering::SeqCst);
            return;
        }
        if sig != SIGCONT {
            return;
        }
        self.sig_pending.fetch_and(!STOP_SET, Ordering::SeqCst);
        for t in self.gthreads.lock().unwrap().values() {
            t.sig.pending.fetch_and(!STOP_SET, Ordering::SeqCst);
        }
        let was = std::mem::take(&mut *self.stop.sig.lock().unwrap());
        self.stop.cv.notify_all();
        if was != 0 {
            crate::proctab::set_job(crate::proctab::JOB_CONTINUED, SIGCONT);
            self.notify_parent(6, SIGCONT); // CLD_CONTINUED
        }
    }

    /// A syscall returned EINTR: if every deliverable pending signal is a stop signal
    /// with its default action, takes them, stops the process, and returns true once
    /// continued so the caller redoes the call (Linux restarts it: no handler ran).
    pub fn stopped_for(&self) -> bool {
        let pend = (self.sig_pending.load(Ordering::SeqCst) & !self.reserved() | tp()) & !mask();
        if pend == 0 || pend & !STOP_SET != 0 || crate::ptrace::mine().is_some() {
            return false;
        }
        {
            let s = self.sig.lock().unwrap();
            if (19..=22).any(|g| pend & bit(g) != 0 && s.actions[g as usize].handler != 0) {
                return false; // a SIGTSTP/TTIN/TTOU handler: EINTR + handler
            }
        }
        self.sig_pending.fetch_and(!pend, Ordering::SeqCst);
        TSIG.with(|t| t.pending.fetch_and(!pend, Ordering::SeqCst));
        self.do_stop(pend.trailing_zeros() + 1);
        // a tracer that attached while it was stopped: on to the delivery point, to tell it
        crate::ptrace::mine().is_none()
    }

    pub fn stopped(&self) -> bool {
        *self.stop.sig.lock().unwrap() != 0
    }

    /// Parks the calling guest thread while the process is stopped.
    pub(crate) fn stop_point(&self) {
        let mut s = self.stop.sig.lock().unwrap();
        // a traced thread stops in `trace_point`
        while *s != 0 && !self.zapped() && crate::ptrace::mine().is_none() {
            s = self.stop.cv.wait(s).unwrap();
        }
    }

    /// Default action of a stop signal: stop every thread (the others park at their
    /// next delivery point; spinning ones are kicked there) and tell the parent.
    /// shortcut: a thread the kick cannot reach within ~50 ms (inside a stub) keeps
    /// running guest code until its next syscall.
    /// Init never stops; an orphaned process group stops for SIGSTOP only.
    fn do_stop(&self, sig: u32) {
        if self.pid == 1 || (sig != SIGSTOP && crate::proctab::pgrp_orphaned(self)) {
            return;
        }
        *self.stop.sig.lock().unwrap() = sig;
        if !crate::ptrace::by_parent(self) {
            crate::proctab::set_job(crate::proctab::JOB_STOPPED, sig);
            self.notify_parent(5, sig); // CLD_STOPPED
        }
        let me = crate::current_tid();
        for _ in 0..50 {
            let mut retry = false;
            {
                let g = self.gthreads.lock().unwrap();
                for (t, e) in g.iter() {
                    if *t == me || !self.stopped() {
                        continue;
                    }
                    // SAFETY: entries are removed (under this lock) before their
                    // thread exits or frees its ctx, so handle and ctx are live.
                    let k = unsafe {
                        engine_cpu::cpu::interrupt(e.handle as _, e.ctx as *mut ThreadCtx)
                    };
                    retry |= k == engine_cpu::cpu::Kick::Retry;
                }
            }
            if !retry {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        self.stop_point();
    }

    /// SIGCHLD with CLD_STOPPED/CLD_CONTINUED to the parent (none for init).
    fn notify_parent(&self, code: u32, status: u32) {
        let pp = crate::proctab::ppid(self);
        if pp != 0 {
            let _ = crate::sigbox::send_code(self, pp, SIGCHLD, code << 16 | status);
        }
    }

    /// Linux discards an ignored signal when it is generated (so it never interrupts
    /// a blocking call), unless the target blocks it (sigwait/signalfd may want it).
    fn discards(&self, sig: u32, tid: Option<u32>) -> bool {
        if crate::ptrace::any() {
            return false; // the tracer sees it first
        }
        let h = self.sig.lock().unwrap().actions[sig as usize].handler;
        let ignored = h == 1 || (h == 0 && matches!(sig, 17 | 18 | 23 | 28));
        if !ignored {
            return false;
        }
        let me = crate::current_tid();
        let g = self.gthreads.lock().unwrap();
        let blocks = |t: u32| {
            if t == me {
                mask() & bit(sig) != 0
            } else {
                g.get(&t)
                    .is_some_and(|e| e.sig.mask.load(Ordering::SeqCst) & bit(sig) != 0)
            }
        };
        match tid {
            Some(t) => !blocks(t),
            None => !g.keys().any(|&t| blocks(t)) && !(g.is_empty() && mask() & bit(sig) != 0),
        }
    }

    /// The main thread blocks `sig`; asked by it, or by a thread of the engine.
    pub fn leader_blocks(&self, sig: u32) -> bool {
        let g = self.gthreads.lock().unwrap();
        let m = match g.get(&self.pid) {
            Some(t) if crate::current_tid() != self.pid => t.sig.mask.load(Ordering::SeqCst),
            _ => mask(),
        };
        m & bit(sig) != 0
    }

    /// Every live thread blocks `sig` (then a process-directed one waits).
    pub fn blocked_everywhere(&self, sig: u32) -> bool {
        let g = self.gthreads.lock().unwrap();
        !g.is_empty()
            && g.values()
                .all(|t| t.sig.mask.load(Ordering::SeqCst) & bit(sig) != 0)
    }

    /// Wakes thread `tid`, which is no longer shown as asleep from here on: whoever sees S after
    /// a kill() may count on the signal having been taken.
    fn rouse(&self, tid: u32, t: &ThreadSig) {
        t.asleep.store(false, Ordering::SeqCst);
        if tid == self.pid {
            crate::proctab::set_state(crate::proctab::SLEEPING, false);
        }
        t.wake.set();
    }

    /// Async injection: stops a thread that can take pending `sig` (`tid` or any)
    /// at its next guest instruction so the run loop delivers it. Threads inside a
    /// syscall deliver on return by themselves. Never targets the calling thread.
    pub fn kick(&self, sig: u32, tid: Option<u32>) {
        use engine_cpu::cpu::{Kick, interrupt};
        let me = crate::current_tid();
        // The main thread alone, if the signal is its to take; else everybody, those that
        // block it too (sigwait and signalfd sleep on it).
        if tid.is_none() && self.offer_leader(sig) {
            return;
        }
        for (t, e) in self.gthreads.lock().unwrap().iter() {
            if tid.is_none_or(|x| x == *t) {
                self.rouse(*t, &e.sig);
            }
        }
        for _ in 0..50 {
            let mut retry = false;
            {
                let g = self.gthreads.lock().unwrap();
                let still = match tid {
                    Some(t) => g
                        .get(&t)
                        .is_some_and(|e| e.sig.pending.load(Ordering::SeqCst) & bit(sig) != 0),
                    None => self.sig_pending.load(Ordering::SeqCst) & bit(sig) != 0,
                };
                if !still {
                    return;
                }
                for (t, e) in g.iter() {
                    if *t == me
                        || tid.is_some_and(|x| x != *t)
                        || e.sig.mask.load(Ordering::SeqCst) & bit(sig) != 0
                    {
                        continue;
                    }
                    // SAFETY: entries are removed (under this lock) before their
                    // thread exits or frees its ctx, so handle and ctx are live.
                    match unsafe { interrupt(e.handle as _, e.ctx as *mut ThreadCtx) } {
                        Kick::Armed => return,
                        Kick::Retry => retry = true,
                        Kick::InHost => {}
                    }
                }
            }
            if !retry {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// A process signal goes to the main thread if that does not block it (Linux:
    /// complete_signal). Until it has had its chance the other threads leave it alone.
    fn reserve_for_leader(&self, sig: u32) {
        let g = self.gthreads.lock().unwrap();
        let wants = |m: &GThread| m.sig.mask.load(Ordering::SeqCst) & bit(sig) == 0;
        if g.len() > 1 && g.get(&self.pid).is_some_and(wants) {
            self.sig_reserved.fetch_or(bit(sig), Ordering::SeqCst);
        }
    }

    /// The process signals that are the main thread's to take, not the caller's.
    fn reserved(&self) -> u64 {
        if crate::current_tid() == self.pid {
            0
        } else {
            self.sig_reserved.load(Ordering::SeqCst)
        }
    }

    /// Wakes the main thread alone for a signal reserved for it and gives it some time,
    /// after which anybody may have it (it may sit where nothing wakes it). False if the
    /// others have to be told.
    fn offer_leader(&self, sig: u32) -> bool {
        use engine_cpu::cpu::{Kick, interrupt};
        if self.sig_reserved.load(Ordering::SeqCst) & bit(sig) == 0 {
            return false;
        }
        if crate::current_tid() == self.pid {
            return true; // it takes it on the way out of this system call
        }
        let mut armed = false;
        for _ in 0..20 {
            match self.gthreads.lock().unwrap().get(&self.pid) {
                Some(m) if m.sig.mask.load(Ordering::SeqCst) & bit(sig) == 0 => {
                    self.rouse(self.pid, &m.sig);
                    // SAFETY: entries are removed (under this lock) before their thread
                    // exits or frees its ctx, so handle and ctx are live.
                    armed = armed
                        || unsafe { interrupt(m.handle as _, m.ctx as *mut ThreadCtx) }
                            == Kick::Armed;
                }
                _ => break,
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            if self.sig_pending.load(Ordering::SeqCst) & bit(sig) == 0 {
                return true;
            }
        }
        self.sig_reserved.fetch_and(!bit(sig), Ordering::SeqCst);
        false
    }

    /// `dequeue` of a process signal.
    fn take_process(&self, sig: u32) -> Option<Option<SigInfo>> {
        let taken = dequeue(&self.sig_info, &self.sig_pending, sig);
        if taken.is_some() {
            self.sig_reserved.fetch_and(!bit(sig), Ordering::SeqCst);
        }
        self.count_overrun(taken.flatten());
        taken
    }

    /// The program gets the signal `i`, maybe a timer's.
    fn count_overrun(&self, i: Option<SigInfo>) {
        if let Some(i) = i.filter(|i| i.code == crate::timer::SI_TIMER) {
            self.timers.delivered(i.pid as i32, i.status);
        }
    }

    /// Takes thread signal `sig`: what was queued, else a tkill.
    fn take_thread(&self, sig: u32) -> SigInfo {
        let taken = TSIG.with(|t| dequeue(&t.queued, &t.pending, sig)).flatten();
        self.count_overrun(taken);
        taken.unwrap_or_else(|| SigInfo {
            uid: self.cred.lock().unwrap().uid[0],
            ..SigInfo::tkill(sig, self.pid)
        })
    }

    /// Claims a pending signal in `set` without running its handler (sigtimedwait).
    pub fn take_pending(&self, set: u64) -> Option<SigInfo> {
        let tp = tp() & set;
        if tp != 0 {
            return Some(self.take_thread(tp.trailing_zeros() + 1));
        }
        loop {
            let pp = self.sig_pending.load(Ordering::SeqCst) & set & !self.reserved();
            if pp == 0 {
                return None;
            }
            let sig = pp.trailing_zeros() + 1;
            if let Some(i) = self.take_process(sig) {
                return Some(i.unwrap_or(SigInfo::user(sig, 0)));
            }
        }
    }

    pub fn pending_set(&self) -> u64 {
        self.sig_pending.load(Ordering::SeqCst) | tp()
    }

    /// A deliverable (unblocked) signal is pending for the calling thread.
    pub fn signal_pending(&self) -> bool {
        (self.sig_pending.load(Ordering::SeqCst) & !self.reserved() | tp()) & !mask() != 0
            || self.zapped()
            || crate::ptrace::trap_pending()
    }

    /// Delivers at most one pending signal to the calling thread's `ctx`.
    /// Returns Some(sig) if its default action terminates the process.
    pub fn deliver_pending(&self, ctx: &mut ThreadCtx) -> Option<u32> {
        self.stop_point();
        self.trace_point(ctx);
        loop {
            let tp = tp() & !mask();
            let pp = self.sig_pending.load(Ordering::SeqCst) & !mask() & !self.reserved();
            let info = if tp != 0 {
                self.take_thread(tp.trailing_zeros() + 1)
            } else if pp != 0 {
                let sig = pp.trailing_zeros() + 1;
                match self.take_process(sig) {
                    None => continue, // another thread took it
                    Some(i) => i.unwrap_or(SigInfo::user(sig, 0)),
                }
            } else {
                return None;
            };
            let Some(info) = self.trace_signal(ctx, info) else {
                continue;
            };
            match self.deliver(ctx, info) {
                Delivery::Handler => return None,
                Delivery::Ignored => self.trace_point(ctx),
                Delivery::Fatal(by) => return Some(by),
            }
        }
    }

    pub fn deliver(&self, ctx: &mut ThreadCtx, info: SigInfo) -> Delivery {
        let sig = info.signo as u32;
        let act = {
            let mut s = self.sig.lock().unwrap();
            let a = s.actions[sig as usize];
            if a.handler > 1 && a.flags & SA_RESETHAND != 0 {
                s.actions[sig as usize].handler = 0; // flags and mask stay
                crate::proctab::handles(&s);
            }
            a
        };
        match act.handler {
            1 => return Delivery::Ignored,
            // SIGCHLD SIGCONT SIGURG SIGWINCH ignore; stop signals stop (see do_stop).
            0 if matches!(sig, 17 | 18 | 23 | 28) => return Delivery::Ignored,
            0 if STOP_SET & bit(sig) != 0 => {
                self.do_stop(sig);
                return Delivery::Ignored;
            }
            0 => return Delivery::Fatal(sig),
            _ => {}
        }
        if act.flags & SA_RESTORER == 0 && ctx.a64.is_none() {
            return Delivery::Fatal(sig); // no way back from the handler
        }
        match self.build_frame(ctx, &act, info) {
            Ok(()) => Delivery::Handler,
            // could not write the frame: the kernel forces SIGSEGV, whose handler
            // may well run (it need not use the same stack)
            Err(_) if sig != 11 && mask() & bit(11) == 0 => self.deliver(
                ctx,
                SigInfo {
                    code: crate::timer::SI_KERNEL,
                    ..SigInfo::user(11, 0)
                },
            ),
            Err(_) => Delivery::Fatal(11),
        }
    }

    fn build_frame(&self, ctx: &mut ThreadCtx, act: &KSigaction, info: SigInfo) -> R<()> {
        if ctx.a64.is_some() {
            return a64::build_frame(self, ctx, act, info);
        }
        let m = &self.mem;
        let r = &ctx.regs;
        let (ass, asz, aflags) = ALTSTACK.get();
        let on_alt = aflags != SS_DISABLE && r.rsp > ass && r.rsp <= ass + asz;
        let mut sp = if act.flags & SA_ONSTACK != 0 && aflags != SS_DISABLE && !on_alt {
            ass + asz
        } else {
            r.rsp - 128
        };
        // FPU/XSAVE state
        let xs = engine_cpu::cpu::frame_xsave_size() as u64;
        let alt = on_alt || act.flags & SA_ONSTACK != 0 && aflags != SS_DISABLE;
        if alt && sp.saturating_sub(ass) < xs + MIN_FRAME {
            return Err(EFAULT); // would overflow the alternate stack
        }
        sp = (sp - xs) & !63;
        let fpstate = sp;
        write(m, fpstate, &ctx.xsave[..xs as usize])?;
        // frame: [pretcode][ucontext][siginfo], with (frame + 8) 16-byte aligned
        let frame = ((sp - (8 + UC_SIZE + SIGINFO_SIZE)) & !15) - 8;
        let uc = frame + 8;
        let si = uc + UC_SIZE;
        write_val(m, frame, &act.restorer)?;
        let mut u = [0u64; (UC_SIZE / 8) as usize];
        if let Some(nr) = RESTART.take().filter(|_| act.flags & SA_RESTART != 0) {
            u[0] = UC_RESTART | nr << 32;
        }
        u[2] = ass;
        u[3] = (if on_alt { SS_ONSTACK } else { aflags }) as u32 as u64;
        u[4] = asz;
        // trapno, err and cr2, as the processor gives them: QEMU looks there whether it was a write
        let (trap, err, cr2) = match (info.signo, info.code) {
            _ if info.code <= 0 || info.pid != 0 => (0, 0, 0),
            (11, SI_KERNEL) => (13, 0, 0),
            (7 | 11, code) => {
                let access = match ctx.fault_access {
                    1 => 2,
                    8 => 16,
                    _ => 0,
                };
                // bit 0: there is a page, but not for this
                let there = code == 2 && m.vma_at(info.addr).is_some_and(|v| v.1.prot != 0);
                (14, 4 | access | there as u64, info.addr)
            }
            (8, code) => (if code == 1 { 0 } else { 19 }, 0, 0),
            (4, _) => (6, 0, 0),
            (5, code) => (if code == 2 { 1 } else { 3 }, 0, 0),
            _ => (0, 0, 0),
        };
        let mc = [
            r.r8,
            r.r9,
            r.r10,
            r.r11,
            r.r12,
            r.r13,
            r.r14,
            r.r15,
            r.rdi,
            r.rsi,
            r.rbp,
            r.rbx,
            r.rdx,
            r.rax,
            r.rcx,
            r.rsp,
            engine_cpu::cpu::shown_rip(r.rip),
            r.rflags,
            0x2b_0000_0000_0033, // cs=0x33, gs=0, fs=0, ss=0x2b
            err,
            trap,
            mask(),
            cr2,
            fpstate,
            engine_cpu::cpu::scratch_get(), // __reserved1[0]: fs: stub scratch slot (D56)
        ];
        u[(UC_MCONTEXT / 8) as usize..(UC_MCONTEXT / 8) as usize + mc.len()].copy_from_slice(&mc);
        u[(UC_SIGMASK / 8) as usize] = SUSPEND_RESTORE.take().unwrap_or(mask());
        // SAFETY: plain u64 array viewed as bytes.
        let ub = unsafe { std::slice::from_raw_parts(u.as_ptr() as *const u8, UC_SIZE as usize) };
        write(m, uc, ub)?;
        write(m, si, &info.bytes())?;
        let sig = info.signo as u32;
        let mut newmask = mask() | act.mask;
        if act.flags & SA_NODEFER == 0 {
            newmask |= bit(sig);
        }
        set_mask(newmask);
        let r = &mut ctx.regs;
        r.rsp = frame;
        r.rip = act.handler;
        r.rdi = sig as u64;
        r.rsi = si;
        r.rdx = uc;
        r.rax = 0;
        r.rflags &= !(1 << 10 | 1 << 8); // clear DF and TF like the kernel
        ctx.reset_fpu(); // a handler starts with a clean FPU
        Ok(())
    }

    /// Where a thread really goes on that the program sends to `rip`.
    pub(crate) fn real_rip(&self, rip: u64) -> u64 {
        use engine_cpu::cpu::{PATCH_AROUND, PATCH_BEFORE};
        if self.mem.patches_late() {
            crate::memory::first_run(self, rip); // else it would change under this thread
        }
        let mut code = [0u8; PATCH_AROUND];
        let from = rip.wrapping_sub(PATCH_BEFORE as u64);
        match crate::guest::read(&self.mem, from, &mut code) {
            Ok(()) if !engine_cpu::a64::active() => engine_cpu::cpu::real_rip(rip, &code),
            _ => rip,
        }
    }

    /// rt_sigreturn: restore the context saved by `build_frame` (ucontext at rsp).
    /// Returns the syscall to restart (SA_RESTART frame), if any.
    pub fn sigreturn(&self, ctx: &mut ThreadCtx) -> R<Option<u64>> {
        let uc = ctx.regs.rsp;
        let u: [u64; (UC_SIZE / 8) as usize] = read_val(&self.mem, uc)?;
        let mc = &u[(UC_MCONTEXT / 8) as usize..];
        let r = &mut ctx.regs;
        [
            r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx,
            r.rdx, r.rax, r.rcx, r.rsp, r.rip,
        ] = mc[..17].try_into().unwrap();
        r.rip = self.real_rip(r.rip);
        // user-changeable flags only (CF PF AF ZF SF TF DF OF AC)
        const USER: u64 = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x800 | 0x40000;
        r.rflags = (r.rflags & !USER) | (mc[17] & USER);
        engine_cpu::cpu::scratch_set(mc[24]);
        let fpstate = mc[23];
        if fpstate != 0 {
            let xs = engine_cpu::cpu::frame_xsave_size();
            crate::guest::read(&self.mem, fpstate, &mut ctx.xsave[..xs])?;
        }
        set_mask(u[(UC_SIGMASK / 8) as usize]);
        Ok(restart_of(u[0]))
    }
}

/// A handler on another stack for SIGSEGV or SIGBUS expects to run when the stack is used
/// up, and Go expects it on stacks of a few KiB: `watch_faults`.
pub fn wants_watch(sig: usize, a: &KSigaction) -> bool {
    matches!(sig, 7 | 11)
        && a.handler > 1
        && a.flags & SA_ONSTACK != 0
        && !engine_cpu::a64::active()
}

/// sigaltstack(ss, old_ss), called with the stack pointer at `now`.
pub fn sigaltstack(p: &Process, ss: u64, old: u64, now: u64) -> R<()> {
    let (sp, size, flags) = ALTSTACK.get();
    let on = flags != SS_DISABLE && now > sp && now <= sp + size;
    if old != 0 {
        let o: [u64; 3] = [
            sp,
            (if on { SS_ONSTACK } else { flags }) as u32 as u64,
            size,
        ];
        write_val(&p.mem, old, &o)?;
    }
    if ss != 0 {
        if on {
            return Err(EPERM);
        }
        let n: [u64; 3] = read_val(&p.mem, ss)?;
        let fl = n[1] as i32;
        // SS_AUTODISARM (bit 31) is accepted and ignored
        if !matches!(fl & i32::MAX, 0 | SS_ONSTACK | SS_DISABLE) {
            return Err(EINVAL);
        }
        if fl & SS_DISABLE != 0 {
            ALTSTACK.set((0, 0, SS_DISABLE));
        } else {
            // MINSIGSTKSZ; x86-64 has no other for a larger register state unless it is booted
            // with strict_sas_size
            let min = if engine_cpu::a64::active() {
                5120
            } else {
                2048
            };
            if n[2] < min {
                return Err(ENOMEM);
            }
            ALTSTACK.set((n[0], n[2], 0));
        }
    }
    Ok(())
}

/// tgkill/tkill to the calling thread itself.
pub fn raise_thread(sig: u32) {
    TSIG.with(|t| t.pending.fetch_or(bit(sig), Ordering::SeqCst));
}

/// Fork child: reset per-thread state (the altstack follows, the mask is kept).
pub fn init_thread(mask: u64) {
    set_mask(mask);
    TSIG.with(|t| t.pending.store(0, Ordering::SeqCst));
    ALTSTACK.set(NO_ALTSTACK);
}

/// First thing in a new guest thread: its signal state, by which others know it already.
pub fn begin_thread(sig: Arc<ThreadSig>) {
    GIVEN.set(Some(sig));
}

pub const SI_KERNEL: i32 = 0x80;

/// si_code of SIGFPE for x87/SSE exception flags (Linux: fpu__exception_code).
pub fn fpe_code(flags: u32) -> i32 {
    match flags {
        f if f & 1 != 0 => 7,    // FPE_FLTINV
        f if f & 4 != 0 => 3,    // FPE_FLTDIV
        f if f & 8 != 0 => 4,    // FPE_FLTOVF
        f if f & 0x12 != 0 => 5, // FPE_FLTUND, also denormal
        _ => 6,                  // FPE_FLTRES
    }
}

/// Windows exception code -> (Linux signal, si_code). Of an access violation the caller knows
/// whether anything is mapped there.
pub fn fault_signal(code: u32) -> (u32, i32) {
    match code {
        0xC000_001D => (4, 2),               // ILLEGAL_INSTRUCTION -> ILL_ILLOPN
        0xC000_0096 => (11, SI_KERNEL),      // PRIV_INSTRUCTION: #GP
        0xC000_008D | 0xC000_0093 => (8, 5), // denormal, underflow -> FPE_FLTUND
        0xC000_008E => (8, 3),
        0xC000_008F => (8, 6),
        0xC000_0090 | 0xC000_0092 => (8, 7), // invalid, x87 stack
        0xC000_0091 => (8, 4),
        0xC000_02B4 | 0xC000_02B5 => (8, 0), // the caller reads MXCSR
        0xC000_0094 | 0xC000_0095 => (8, 1), // INT_DIVIDE_BY_ZERO / OVERFLOW -> SIGFPE
        0x8000_0003 => (5, SI_KERNEL),       // BREAKPOINT -> SIGTRAP
        0x8000_0004 => (5, 2),               // SINGLE_STEP -> TRAP_TRACE
        0xC000_0005 => (11, 1),              // SEGV_MAPERR
        0x8000_0002 => (7, 1),               // DATATYPE_MISALIGNMENT -> SIGBUS
        _ => (11, 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fork child whose main thread does not run yet (F169).
    #[test]
    fn a_starting_process_has_its_mask() {
        let dir = std::env::temp_dir().join(format!("winlinux-test-mask-{}", std::process::id()));
        let store = engine_vfs::Store::new(&dir).unwrap();
        // never opened: no file is asked for
        let layer = engine_vfs::layer::Layer::open_later(&dir.join("none"));
        let ov = engine_vfs::Overlay::new(store, layer, Vec::new());
        let p = Process::new(ov, "test", false).unwrap();
        init_thread(bit(SIGCHLD) | bit(15));
        p.announce_main();
        // asked as the listener of the mailbox does, by a thread with a mask of its own
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(!p.discards(SIGCHLD, None) && p.discards(28, None));
                assert!(p.blocked_everywhere(15) && !p.blocked_everywhere(10));
                p.raise(SigInfo::user(SIGCHLD, 0));
            });
        });
        assert_eq!(p.pending_set(), bit(SIGCHLD));
        drop(p);
        _ = std::fs::remove_dir_all(&dir);
    }
}
