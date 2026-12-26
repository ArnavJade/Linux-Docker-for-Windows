//! ptrace(2) and what the wait calls tell about traced threads.
//!
//! The engine is the kernel of both sides, so Windows' debug API has no part in this. A
//! traced thread has a section `Local\winlinux-pt-<container>-<tid>` (`Shared`) and an event:
//! it puts its registers there and sleeps, the tracer reads and changes them and sets the
//! event. Who starts tracing whom goes through the mailboxes of the processes (sigbox.rs).
//! shortcut: any thread of the tracer may give the requests, not only the one that attached.

use crate::guest::{read_val, write, write_val};
use crate::proctab;
use crate::signal::{self, SigInfo, ThreadSig};
use crate::{Flow, Process, R};
use engine_abi::Iovec;
use engine_abi::errno::*;
use engine_cpu::ThreadCtx;
use engine_cpu::cpu::{Kick, XSAVE_SIZE, interrupt, shown_rip, xsave_size};
use engine_vfs::named::{CreateEventW, CreateFileMappingW, OpenEventW, OpenFileMappingW};
use engine_vfs::peer;
use std::cell::{Cell, UnsafeCell};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

const O_SYSGOOD: u32 = 1;
const O_FORK: u32 = 2;
const O_VFORK: u32 = 4;
const O_CLONE: u32 = 8;
const O_EXEC: u32 = 0x10;
const O_VFORK_DONE: u32 = 0x20;
const O_EXIT: u32 = 0x40;
const O_EXITKILL: u32 = 0x10_0000;
const O_ALL: u32 = 0x30_00ff;

const EV_FORK: u32 = 1;
const EV_VFORK: u32 = 2;
const EV_CLONE: u32 = 3;
const EV_EXEC: u32 = 4;
const EV_VFORK_DONE: u32 = 5;
const EV_EXIT: u32 = 6;
const EV_STOP: u32 = 128;

const SIGKILL: u32 = 9;
const SIGTRAP: u32 = 5;
const SIGSTOP: u32 = 19;
const CLD_TRAPPED: u32 = 4;

/// How a stopped thread goes on (`Shared::mode`).
const CONT: u32 = 7;
const STEP: u32 = 9;
const DETACH: u32 = 17;
const SYSCALL: u32 = 24;
const LISTEN: u32 = 0x4208;

/// `Shared::stop` and `exit` are not 0 when they say something.
const SET: u32 = 1 << 31;

/// Registers as in user_regs_struct: r15 .. gs.
const REGS: usize = 27;
const ORIG_RAX: usize = 15;

#[repr(C)]
struct Frame {
    regs: [u64; REGS],
    info: [u8; 128],
    /// The tracer has changed: 1 the registers, 2 the siginfo, 4 the FPU state.
    changed: u32,
    xsave: [u8; XSAVE_SIZE],
}

#[repr(C)]
struct Shared {
    /// 0 = not traced (any more).
    tracer: AtomicU32,
    tgid: AtomicU32,
    options: AtomicU32,
    seized: AtomicU32,
    /// The tracee's process knows it is traced.
    ready: AtomicU32,
    /// SET | signal | event << 8 while it is stopped.
    stop: AtomicU32,
    /// What a wait still has to tell of (cleared by the wait that does).
    news: AtomicU32,
    /// SET | wait status, once the thread has ended.
    exit: AtomicU32,
    mode: AtomicU32,
    /// The signal it goes on with.
    signal: AtomicU32,
    /// 1 = stopped at the entry of a system call, 2 = at its end, 0 = elsewhere.
    at: AtomicU32,
    /// It has a siginfo (not in a group stop).
    has_info: AtomicU32,
    msg: AtomicU64,
    mask: AtomicU64,
    frame: UnsafeCell<Frame>,
}

/// One traced thread, as its tracer and its process see it.
pub struct Link {
    sh: *const Shared,
    sec: HANDLE,
    resume: HANDLE,
}

// SAFETY: the handles may be used from any thread; `Shared` is made of atomics, except for
// `frame`: that belongs to the tracer while `stop` is set and to the tracee otherwise.
unsafe impl Send for Link {}
// SAFETY: as above.
unsafe impl Sync for Link {}

impl Drop for Link {
    fn drop(&mut self) {
        // SAFETY: our own view and handles, not used after this.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.sh as _,
            });
            CloseHandle(self.sec);
            CloseHandle(self.resume);
        }
    }
}

impl Link {
    /// The section of thread `tid`; None if there is none and `create` is false.
    fn open(host: &[u8], tid: u32, create: bool) -> Option<Link> {
        let h = String::from_utf8_lossy(host);
        let wide = |s: String| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
        let sec = wide(format!("Local\\winlinux-pt-{h}-{tid}"));
        let ev = wide(format!("Local\\winlinux-ptev-{h}-{tid}"));
        let size = size_of::<Shared>();
        // SAFETY: named objects of our own; every handle is checked, and closed by `drop`.
        unsafe {
            let sec = if create {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    size as u32,
                    sec.as_ptr(),
                )
            } else {
                OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, sec.as_ptr())
            };
            if sec.is_null() {
                return None;
            }
            let resume = if create {
                CreateEventW(std::ptr::null(), 0, 0, ev.as_ptr())
            } else {
                OpenEventW(EVENT_ALL_ACCESS, 0, ev.as_ptr())
            };
            let v = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, size);
            if resume.is_null() || v.Value.is_null() {
                CloseHandle(sec);
                if !resume.is_null() {
                    CloseHandle(resume);
                }
                return None;
            }
            Some(Link {
                sh: v.Value as _,
                sec,
                resume,
            })
        }
    }

    fn sh(&self) -> &Shared {
        // SAFETY: mapped for as long as `self`; all bit patterns are valid.
        unsafe { &*self.sh }
    }

    /// The frame, for the side whose turn it is (see `Sync`).
    fn frame<T>(&self, f: impl FnOnce(&mut Frame) -> T) -> T {
        // SAFETY: the other side does not touch it now, and `f` cannot keep it.
        f(unsafe { &mut *self.sh().frame.get() })
    }

    /// Makes it that of a thread `tracer` traces; false if somebody does already.
    fn claim(&self, tracer: u32, tgid: u32, options: u32, seized: bool) -> bool {
        let sh = self.sh();
        if (sh.tracer.compare_exchange(0, tracer, SeqCst, SeqCst)).is_err() {
            return false;
        }
        for f in [&sh.ready, &sh.stop, &sh.news, &sh.exit, &sh.mode] {
            f.store(0, SeqCst);
        }
        sh.tgid.store(tgid, SeqCst);
        sh.options.store(options, SeqCst);
        sh.seized.store(seized as u32, SeqCst);
        true
    }

    fn option(&self, o: u32) -> bool {
        self.sh().options.load(SeqCst) & o != 0
    }

    fn seized(&self) -> bool {
        self.sh().seized.load(SeqCst) != 0
    }

    /// Lets the stopped thread go on.
    fn go(&self, mode: u32, sig: u32) {
        let sh = self.sh();
        sh.mode.store(mode, SeqCst);
        sh.signal.store(sig, SeqCst);
        sh.news.store(0, SeqCst);
        sh.stop.store(0, SeqCst);
        // SAFETY: our own handle.
        unsafe { SetEvent(self.resume) };
    }
}

// ---- the traced thread ----

/// Some thread of this process is, or was, traced.
static ANY: AtomicBool = AtomicBool::new(false);
/// (tracer, options, seized) of a new thread; tracer 0 = not traced.
pub type Start = (u32, u32, bool);
/// What `trace_entry` gives as call number if the tracer wants none done.
pub const NO_CALL: i64 = i64::MIN;

thread_local! {
    /// How this thread starts.
    static START: Cell<Start> = const { Cell::new((0, 0, false)) };
    /// The event the clone call of this thread is told with.
    static FORKED: Cell<u32> = const { Cell::new(0) };
}

pub fn any() -> bool {
    ANY.load(SeqCst)
}

/// The link of the calling thread, if it is traced.
pub fn mine() -> Option<Arc<Link>> {
    if !ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let l = signal::thread_sig().trace.lock().unwrap().clone()?;
    if l.sh().tracer.load(SeqCst) == 0 {
        *signal::thread_sig().trace.lock().unwrap() = None;
        return None;
    }
    Some(l)
}

/// The tracer wants this thread to stop at the next chance.
pub fn trap_pending() -> bool {
    ANY.load(std::sync::atomic::Ordering::Relaxed) && signal::thread_sig().trap.load(SeqCst)
}

/// The tracer of thread `tid`, for /proc.
pub fn tracer_of(tid: u32) -> u32 {
    crate::inotify::process()
        .and_then(|p| Link::open(&p.hostname, tid, false))
        .map_or(0, |l| l.sh().tracer.load(SeqCst))
}

/// `sig` = the state of a thread of ours that `l` is about.
fn bind(p: &Arc<Process>, sig: &ThreadSig, l: Arc<Link>) {
    watch_tracer(p, l.sh().tracer.load(SeqCst));
    l.sh().ready.store(1, SeqCst);
    *sig.trace.lock().unwrap() = Some(l);
    ANY.store(true, SeqCst);
}

/// Our thread `tid`, whose state is `sig`, is traced from now on, and first stops. A new
/// thread's maker says so before clone returns: the process may end before the thread runs.
pub fn start(p: &Arc<Process>, tid: u32, sig: &ThreadSig, how: Start) {
    let (tracer, options, seized) = how;
    if tracer == 0 {
        return;
    }
    let Some(l) = Link::open(&p.hostname, tid, true) else {
        return;
    };
    if !l.claim(tracer, p.pid, options, seized) {
        return;
    }
    bind(p, sig, Arc::new(l));
    if seized {
        sig.trap.store(true, SeqCst);
    } else {
        _ = p.raise_tid_info(tid, SIGSTOP, Some(SigInfo::user(SIGSTOP, 0)));
    }
    crate::sigbox::traced(&p.hostname, tracer, tid);
}

/// Its parent is the tracer, who is told of stops as such.
pub fn by_parent(p: &Process) -> bool {
    mine().is_some_and(|l| l.sh().tracer.load(SeqCst) == proctab::ppid(p))
}

/// The clone call going on is to be told of.
pub fn forked() -> bool {
    FORKED.get() != 0
}

/// How the child that `flags` make starts. Notes the event that this thread stops with once
/// the call is done.
pub fn child_of(flags: u64) -> Start {
    use crate::fork::{CLONE_THREAD, CLONE_VFORK};
    const CLONE_UNTRACED: u64 = 0x80_0000;
    FORKED.set(0);
    let Some(l) = mine() else {
        return (0, 0, false);
    };
    let (event, option) = match flags {
        _ if flags & CLONE_VFORK != 0 => (EV_VFORK, O_VFORK),
        _ if flags & 0xff == 17 && flags & CLONE_THREAD == 0 => (EV_FORK, O_FORK),
        _ => (EV_CLONE, O_CLONE),
    };
    if !l.option(option) || flags & CLONE_UNTRACED != 0 {
        return (0, 0, false);
    }
    FORKED.set(event);
    let sh = l.sh();
    (sh.tracer.load(SeqCst), sh.options.load(SeqCst), l.seized())
}

/// `child_of` of the process that made this one.
pub fn inherit(from: Start) {
    START.set(from);
}

/// The calling thread is about to run its first instruction; true = it is traced.
pub fn begin(p: &Arc<Process>) -> bool {
    start(p, crate::current_tid(), &signal::thread_sig(), START.take());
    mine().is_some()
}

/// Ends the tracing, or with PTRACE_O_EXITKILL this process, when the tracer ends.
fn watch_tracer(p: &Arc<Process>, tracer: u32) {
    static WATCHED: AtomicU32 = AtomicU32::new(0);
    if WATCHED.swap(tracer, SeqCst) == tracer {
        return;
    }
    let Some(i) = proctab::get(tracer).filter(|i| i.winpid != std::process::id()) else {
        return; // gone, or a task of ours: `let_go`
    };
    let Some(h) = peer::open(i.winpid, peer::WAIT) else {
        return;
    };
    let weak = Arc::downgrade(p);
    std::thread::spawn(move || {
        let h = h; // all of it, not the bare handle
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(h.0, INFINITE) };
        let Some(p) = weak.upgrade() else { return };
        let ours = |l: &Arc<Link>| l.sh().tracer.load(SeqCst) == tracer;
        let links: Vec<_> = (p.gthreads.lock().unwrap().values())
            .filter_map(|t| t.sig.trace.lock().unwrap().clone().filter(ours))
            .collect();
        if links.iter().any(|l| l.option(O_EXITKILL)) {
            p.exit_now(crate::Exit::Signal(SIGKILL as i32));
        }
        for l in links {
            l.sh().tracer.store(0, SeqCst);
            l.go(DETACH, 0);
        }
    });
}

/// PTRACE_ATTACH, SEIZE: the tracer has made the section of `tid`.
pub fn attached(p: &Arc<Process>, tid: u32) {
    let Some(l) = Link::open(&p.hostname, tid, false) else {
        return;
    };
    let find = || (p.gthreads.lock().unwrap().get(&tid)).map(|t| t.sig.clone());
    let mut found = find();
    for _ in 0..1000 {
        if found.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1)); // a fork child that is still starting
        found = find();
    }
    let Some(sig) = found else { return };
    let seized = l.seized();
    let from = l.sh().tracer.load(SeqCst);
    bind(p, &sig, Arc::new(l));
    let stopped = p.stop.sig.lock().unwrap();
    if *stopped != 0 {
        // the group stop it sleeps in becomes a stop for the tracer
        p.stop.cv.notify_all();
        return;
    }
    drop(stopped);
    if !seized {
        _ = p.raise_tid_info(tid, SIGSTOP, Some(SigInfo::user(SIGSTOP, from)));
    }
}

/// PTRACE_INTERRUPT: makes `tid` come to `deliver_pending`.
pub fn interrupted(p: &Process, tid: u32) {
    let Some(sig) = (p.gthreads.lock().unwrap().get(&tid)).map(|t| t.sig.clone()) else {
        return;
    };
    {
        let _s = p.stop.sig.lock().unwrap(); // see `trace_point`
        sig.trap.store(true, SeqCst);
        p.stop.cv.notify_all();
    }
    sig.wake.set();
    for _ in 0..50 {
        let g = p.gthreads.lock().unwrap();
        let Some(t) = g.get(&tid) else { return };
        // SAFETY: an entry leaves (under this lock) before its thread ends or frees its ctx.
        let k = unsafe { interrupt(t.handle as _, t.ctx as *mut ThreadCtx) };
        drop(g);
        if k != Kick::Retry {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn regs_of(ctx: &ThreadCtx, orig_rax: u64) -> [u64; REGS] {
    let r = &ctx.regs;
    [
        r.r15,
        r.r14,
        r.r13,
        r.r12,
        r.rbp,
        r.rbx,
        r.r11,
        r.r10,
        r.r9,
        r.r8,
        r.rax,
        r.rcx,
        r.rdx,
        r.rsi,
        r.rdi,
        orig_rax,
        shown_rip(r.rip),
        0x33,
        r.rflags,
        r.rsp,
        0x2b,
        r.fs_base,
        r.gs_base,
        0,
        0,
        0,
        0,
    ]
}

fn set_regs(ctx: &mut ThreadCtx, v: &[u64; REGS]) {
    // user-changeable flags only (CF PF AF ZF SF TF DF OF AC)
    const USER: u64 = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x800 | 0x40000;
    let r = &mut ctx.regs;
    [
        r.r15, r.r14, r.r13, r.r12, r.rbp, r.rbx, r.r11, r.r10, r.r9, r.r8, r.rax, r.rcx, r.rdx,
        r.rsi, r.rdi,
    ] = v[..15].try_into().unwrap();
    r.rip = v[16];
    r.rflags = r.rflags & !USER | v[18] & USER;
    (r.rsp, r.fs_base, r.gs_base) = (v[19], v[21], v[22]);
}

impl Process {
    /// Stops for the tracer, `status` = signal | event << 8, until it lets us go on.
    fn trace_stop(&self, ctx: &mut ThreadCtx, l: &Link, status: u32, info: Option<&SigInfo>) {
        let sh = l.sh();
        let at = sh.at.load(SeqCst);
        let orig = if at != 0 {
            l.frame(|f| f.regs[ORIG_RAX])
        } else {
            u64::MAX
        };
        l.frame(|f| {
            f.regs = regs_of(ctx, orig);
            f.xsave.copy_from_slice(&ctx.xsave);
            // where debuggers look for the mask of the state components there are
            f.xsave[464..472].copy_from_slice(&crate::procfs::xcr0(true).to_le_bytes());
            f.changed = 0;
            f.info = info.map_or([0; 128], SigInfo::bytes);
        });
        sh.has_info.store(info.is_some() as u32, SeqCst);
        sh.mask.store(signal::mask(), SeqCst);
        // news last: a wait that sees it finds the rest
        sh.stop.store(SET | status, SeqCst);
        sh.news.store(SET | status, SeqCst);
        tell(self, sh.tracer.load(SeqCst), status & 0xff);
        while sh.stop.load(SeqCst) != 0 && !self.zapped() {
            crate::waiter::sleep(&[l.resume], None);
        }
        l.frame(|f| {
            if f.changed & 1 != 0 {
                set_regs(ctx, &f.regs);
                ctx.regs.rip = self.real_rip(ctx.regs.rip);
            }
            if f.changed & 4 != 0 {
                ctx.xsave.copy_from_slice(&f.xsave);
            }
        });
        let mask = sh.mask.load(SeqCst);
        if mask != signal::mask() {
            signal::set_mask(mask);
        }
    }

    /// Entry (1) or end (2) of system call `nr`, if the tracer wants to know of it. Gives
    /// the number that the tracer left.
    fn trace_call(&self, ctx: &mut ThreadCtx, at: u32, nr: u64) -> Option<u64> {
        let l = mine().filter(|l| l.sh().mode.load(SeqCst) == SYSCALL)?;
        l.sh().at.store(at, SeqCst);
        l.frame(|f| f.regs[ORIG_RAX] = if nr as i64 == NO_CALL { u64::MAX } else { nr });
        let sig = SIGTRAP | if l.option(O_SYSGOOD) { 0x80 } else { 0 };
        self.trace_event_info(ctx, &l, sig);
        l.sh().at.store(0, SeqCst);
        Some(l.frame(|f| f.regs[ORIG_RAX]))
    }

    /// The thread enters system call `nr`; gives the one to do, with its arguments.
    pub fn trace_entry(&self, ctx: &mut ThreadCtx, nr: u64) -> (u64, [u64; 6]) {
        let rax = std::mem::replace(&mut ctx.regs.rax, -(ENOSYS as i64) as u64);
        let new = self.trace_call(ctx, 1, nr);
        let nr = match new {
            Some(n) if (n as i64) < 0 => NO_CALL as u64,
            n => n.unwrap_or(nr),
        };
        if new.is_none() {
            ctx.regs.rax = rax;
        }
        let r = &ctx.regs;
        (nr, [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9])
    }

    /// Call `nr` was interrupted: tracers see that it may be done again (ERESTARTSYS,
    /// ERESTART_RESTARTBLOCK, ERESTARTNOHAND), the program does not.
    pub fn trace_restart(&self, ctx: &mut ThreadCtx, nr: u64) {
        let rax = ctx.regs.rax;
        ctx.regs.rax = -match nr {
            _ if signal::restarts() => 512,
            7 | 35 | 202 | 230 => 516,
            _ => 514i64,
        } as u64;
        self.trace_call(ctx, 2, nr);
        ctx.regs.rax = rax;
    }

    /// Call `nr` is done, its result in `ctx`.
    pub fn trace_done(&self, ctx: &mut ThreadCtx, nr: u64) {
        self.trace_forked(ctx);
        self.trace_call(ctx, 2, nr);
        if mine().is_some_and(|l| l.sh().mode.load(SeqCst) == STEP) {
            // a step over a system call ends behind it
            let info = SigInfo {
                code: 1, // TRAP_BRKPT, unlike the other steps
                addr: shown_rip(ctx.regs.rip),
                ..SigInfo::user(SIGTRAP, 0)
            };
            _ = self.raise_tid_info(crate::current_tid(), SIGTRAP, Some(info));
        }
    }

    /// A stop that is not about a signal has a siginfo that says what it is.
    fn trace_event_info(&self, ctx: &mut ThreadCtx, l: &Link, status: u32) {
        let info = SigInfo {
            code: status as i32,
            uid: self.cred.lock().unwrap().uid[0],
            ..SigInfo::user(SIGTRAP, crate::current_tid())
        };
        self.trace_stop(ctx, l, status, Some(&info));
        // PTRACE_CONT with a signal here is as if the thread had been sent it
        let s = l.sh().signal.swap(0, SeqCst);
        if s != 0 {
            _ = self.raise_tid(crate::current_tid(), s);
        }
    }

    fn trace_event(&self, ctx: &mut ThreadCtx, l: &Link, event: u32, msg: u64) {
        l.sh().msg.store(msg, SeqCst);
        self.trace_event_info(ctx, l, SIGTRAP | event << 8);
    }

    /// Tells of the child that the call made.
    fn trace_forked(&self, ctx: &mut ThreadCtx) {
        let (event, v) = (FORKED.replace(0), ctx.regs.rax);
        if event == 0 || v as i64 <= 0 {
            return;
        }
        if let Some(l) = mine() {
            self.trace_event(ctx, &l, event, v);
        }
        if event == EV_VFORK {
            crate::fork::vfork_wait(self, v as u32);
            if let Some(l) = mine().filter(|l| l.option(O_VFORK_DONE)) {
                self.trace_event(ctx, &l, EV_VFORK_DONE, v);
            }
        }
    }

    /// execve is done: `ctx` is the new program's, `tid` the thread that called it.
    pub fn trace_exec(&self, ctx: &mut ThreadCtx, tid: u32) {
        let Some(l) = mine() else { return };
        let told = l.option(O_EXEC);
        if told {
            self.trace_event(ctx, &l, EV_EXEC, tid as u64);
        }
        self.trace_call(ctx, 2, 59);
        if !told && !l.seized() {
            _ = self.raise_tid_info(self.pid, SIGTRAP, Some(SigInfo::user(SIGTRAP, self.pid)));
        }
    }

    /// The calling thread ends with wait status `st`; the last or main thread's end is told
    /// by that of the process.
    pub fn trace_exit(&self, ctx: &mut ThreadCtx, st: i32, thread: bool) {
        let Some(l) = mine() else { return };
        if l.option(O_EXIT) {
            self.trace_event(ctx, &l, EV_EXIT, st as u32 as u64);
        }
        if thread && crate::current_tid() != self.pid {
            l.sh().exit.store(SET | st as u32, SeqCst);
            tell(self, l.sh().tracer.load(SeqCst), 0);
        }
    }

    /// PTRACE_SINGLESTEP: how to go on.
    pub fn trace_step(&self, ctx: &mut ThreadCtx) {
        let on = mine().is_some_and(|l| l.sh().mode.load(SeqCst) == STEP);
        ctx.set_step(on);
    }

    /// Asks the tracer about signal `info`; None = it is not to be delivered.
    pub fn trace_signal(&self, ctx: &mut ThreadCtx, info: SigInfo) -> Option<SigInfo> {
        let Some(l) = mine().filter(|_| info.signo as u32 != SIGKILL) else {
            return Some(info);
        };
        self.trace_stop(ctx, &l, info.signo as u32, Some(&info));
        match l.sh().signal.swap(0, SeqCst) {
            0 => None,
            s if s == info.signo as u32 => Some(l.frame(|f| match f.changed & 2 {
                0 => info,
                _ => parse_info(&f.info),
            })),
            s => Some(SigInfo::user(s, l.sh().tracer.load(SeqCst))),
        }
    }

    /// The stops of a traced thread that no signal brings: PTRACE_INTERRUPT, and the group
    /// stop, in which it stays after PTRACE_LISTEN.
    /// shortcut: PTRACE_CONT ends a group stop for all threads.
    pub fn trace_point(&self, ctx: &mut ThreadCtx) {
        while let Some(l) = mine() {
            let me = signal::thread_sig();
            let trap = me.trap.swap(false, SeqCst);
            let group = *self.stop.sig.lock().unwrap();
            let event = if l.seized() { EV_STOP << 8 } else { 0 };
            match group {
                0 if !trap => return,
                0 => return self.trace_event_info(ctx, &l, SIGTRAP | event),
                sig => self.trace_stop(ctx, &l, sig | event, None),
            }
            match l.sh().mode.load(SeqCst) {
                LISTEN => {}
                // let go: the group stop stays, and holds the thread as any other
                DETACH => return self.stop_point(),
                _ => {
                    *self.stop.sig.lock().unwrap() = 0;
                    self.stop.cv.notify_all();
                    return;
                }
            }
            let mut s = self.stop.sig.lock().unwrap();
            while *s != 0 && !me.trap.load(SeqCst) && !self.zapped() {
                s = self.stop.cv.wait(s).unwrap();
            }
            drop(s);
            me.trap.store(true, SeqCst); // the end of the group stop is told as well
        }
        // no longer traced: nobody to tell, and `signal_pending` must not see it for ever
        if any() {
            signal::thread_sig().trap.store(false, SeqCst);
        }
    }
}

/// SIGCHLD and a wake-up for the tracer.
fn tell(p: &Process, tracer: u32, sig: u32) {
    let code = if sig == 0 { 1 } else { CLD_TRAPPED };
    _ = crate::sigbox::send_code(p, tracer, signal::SIGCHLD, code << 16 | sig);
}

fn parse_info(b: &[u8; 128]) -> SigInfo {
    let word = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let long = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let sig = word(0);
    let (addr, value) = match sig {
        4 | 5 | 7 | 8 | 11 => (long(16), 0),
        _ => (0, long(24)),
    };
    SigInfo {
        code: word(8) as i32,
        uid: word(20),
        addr,
        value,
        ..SigInfo::user(sig, word(16))
    }
}

// ---- the tracer ----

pub struct Tracee {
    link: Link,
    tgid: u32,
    /// Its process.
    proc: usize,
}

impl Tracee {
    fn dead(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: a live handle owned by this entry.
        unsafe {
            if WaitForSingleObject(self.proc as _, 0) != WAIT_OBJECT_0 {
                return None;
            }
            GetExitCodeProcess(self.proc as _, &mut code);
        }
        Some(code)
    }
}

impl Drop for Tracee {
    fn drop(&mut self) {
        // SAFETY: opened by `take`, not used after this.
        unsafe { CloseHandle(self.proc as _) };
    }
}

/// By tid.
pub type Tracees = Mutex<BTreeMap<u32, Arc<Tracee>>>;

/// Thread `tid`, whose section is `link`, is ours to trace.
fn take(p: &Arc<Process>, tid: u32, link: Link) -> R<()> {
    let tgid = link.sh().tgid.load(SeqCst);
    let i = proctab::get(tgid).ok_or(ESRCH)?;
    let proc = peer::open(i.winpid, peer::LOOK | peer::WAIT).ok_or(ESRCH)?;
    let proc = proc.into_raw() as usize;
    let t = Arc::new(Tracee { link, tgid, proc });
    let first = {
        let mut all = p.tracees.lock().unwrap();
        let first = !all.values().any(|o| o.tgid == tgid);
        all.insert(tid, t.clone());
        first
    };
    if first && i.winpid != std::process::id() && p.children.get(tgid).is_none() {
        // nobody else tells us when it ends (the parent of a task ends with it)
        let weak = Arc::downgrade(p);
        std::thread::spawn(move || {
            // SAFETY: `t` keeps the handle open.
            unsafe { WaitForSingleObject(t.proc as _, INFINITE) };
            if let Some(p) = weak.upgrade() {
                p.raise(SigInfo {
                    code: 1,
                    ..SigInfo::user(signal::SIGCHLD, t.tgid)
                });
                p.children.wake();
            }
        });
    }
    Ok(())
}

/// Takes the threads that say they are traced by us.
pub fn adopt(p: &Arc<Process>) {
    static ONE: Mutex<()> = Mutex::new(()); // whoever comes second finds them taken
    let _one = ONE.lock().unwrap();
    for tid in crate::sigbox::take_traced(p) {
        if let Some(l) = Link::open(&p.hostname, tid, false) {
            _ = take(p, tid, l);
        }
    }
}

pub fn is_tracee(p: &Process, tid: u32) -> bool {
    p.tracees.lock().unwrap().contains_key(&tid)
}

pub fn forget(p: &Process, tid: u32) {
    p.tracees.lock().unwrap().remove(&tid);
}

/// The task `t` ends: what it traces goes on, or ends with PTRACE_O_EXITKILL.
pub fn let_go(t: &Process) {
    let all = std::mem::take(&mut *t.tracees.lock().unwrap());
    for x in all.values() {
        let l = &x.link;
        if l.sh().tracer.load(SeqCst) != t.pid {
            continue;
        }
        if l.option(O_EXITKILL) {
            _ = crate::sigsend::kill(t, x.tgid as i32, SIGKILL as u64);
        }
        l.sh().tracer.store(0, SeqCst);
        l.go(DETACH, 0);
    }
}

/// What a wait for the threads that `hit` accepts (tid, tgid) has to tell: (tid, status).
/// Err = nothing now; whether there is something to wait for. The end of a child of ours is
/// left to the wait for children.
pub fn news(
    p: &Process,
    hit: impl Fn(u32, u32) -> bool,
    keep: bool,
    exited: bool,
) -> Result<(u32, i32), bool> {
    let mut all = p.tracees.lock().unwrap();
    let mut any = false;
    let mut gone = Vec::new();
    let mut found = None;
    for (&tid, t) in all.iter() {
        let sh = t.link.sh();
        if sh.tracer.load(SeqCst) != p.pid {
            gone.push(tid); // detached
            continue;
        }
        if !hit(tid, t.tgid) {
            continue;
        }
        any = true;
        let ended = sh.exit.load(SeqCst);
        let last = !all.iter().any(|(o, x)| x.tgid == t.tgid && *o != tid);
        let st = if ended != 0 && exited {
            Some((ended & !SET) as i32)
        } else if let Some(code) = t.dead() {
            let ours = tid == t.tgid && p.children.get(tid).is_some();
            (exited && !ours && (last || tid != t.tgid)).then(|| crate::fork::wait_status(code))
        } else {
            let n = if keep {
                sh.news.load(SeqCst)
            } else {
                sh.news.swap(0, SeqCst)
            };
            if n != 0 {
                found = Some((tid, ((n & !SET) << 8 | 0x7f) as i32));
                break;
            }
            None
        };
        if let Some(st) = st {
            if !keep {
                gone.push(tid);
            }
            found = Some((tid, st));
            break;
        }
    }
    for t in gone {
        all.remove(&t);
    }
    found.ok_or(any)
}

/// The ends of other threads of process `tgid` have yet to be told of: they come first.
pub fn threads_left(p: &Process, tgid: u32) -> bool {
    let ours = |t: &Tracee| t.link.sh().tracer.load(SeqCst) == p.pid;
    (p.tracees.lock().unwrap().iter()).any(|(tid, t)| t.tgid == tgid && *tid != tgid && ours(t))
}

/// ptrace(request, pid, addr, data).
pub fn call(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let (req, tid, addr, data) = (a[0] as u32, a[1] as u32, a[2], a[3]);
    let m = &p.mem;
    let ok = Ok(Flow::Ret(0));
    adopt(p);
    match req {
        0 => {
            // Nobody traces a process that has threads already. ClickHouse asks to learn
            // whether a debugger is why its code is not that of the file: we changed it.
            if p.threads.load(SeqCst) > 1 || proctab::is_task(p.pid) {
                return Err(EPERM);
            }
            if mine().is_some() {
                return Err(EPERM);
            }
            let tracer = proctab::ppid(p);
            if tracer == 0 {
                return ok;
            }
            let me = crate::current_tid();
            let l = Link::open(&p.hostname, me, true).ok_or(ENOMEM)?;
            if !l.claim(tracer, p.pid, 0, false) {
                return Err(EPERM);
            }
            bind(p, &signal::thread_sig(), Arc::new(l));
            crate::sigbox::traced(&p.hostname, tracer, me);
            return ok;
        }
        // ATTACH, SEIZE(pid, 0, options)
        16 | 0x4206 => {
            let seize = req != 16;
            if seize && (addr != 0 || data & !(O_ALL as u64) != 0) {
                return Err(EIO);
            }
            if tid == p.pid || p.gthreads.lock().unwrap().contains_key(&tid) {
                return Err(EPERM);
            }
            let has = |i: &proctab::Info| {
                let list = crate::procask::ask(&p.hostname, i.pid, &[b"task"]);
                matches!(list, Ok(crate::vfs::VNode::Dir(l))
                    if l.iter().any(|t| t.0 == tid.to_string().as_bytes()))
            };
            let i = proctab::get(tid)
                .or_else(|| {
                    let mut all = proctab::list().into_iter();
                    all.find(|i| i.threads > 1 && !i.zombie() && i.pid != p.pid && has(i))
                })
                .filter(|i| !i.zombie())
                .ok_or(ESRCH)?;
            // shortcut: nobody traces a task
            if !crate::procself::may_access(p, &i) || proctab::is_task(i.pid) {
                return Err(EPERM);
            }
            let l = Link::open(&p.hostname, tid, true).ok_or(ENOMEM)?;
            if !l.claim(p.pid, i.pid, if seize { data as u32 } else { 0 }, seize) {
                return Err(EPERM);
            }
            take(p, tid, l)?;
            let t = p.tracees.lock().unwrap().get(&tid).cloned().ok_or(ESRCH)?;
            crate::sigbox::attach(&p.hostname, i.pid, tid)?;
            let end = Instant::now() + Duration::from_secs(5);
            while t.link.sh().ready.load(SeqCst) == 0 && t.dead().is_none() {
                if Instant::now() > end {
                    t.link.sh().tracer.store(0, SeqCst);
                    forget(p, tid);
                    return Err(ESRCH);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            return ok;
        }
        _ => {}
    }
    let t = p.tracees.lock().unwrap().get(&tid).cloned().ok_or(ESRCH)?;
    let l = &t.link;
    let sh = l.sh();
    if sh.tracer.load(SeqCst) != p.pid || t.dead().is_some() {
        return Err(ESRCH);
    }
    if req == 8 {
        _ = crate::sigsend::kill(p, t.tgid as i32, SIGKILL as u64);
        return ok;
    }
    if req == 0x4207 {
        if !l.seized() {
            return Err(EIO);
        }
        if sh.stop.load(SeqCst) == 0 {
            crate::sigbox::interrupt(&p.hostname, t.tgid, tid)?;
        }
        return ok;
    }
    let stop = sh.stop.load(SeqCst);
    if stop == 0 {
        return Err(ESRCH);
    }
    let word = |i: u64| {
        // struct user: the registers, much that is not kept, the debug registers
        if !i.is_multiple_of(8) || i >= 912 {
            Err(EIO)
        } else {
            Ok((i / 8) as usize)
        }
    };
    match req {
        1 | 2 => {
            let mut b = [0u8; 8];
            if crate::procself::read_mem(p, t.tgid, addr, &mut b)? < 8 {
                return Err(EIO);
            }
            write(m, data, &b)?;
        }
        4 | 5 => poke(p, t.tgid, addr, &data.to_le_bytes())?,
        3 => {
            let i = word(addr)?;
            write_val(m, data, &l.frame(|f| f.regs.get(i).copied().unwrap_or(0)))?;
        }
        6 => match word(addr)? {
            i if i < REGS => l.frame(|f| {
                f.regs[i] = data;
                f.changed |= 1;
            }),
            // shortcut: no hardware breakpoints
            _ if data == 0 => {}
            _ => return Err(EIO),
        },
        CONT | STEP | SYSCALL | DETACH => {
            if data > 64 {
                return Err(EIO);
            }
            if req == DETACH {
                sh.tracer.store(0, SeqCst);
                forget(p, tid);
            }
            l.go(req, data as u32);
        }
        LISTEN => {
            if !l.seized() || stop >> 8 & 0xff != EV_STOP {
                return Err(EIO);
            }
            l.go(LISTEN, 0);
        }
        12 => write_val(m, data, &l.frame(|f| f.regs))?,
        13 => {
            let v: [u64; REGS] = read_val(m, data)?;
            l.frame(|f| {
                f.regs = v;
                f.changed |= 1;
            });
        }
        14 => l.frame(|f| write(m, data, &f.xsave[..512]))?,
        15 => {
            let b = crate::guest::copy(m, data, 512)?;
            l.frame(|f| {
                f.xsave[..512].copy_from_slice(&b);
                f.changed |= 4;
            });
        }
        0x4200 => {
            if data & !(O_ALL as u64) != 0 {
                return Err(EINVAL);
            }
            sh.options.store(data as u32, SeqCst);
        }
        0x4201 => write_val(m, data, &sh.msg.load(SeqCst))?,
        0x4202 | 0x4203 if sh.has_info.load(SeqCst) == 0 => return Err(EINVAL),
        0x4202 => l.frame(|f| write(m, data, &f.info))?,
        0x4203 => {
            let b: [u8; 128] = read_val(m, data)?;
            l.frame(|f| {
                f.info = b;
                f.changed |= 2;
            });
        }
        0x4204 | 0x4205 => {
            let mut v: Iovec = read_val(m, data)?;
            let size = match addr {
                1 => REGS * 8,
                2 => 512,
                0x202 => xsave_size(),
                _ => return Err(EINVAL),
            };
            let n = size.min(v.iov_len as usize);
            if !n.is_multiple_of(8) {
                return Err(EINVAL);
            }
            if req == 0x4204 {
                l.frame(|f| match addr {
                    1 => {
                        let b: Vec<u8> = f.regs.iter().flat_map(|r| r.to_le_bytes()).collect();
                        write(m, v.iov_base, &b[..n])
                    }
                    _ => write(m, v.iov_base, &f.xsave[..n]),
                })?;
            } else {
                let b = crate::guest::copy(m, v.iov_base, n)?;
                l.frame(|f| {
                    if addr == 1 {
                        for (r, c) in f.regs.iter_mut().zip(b.as_chunks().0) {
                            *r = u64::from_le_bytes(*c);
                        }
                        f.changed |= 1;
                    } else {
                        f.xsave[..n].copy_from_slice(&b);
                        f.changed |= 4;
                    }
                });
            }
            v.iov_len = n as u64;
            write_val(m, data, &v)?;
        }
        // GETSIGMASK, SETSIGMASK(pid, 8, set)
        0x420a | 0x420b if addr != 8 => return Err(EINVAL),
        0x420a => write_val(m, data, &sh.mask.load(SeqCst))?,
        0x420b => {
            let v: u64 = read_val(m, data)?;
            sh.mask
                .store(v & !(signal::bit(SIGKILL) | signal::bit(SIGSTOP)), SeqCst);
        }
        0x420e => {
            // struct ptrace_syscall_info
            let r = l.frame(|f| f.regs);
            let at = if matches!(stop & 0xffff, 5 | 0x85) {
                sh.at.load(SeqCst) as u64
            } else {
                0
            };
            let mut s = [0u64; 11];
            s[0] = at | (crate::seccomp::AUDIT_ARCH_X86_64 as u64) << 32;
            (s[1], s[2]) = (r[16], r[19]);
            let words = match at {
                1 => {
                    s[3..10].copy_from_slice(&[r[ORIG_RAX], r[14], r[13], r[12], r[7], r[9], r[8]]);
                    10
                }
                2 => {
                    (s[3], s[4]) = (r[10], (r[10] as i64 >= -4095 && (r[10] as i64) < 0) as u64);
                    5
                }
                _ => 3,
            };
            let full = if at == 2 { 33 } else { words * 8 };
            let b: Vec<u8> = s.iter().flat_map(|v| v.to_le_bytes()).collect();
            write(m, data, &b[..full.min(addr as usize)])?;
            return Ok(Flow::Ret(full as u64));
        }
        _ => return Err(EIO),
    }
    ok
}

/// Writes to the memory of a tracee, read-only pages as well (breakpoints).
/// shortcut: where the tracee shows a file of the image, a child it forks later sees the
/// file's bytes again; send such pages in fork.rs when a debugger needs them there.
fn poke(p: &Process, pid: u32, addr: u64, b: &[u8]) -> R<()> {
    crate::procself::may_touch(p, pid)?;
    crate::procask::poke(&p.hostname, pid, addr, b).map_err(|e| if e == EIO { EIO } else { ESRCH })
}

/// `poke` in the tracee, whose guest threads are stopped; on its listener thread.
pub(crate) fn poked(p: &Process, addr: u64, b: &[u8]) -> R<()> {
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    if !p.mem.check(addr, b.len() as u64, 0) {
        return Err(EIO);
    }
    let put = || {
        // SAFETY: `b` is readable; faults at the destination are caught.
        unsafe { engine_cpu::cpu::copy_guest(addr as *mut u8, b.as_ptr(), b.len()) }
    };
    let mut old = 0;
    // SAFETY: changes the protection of guest pages of ours, checked above, and back.
    unsafe {
        // the second for pages shown from a file: they become our own
        let done = put()
            || [PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY]
                .iter()
                .any(|&prot| VirtualProtect(addr as _, b.len(), prot, &mut old) != 0)
                && {
                    let r = put();
                    VirtualProtect(addr as _, b.len(), old, &mut old);
                    r
                };
        FlushInstructionCache(GetCurrentProcess(), addr as _, b.len());
        if done { Ok(()) } else { Err(EIO) }
    }
}
