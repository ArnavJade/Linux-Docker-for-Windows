//! A process in the memory of its parent: clone with CLONE_VM, but neither CLONE_THREAD nor
//! CLONE_VFORK. LeakSanitizer and gperftools' heap checker stop a program in this way, to look
//! at its memory at its end.
//!
//! It is a second `Process` in the Windows process of its parent, run by one thread, with the
//! memory, the open files and the directories of the parent. Its pid is one of `new_tid`, its row
//! in the process table and its mailbox are its own, its end is an event instead of the end of a
//! Windows process. The threads that act for it know it by `be`.
//! shortcut: it ends with its parent; execve, threads and a task of its own are refused; limits,
//! seccomp filters and rusage are the parent's; its settings (prctl) are copies.
use crate::fork::{
    CLONE_CHILD_SETTID, CLONE_CLEAR_SIGHAND, CLONE_FS, CLONE_PARENT, CLONE_PARENT_SETTID,
    CLONE_SIGHAND, CLONE_VFORK, CLONE_VM, Child,
};
use crate::guest::write_val;
use crate::proctab::is_task;
use crate::{CLEAR_TID, Exit, Process, R, Signals, TID, ThreadEnd, sigbox, signal};
use engine_abi::errno::EAGAIN;
use engine_cpu::ThreadCtx;
use engine_vfs::sandbox::Owned;
use std::cell::RefCell;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, Weak};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

const CLONE_FILES: u64 = 0x400;
const CLONE_UNTRACED: u64 = 0x80_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;

thread_local! {
    /// The task that this thread acts for.
    static ME: RefCell<Weak<Process>> = const { RefCell::new(Weak::new()) };
}

/// The task that the calling thread acts for.
pub fn mine() -> Option<Arc<Process>> {
    ME.with_borrow(Weak::upgrade)
}

/// The calling thread acts for task `t` from now on.
pub(crate) fn be(t: &Weak<Process>) {
    if let Some(p) = t.upgrade() {
        crate::proctab::be(p.pid);
        ME.set(t.clone());
    }
}

/// Whether what `flags` make is a task. Others get a copy of the memory as with fork.
pub(crate) fn fits(p: &Process, flags: u64) -> bool {
    const SHARES: u64 = CLONE_VM | CLONE_FS | CLONE_FILES;
    flags & (SHARES | CLONE_VFORK | CLONE_PARENT) == SHARES
        && !is_task(p.pid)
        && (flags & CLONE_UNTRACED != 0 || crate::ptrace::mine().is_none())
}

/// Makes the task and lets it run. `ctid`, `ptid` as in clone(2).
pub(crate) fn start(
    p: &Arc<Process>,
    ctx: &ThreadCtx,
    flags: u64,
    newsp: u64,
    (ptid, ctid, tls): (u64, u64, u64),
) -> R<Arc<Child>> {
    let pid = crate::proctab::new_tid();
    crate::ptrace::child_of(flags); // nothing to tell a tracer of
    let sig = match flags & (CLONE_SIGHAND | CLONE_CLEAR_SIGHAND) {
        CLONE_SIGHAND => p.sig.clone(),
        clear => {
            let mut actions = p.sig.lock().unwrap().actions;
            // SIG_IGN stays
            for a in actions.iter_mut().filter(|a| clear != 0 && a.handler > 1) {
                *a = Default::default();
            }
            Arc::new(Mutex::new(Signals { actions }))
        }
    };
    let copy = |m: &Mutex<Vec<u8>>| Mutex::new(m.lock().unwrap().clone());
    let t = Arc::new(Process {
        mem: p.mem.clone(),
        cpu: Box::new(engine_cpu::NativeRewriterBackend),
        vfs: p.vfs.clone(),
        fds: p.fds.clone(),
        cwd: p.cwd.clone(),
        root: p.root.clone(),
        umask: p.umask.clone(),
        futex: p.futex.clone(),
        sig,
        exe: copy(&p.exe),
        cmdline: copy(&p.cmdline),
        comm: Mutex::new(p.comm_of(crate::current_tid())),
        environ: copy(&p.environ),
        cred: crate::cred::Creds::new(p.cred.lock().unwrap().clone(), pid),
        hostname: p.hostname.clone(),
        pdeathsig: Default::default(),
        strace: p.strace,
        start: std::time::Instant::now(),
        pid,
        ppid: p.pid,
        children: Default::default(),
        tracees: Default::default(),
        mail: Default::default(),
        mount_args: p.mount_args.clone(),
        loan: Default::default(),
        threads: 1.into(),
        hard_exit: p.hard_exit,
        sig_pending: Default::default(),
        sig_reserved: Default::default(),
        sig_info: Default::default(),
        timers: Default::default(),
        gthreads: Default::default(),
        epoch: 0.into(),
        stop: Default::default(),
        aio: Default::default(),
        attrs: p.attrs.copy(),
    });
    // SAFETY: an event without a name; `Owned` closes it.
    let end = Owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
    let mail = sigbox::open(&t);
    if end.0.is_null() || mail.is_none() {
        return Err(EAGAIN);
    }
    crate::proctab::register_task(p, &t);
    let listener = sigbox::serve(&t, mail);
    let me = Arc::new(signal::ThreadSig {
        mask: signal::mask().into(),
        comm: Mutex::new(t.comm.lock().unwrap().clone()),
        ..Default::default()
    });
    // a signal finds its mask and wakes it from here on
    t.gthreads.lock().unwrap().insert(
        pid,
        signal::GThread {
            handle: 0,
            ctx: 0,
            sig: me.clone(),
        },
    );
    // Linux ignores a bad pointer here
    if flags & CLONE_PARENT_SETTID != 0 {
        _ = write_val(&p.mem, ptid, &pid);
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        _ = write_val(&p.mem, ctid, &pid);
    }
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 {
        ctid
    } else {
        0
    };
    let ctx = crate::clone::child_ctx(ctx, flags, newsp, tls);
    let ch = Arc::new(Child::task(p, pid, end, (flags & 0xff) as u32));
    p.children.add(ch.clone());
    let (child, task) = (ch.clone(), t.clone());
    let run = move || {
        be(&Arc::downgrade(&task));
        TID.set(pid);
        signal::begin_thread(me);
        CLEAR_TID.set(clear);
        let e = match task.thread_loop(ctx) {
            ThreadEnd::Group(e) => e,
            ThreadEnd::Thread(c) | ThreadEnd::Zapped(c) => Exit::Code(c),
        };
        crate::ptrace::let_go(&task);
        // as `run` and `exit_now` do, but for the end of the Windows process
        task.thread_exit();
        task.ending(e);
        sigbox::hang_up(&task, listener);
        drop(task);
        // SAFETY: the event lives as long as `child`.
        unsafe { SetEvent(child.h.0) };
    };
    let host = std::thread::Builder::new().name(format!("task-{pid}"));
    if host.stack_size(1 << 20).spawn(run).is_err() {
        p.children.drop_task(pid);
        t.threads.store(0, SeqCst);
        crate::proctab::set_exited(pid, 1);
        crate::proctab::free(pid);
        sigbox::hang_up(&t, None);
        return Err(EAGAIN);
    }
    Ok(ch)
}

/// The memory of `p` is about to be replaced: its tasks, which would keep the old one, end.
/// shortcut: on Linux they go on
pub(crate) fn end_all(p: &Process) {
    for ch in p.children.tasks() {
        _ = sigbox::post(&p.hostname, p.pid, ch.pid, signal::SIGKILL, 0);
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(ch.h.0, 2000) };
    }
}
