//! The main thread's run and the end of the process.
use crate::{
    ENDER, ENDING, Exit, Process, TID, ThreadEnd, perm, proctab, rlimit, sigbox, signal, strace,
    sys,
};
use engine_cpu::ThreadCtx;
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
    /// Makes the calling thread known as the main one before it runs, as `spawn_thread` does:
    /// what comes for a fork child from now on must find the mask it inherited (F169).
    pub(crate) fn announce_main(&self) {
        let main = signal::GThread {
            handle: 0,
            ctx: 0,
            sig: signal::thread_sig(),
        };
        self.gthreads.lock().unwrap().insert(self.pid, main);
    }

    /// Runs the guest's main thread until the process exits; returns how it ended.
    pub fn run(self: &Arc<Self>, ctx: Box<ThreadCtx>) -> Exit {
        TID.set(self.pid);
        self.cred.set_leader(self.pid);
        self.announce_main();
        self.threads.fetch_add(1, Ordering::SeqCst);
        crate::tty::attach(self);
        let mail = crate::sigbox::open(self);
        crate::inotify::bind(self);
        crate::proctab::register(self);
        crate::sigbox::serve(self, mail);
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
    pub(crate) fn ending(&self, mut e: Exit) -> Exit {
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
        let groups = proctab::minded(self.pid);
        if let Some(to) = proctab::orphan(self.pid) {
            sigbox::notify_adopt(self, to);
        }
        for pid in proctab::abandoned(groups, self.pid) {
            let _ = sigbox::post(&self.hostname, 0, pid, 1, 0); // SIGHUP
            let _ = sigbox::post(&self.hostname, 0, pid, signal::SIGCONT, 0);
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
}
