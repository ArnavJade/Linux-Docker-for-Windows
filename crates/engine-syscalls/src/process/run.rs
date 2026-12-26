//! Guest threads and the loop that runs them.
use crate::{
    CLEAR_TID, ENDING, EPOCH, Exit, Flow, Process, R, TID, ThreadEnd, arm64, cgroup, current_tid,
    guest, memory, ptrace, rlimit, seccomp, signal, strace, sys,
};
use engine_abi::errno::EAGAIN;
use engine_abi::flags::{PROT_EXEC, PROT_READ, PROT_WRITE};
use engine_cpu::{CpuStopReason, ThreadCtx};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

impl Process {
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
        crate::proctab::threads(self);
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
                crate::proctab::threads(self);
                self.cred.gone(tid);
                EAGAIN
            })
    }

    /// Lets go of the robust futexes of the calling thread.
    pub(crate) fn robust_exit(&self) {
        let head = signal::thread_sig().robust.swap(0, Ordering::SeqCst);
        if head != 0 {
            sys::robust_exit(self, TID.get(), head);
        }
    }

    /// CLONE_CHILD_CLEARTID handling + live-thread accounting for an exiting thread.
    pub(crate) fn thread_exit(&self) {
        self.robust_exit();
        let ct = CLEAR_TID.get();
        if ct != 0 && guest::write_val(&self.mem, ct, &0u32).is_ok() {
            sys::futex_wake(self, ct);
        }
        self.cred.gone(TID.get());
        self.threads.fetch_sub(1, Ordering::SeqCst);
        crate::proctab::threads(self);
    }

    pub(crate) fn thread_loop(self: &Arc<Self>, mut ctx: Box<ThreadCtx>) -> ThreadEnd {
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
                            crate::proctab::blocks(signal::mask());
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
                        None => signal::fault_signal(code),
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
