//! Starting threads, processes and programs: clone, clone3, vfork, execve, unshare, setns.
use crate::guest::{slice, write_val};
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_cpu::ThreadCtx;
use std::sync::Arc;
use std::time::Duration;

/// clone(CLONE_THREAD|CLONE_VM|...): new guest thread sharing everything.
pub(crate) fn clone_thread(p: &Arc<Process>, ctx: &ThreadCtx, a: [u64; 6]) -> R<u32> {
    use crate::fork::*;
    const CLONE_CHILD_CLEARTID: u64 = 0x200000;
    let (flags, newsp, ptid, ctid, tls) = (a[0], a[1], a[2], a[3], a[4]);
    check_flags(p, flags, tls)?;
    crate::rlimit::check_nproc(p)?;
    let tid = crate::proctab::new_tid();
    let mut c = ThreadCtx::new();
    c.regs = ctx.regs.clone();
    c.regs.rax = 0;
    c.regs.r11 = c.regs.rflags; // what `syscall` returns in r11 (and enables the fast resume)
    if newsp != 0 {
        c.regs.rsp = newsp;
    }
    if flags & CLONE_SETTLS != 0 {
        c.regs.fs_base = tls;
    }
    c.xsave.copy_from_slice(&ctx.xsave);
    c.a64 = ctx.a64.as_ref().map(|a| {
        let tls = (flags & CLONE_SETTLS != 0).then_some(tls);
        engine_cpu::a64::State::new(a.regs.for_child(newsp, tls))
    });
    if flags & CLONE_PARENT_SETTID != 0 {
        write_val(&p.mem, ptid, &tid)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        write_val(&p.mem, ctid, &tid)?;
    }
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 {
        ctid
    } else {
        0
    };
    p.spawn_thread(c, tid, clear, crate::ptrace::child_of(flags))?;
    // shortcut: looks every millisecond, as fork's CLONE_VFORK
    while flags & CLONE_VFORK != 0 && p.gthreads.lock().unwrap().contains_key(&tid) && !p.zapped() {
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(tid)
}

/// clone3(uargs, size): decode `struct clone_args` and map it onto clone.
pub(crate) fn clone3(p: &Arc<Process>, ctx: &ThreadCtx, a: [u64; 6]) -> R<Flow> {
    use crate::fork::CLONE_PIDFD;
    const VER0: usize = 64; // CLONE_ARGS_SIZE_VER0
    const KNOWN: usize = 88; // VER2: + set_tid, set_tid_size, cgroup
    let size = a[1] as usize;
    if size < VER0 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let mut raw = vec![0u8; size];
    raw.copy_from_slice(slice(&p.mem, a[0], size)?);
    if raw[KNOWN.min(size)..].iter().any(|&b| b != 0) {
        return Err(E2BIG); // unknown newer fields must be zero
    }
    raw.resize(KNOWN, 0);
    let f = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    let (flags, pidfd, ctid, ptid, exit_sig, stack, stack_size, tls) =
        (f(0), f(1), f(2), f(3), f(4), f(5), f(6), f(7));
    // shortcut: set_tid and CLONE_INTO_CGROUP (1<<33) are EINVAL, until a workload needs
    // them (glibc and musl use none).
    if flags >> 33 != 0 || f(8) != 0 || f(9) != 0 || f(10) != 0 {
        return Err(EINVAL);
    }
    // exit_signal is a separate field here; it must be a signal and absent for threads.
    if flags & 0xff != 0 || exit_sig > 64 {
        return Err(EINVAL);
    }
    if (stack == 0) != (stack_size == 0)
        || exit_sig != 0 && flags & (crate::fork::CLONE_THREAD | crate::fork::CLONE_PARENT) != 0
        || flags & crate::fork::CLONE_CLEAR_SIGHAND != 0 && flags & crate::fork::CLONE_SIGHAND != 0
    {
        return Err(EINVAL);
    }
    crate::fork::check_flags(p, flags, tls)?;
    let newsp = stack.wrapping_add(stack_size);
    if flags & crate::fork::CLONE_THREAD != 0 {
        if flags & CLONE_PIDFD != 0 {
            return Err(EINVAL);
        }
        return ok(clone_thread(p, ctx, [flags, newsp, ptid, ctid, tls, 0])?);
    }
    ok(crate::fork::fork(
        p,
        ctx,
        flags | exit_sig,
        newsp,
        ptid,
        ctid,
        tls,
        pidfd,
    )?)
}
