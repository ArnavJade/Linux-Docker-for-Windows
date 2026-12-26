//! Per-process settings (prctl, personality, arch_prctl).
use crate::guest::{cstr, write, write_val};
use crate::seccomp::{seccomp_filter, seccomp_strict};
use crate::sys::ok;
use crate::{CAP_LAST, CAP_SETPCAP, Flow, Process, R, SEC_KEEP_CAPS, SEC_NO_AMBIENT_RAISE};
use engine_abi::errno::*;
use engine_abi::flags::{ARCH_GET_FS, ARCH_GET_GS, ARCH_SET_FS, ARCH_SET_GS};
use engine_cpu::ThreadCtx;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, Ordering::SeqCst};

/// Settings a process keeps (and, unless said otherwise, hands to its fork children
/// in the fork snapshot).
pub struct Attrs {
    /// PR_SET_DUMPABLE; execve sets it again.
    pub dumpable: AtomicBool,
    /// personality(2)
    pub persona: AtomicU32,
    /// PR_SET_TIMERSLACK: the value and the default. Only read back.
    pub slack: [AtomicU64; 2],
    /// PR_SET_THP_DISABLE: only read back. shortcut: not inherited
    pub no_thp: AtomicBool,
    /// Where execve put the auxiliary vector.
    pub auxv: AtomicU64,
}

impl Default for Attrs {
    fn default() -> Attrs {
        Attrs {
            dumpable: true.into(),
            persona: 0.into(),
            slack: [50_000.into(), 50_000.into()],
            no_thp: false.into(),
            auxv: 0.into(),
        }
    }
}

impl Attrs {
    pub(crate) fn copy(&self) -> Attrs {
        Attrs {
            dumpable: self.dumpable.load(SeqCst).into(),
            persona: self.persona.load(SeqCst).into(),
            slack: [
                self.slack[0].load(SeqCst).into(),
                self.slack[0].load(SeqCst).into(),
            ],
            no_thp: self.no_thp.load(SeqCst).into(),
            auxv: self.auxv.load(SeqCst).into(),
        }
    }
}

/// PR_SET_PDEATHSIG: a thread waits for the parent process to exit, then sends
/// the signal to ourselves through our own mailbox (same path as kill()).
/// shortcut: Linux fires when the parent *thread* that forked us exits; we
/// watch the whole parent process (they differ only for multi-threaded parents).
fn watch_parent_death(p: &Arc<Process>) {
    use engine_vfs::peer;
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    let Some(parent) = crate::proctab::get(crate::proctab::ppid(p)) else {
        return;
    };
    if crate::proctab::is_task(p.pid) {
        return; // it ends with its parent anyway
    }
    let Some(h) = peer::open(parent.winpid, peer::WAIT) else {
        return; // already gone: Linux does not signal retroactively
    };
    let weak = Arc::downgrade(p);
    std::thread::spawn(move || {
        let h = h; // all of it, not the bare handle
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(h.0, INFINITE) };
        if let Some(p) = weak.upgrade() {
            let sig = p.pdeathsig.load(Ordering::SeqCst);
            if sig != 0 {
                let _ = crate::sigbox::send(&p, p.pid, sig);
            }
        }
    });
}

pub(crate) fn sys_prctl(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match a[0] {
        // PR_SET_NAME names the calling thread; the process comm (ps, pidof,
        // /proc/<pid>/comm) is the main thread's (B-G18).
        15 => {
            let name: Vec<u8> = cstr(m, a[1], 16)?.into_iter().take(15).collect();
            p.set_comm(crate::current_tid(), &name);
            ok(0)
        }
        16 => {
            let mut c = p.comm_of(crate::current_tid());
            c.resize(16, 0);
            write(m, a[1], &c)?;
            ok(0)
        }
        1 => {
            if a[1] > 64 {
                return Err(EINVAL);
            }
            let old = p.pdeathsig.swap(a[1] as u32, Ordering::SeqCst);
            if old == 0 && a[1] != 0 {
                watch_parent_death(p);
            }
            ok(0)
        }
        2 => {
            write_val(m, a[1], &(p.pdeathsig.load(Ordering::SeqCst) as i32))?;
            ok(0)
        }
        4 if a[1] <= 1 => {
            p.attrs.dumpable.store(a[1] == 1, Ordering::SeqCst);
            ok(0)
        }
        35 if a[3..5] == [0; 2] => Err(EPERM), // SET_MM takes CAP_SYS_RESOURCE
        36 => {
            crate::proctab::set_state(crate::proctab::SUBREAPER, a[1] != 0);
            ok(0)
        }
        37 => {
            let on = crate::proctab::get(p.pid)
                .is_some_and(|i| i.state & crate::proctab::SUBREAPER != 0);
            write_val(m, a[1], &(on as i32))?;
            ok(0)
        }
        3 => ok(p.attrs.dumpable.load(Ordering::SeqCst)),
        7 => ok((p.cred.lock().unwrap().caps.sec & SEC_KEEP_CAPS != 0) as u64),
        8 if a[1] <= 1 => {
            let k = &mut p.cred.lock().unwrap().caps;
            if k.sec & SEC_KEEP_CAPS << 1 != 0 {
                return Err(EPERM); // locked
            }
            k.sec = k.sec & !SEC_KEEP_CAPS | (a[1] as u32 * SEC_KEEP_CAPS);
            ok(0)
        }
        23 if a[1] <= CAP_LAST => ok((p.cred.lock().unwrap().caps.bnd >> a[1]) & 1),
        24 if a[1] <= CAP_LAST => {
            {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.eff & CAP_SETPCAP == 0 {
                    return Err(EPERM);
                }
                k.bnd &= !(1 << a[1]);
            }
            crate::proctab::creds(p);
            ok(0)
        }
        38 if a[1] == 1 && a[2..5] == [0; 3] => {
            p.cred.lock().unwrap().caps.nnp = true; // one-way, kept over fork/exec
            crate::proctab::update(p);
            ok(0)
        }
        39 if a[1..5] == [0; 4] => ok(p.cred.lock().unwrap().caps.nnp as u64),
        21 => ok(crate::seccomp::mode() as u64),
        22 => match a[1] {
            1 => seccomp_strict(p),
            2 => seccomp_filter(p, 0, a[2]),
            _ => Err(EINVAL),
        },
        // GET/SET_SECUREBITS: bits are followed by their locks, which stay
        27 => ok(p.cred.lock().unwrap().caps.sec as u64),
        28 => {
            const LOCKS: u32 = 0xaa;
            let k = &mut p.cred.lock().unwrap().caps;
            let new = a[1] as u32;
            if k.eff & CAP_SETPCAP == 0
                || a[1] > 0xff
                || (k.sec & LOCKS) >> 1 & (k.sec ^ new) != 0
                || k.sec & LOCKS & !new != 0
            {
                return Err(EPERM);
            }
            k.sec = new;
            ok(0)
        }
        // SET, GET_TIMERSLACK (ns; 0 = the default). shortcut: kept, not used, and per
        // process
        29 => {
            let [now, default] = &p.attrs.slack;
            let v = if a[1] == 0 {
                default.load(SeqCst)
            } else {
                a[1]
            };
            now.store(v, SeqCst);
            ok(0)
        }
        30 => ok(p.attrs.slack[0].load(SeqCst)),
        // GET, SET_TSC: rdtsc always works (only the kernel can forbid it: CR4.TSD)
        25 => {
            write_val(m, a[1], &1u32)?;
            ok(0)
        }
        26 if a[1] == 1 => ok(0),
        // MCE_KILL to the default, MCE_KILL_GET, SET and GET_THP_DISABLE
        33 if a[1..5] == [0; 4] => ok(0),
        34 if a[1..5] == [0; 4] => ok(2),
        41 if a[2..5] == [0; 3] => {
            p.attrs.no_thp.store(a[1] != 0, SeqCst);
            ok(0)
        }
        42 if a[1..5] == [0; 4] => ok(p.attrs.no_thp.load(SeqCst) as u64),
        // PR_CAP_AMBIENT: IS_SET, RAISE, LOWER, CLEAR_ALL
        47 => {
            {
                let k = &mut p.cred.lock().unwrap().caps;
                let one = 1u64.checked_shl(a[2] as u32).unwrap_or(0);
                match a[1] {
                    1..=3 if a[2] > CAP_LAST || a[3] != 0 || a[4] != 0 => return Err(EINVAL),
                    4 if a[2..5] != [0; 3] => return Err(EINVAL),
                    1 => return ok((k.amb & one != 0) as u64),
                    2 if k.perm & k.inh & one == 0 || k.sec & SEC_NO_AMBIENT_RAISE != 0 => {
                        return Err(EPERM);
                    }
                    2 => k.amb |= one,
                    3 => k.amb &= !one,
                    4 => k.amb = 0,
                    _ => return Err(EINVAL),
                }
            }
            crate::proctab::creds(p);
            ok(0)
        }
        _ => Err(EINVAL),
    }
}

pub(crate) fn sys_arch_prctl(p: &Arc<Process>, ctx: &mut ThreadCtx, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match a[0] {
        // not in the lower half: no address of a program
        ARCH_SET_FS | ARCH_SET_GS if a[1] >= (1 << 47) - 4096 => Err(EPERM),
        ARCH_SET_FS => {
            ctx.regs.fs_base = a[1];
            ok(0)
        }
        ARCH_SET_GS => {
            ctx.regs.gs_base = a[1];
            ok(0)
        }
        ARCH_GET_FS => {
            write_val(m, a[1], &ctx.regs.fs_base)?;
            ok(0)
        }
        ARCH_GET_GS => {
            write_val(m, a[1], &ctx.regs.gs_base)?;
            ok(0)
        }
        0x1011 => ok(1),       // ARCH_GET_CPUID: cpuid works
        0x1012 => Err(ENODEV), // ARCH_SET_CPUID: and cannot be made to fault
        _ => Err(EINVAL),
    }
}

/// personality: kept and handed on. shortcut: only STICKY_TIMEOUTS changes anything
pub(crate) fn sys_personality(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let new = a[0] as u32;
    let old = &p.attrs.persona;
    ok(if new == !0 {
        old.load(SeqCst)
    } else {
        old.swap(new, SeqCst)
    })
}
