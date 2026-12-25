//! Scheduling, priority and I/O priority calls. The values are kept in the process table
//! (proctab.rs) and read back; Windows schedules as it likes.
//! shortcut: per process, not per thread.
use crate::guest::{read_val, write, write_val};
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

const CAP_SYS_ADMIN: u32 = crate::perm::CAP_SYS_ADMIN;
const CAP_SYS_NICE: u32 = 23;

/// `ioprio` once it was set to IOPRIO_CLASS_NONE; 0 = never set.
const NO_CLASS: u32 = u32::MAX;

type Slot = (&'static AtomicU32, &'static AtomicU64, &'static AtomicU32);

/// The values of process (or thread of ours) `pid`; 0 = the caller.
fn slot(p: &Process, pid: u64) -> R<Slot> {
    let pid = pid as i32;
    if pid < 0 {
        return Err(EINVAL);
    }
    let own = pid as u32 == p.pid || p.gthreads.lock().unwrap().contains_key(&(pid as u32));
    crate::proctab::sched(if own { 0 } else { pid as u32 }).ok_or(ESRCH)
}

/// The processes `which` (0 process, 1 group, 2 user) and `who` name.
fn targets(p: &Process, which: u64, who: u64) -> R<Vec<u32>> {
    let who = who as u32;
    let found: Vec<u32> = match which {
        0 => {
            slot(p, who as u64).map_err(|_| ESRCH)?;
            vec![if who == 0 { p.pid } else { who }]
        }
        1 | 2 => {
            let want = match (which, who) {
                (1, 0) => crate::proctab::my_ids(p).0,
                (2, 0) => p.cred.lock().unwrap().uid[0],
                _ => who,
            };
            crate::proctab::list()
                .iter()
                .filter(|i| want == if which == 1 { i.pgid } else { i.ruid })
                .map(|i| i.pid)
                .collect()
        }
        _ => return Err(EINVAL),
    };
    if found.is_empty() {
        return Err(ESRCH);
    }
    Ok(found)
}

/// May the caller change how `pid` is scheduled?
fn mine(p: &Process, pid: u32) -> R<()> {
    let c = p.cred.lock().unwrap();
    match crate::proctab::get(pid) {
        Some(i) if i.uid != c.uid[1] && i.ruid != c.uid[1] && !c.cap(CAP_SYS_NICE) => Err(EPERM),
        _ => Ok(()),
    }
}

/// Normal policies need priority 0; real-time ones CAP_SYS_NICE, which Docker drops.
fn check_policy(p: &Process, policy: u32, prio: u32) -> R<()> {
    match policy {
        0 | 3 | 5 if prio == 0 => Ok(()),
        1 | 2 if (1..=99).contains(&prio) && p.cred.lock().unwrap().cap(CAP_SYS_NICE) => Ok(()),
        1 | 2 if (1..=99).contains(&prio) => Err(EPERM),
        _ => Err(EINVAL),
    }
}

fn set_nice(p: &Process, s: &AtomicU32, nice: i32) -> R<()> {
    let old = s.load(SeqCst);
    let new = (nice.clamp(-20, 19) + 20) as u32;
    if new < old & 0xff && !p.cred.lock().unwrap().cap(CAP_SYS_NICE) {
        return Err(EACCES);
    }
    s.store(old & !0xff | new, SeqCst);
    Ok(())
}

/// getcpu: the processor we are on, or one of those the process has asked to stay on.
pub fn cpu(p: &Process) -> u32 {
    // SAFETY: no arguments, no memory.
    let now = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessorNumber() };
    match slot(p, 0).map_or(0, |s| s.1.load(SeqCst)) {
        mask if mask != 0 && mask >> (now & 63) & 1 == 0 => mask.trailing_zeros(),
        _ => now,
    }
}

pub fn call(p: &Process, nr: u64, a: [u64; 6]) -> R<u64> {
    let m = &p.mem;
    let cpus = || {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(64)
    };
    Ok(match nr {
        // getpriority (the raw call answers 20 - nice)
        140 => {
            let best = targets(p, a[0], a[1])?
                .into_iter()
                .filter_map(|t| slot(p, t as u64).ok())
                .map(|s| 40 - (s.0.load(SeqCst) & 0xff) as u64)
                .max();
            best.ok_or(ESRCH)?
        }
        141 => {
            for t in targets(p, a[0], a[1])? {
                mine(p, t)?;
                set_nice(p, slot(p, t as u64)?.0, a[2] as i32)?;
            }
            0
        }
        // sched_setparam, sched_setscheduler
        142 | 144 => {
            let param = if nr == 144 { a[2] } else { a[1] };
            if param == 0 || (a[0] as i32) < 0 {
                return Err(EINVAL);
            }
            let s = slot(p, a[0])?.0;
            mine(p, a[0] as u32)?;
            let old = s.load(SeqCst);
            // SCHED_RESET_ON_FORK masked
            let policy = if nr == 144 {
                a[1] as u32 & !0x4000_0000
            } else {
                old >> 8
            };
            check_policy(p, policy, read_val(m, param)?)?;
            s.store(old & 0xff | policy << 8, SeqCst);
            0
        }
        143 => {
            if a[1] == 0 {
                return Err(EINVAL);
            }
            slot(p, a[0])?;
            write_val(m, a[1], &0u32)?; // shortcut: real-time priorities are not kept
            0
        }
        145 => (slot(p, a[0])?.0.load(SeqCst) >> 8) as u64,
        146 | 147 => match a[0] {
            1 | 2 => [99, 1][(nr - 146) as usize],
            0 | 3 | 5 | 6 => 0,
            _ => return Err(EINVAL),
        },
        148 => {
            slot(p, a[0])?;
            write_val(m, a[1], &[0u64, 100_000_000])?;
            0
        }
        // sched_setaffinity, sched_getaffinity
        203 => {
            // unlike the policy calls, a negative pid is only a pid nobody has
            let s = slot(p, a[0]).map_err(|_| ESRCH)?.1;
            let mut mask = [0u8; 8];
            let n = (a[1] as usize).min(8);
            mask[..n].copy_from_slice(&crate::guest::copy(m, a[2], n)?);
            let mask = u64::from_le_bytes(mask) & (u64::MAX >> (64 - cpus()));
            if mask == 0 {
                return Err(EINVAL);
            }
            mine(p, a[0] as u32)?;
            s.store(mask, SeqCst);
            0
        }
        204 => {
            let kept = slot(p, a[0]).map_err(|_| ESRCH)?.1.load(SeqCst);
            let all = u64::MAX >> (64 - cpus());
            let size = cpus().div_ceil(64) * 8;
            if (a[1] as usize) < size || !a[1].is_multiple_of(8) {
                return Err(EINVAL);
            }
            let mask = if kept == 0 { all } else { kept };
            write(m, a[2], &mask.to_le_bytes())?;
            size as u64
        }
        // ioprio_set(which, who, class << 13 | data), ioprio_get
        251 | 252 => {
            let which = a[0].wrapping_sub(1); // 1 process, 2 group, 3 user
            let found = targets(p, which, a[1])?;
            if nr == 252 {
                let s = slot(p, found[0] as u64)?.2.load(SeqCst);
                // never set: best effort 4, as the kernel derives it from nice 0
                return Ok(match s {
                    0 => 2 << 13 | 4,
                    NO_CLASS => 0,
                    s => s as u64,
                });
            }
            let (class, data) = (a[2] as u32 >> 13, a[2] as u32 & 0x1fff);
            match class {
                0 if data == 0 => {}
                1 if data < 8 => {
                    let c = p.cred.lock().unwrap();
                    if !c.cap(CAP_SYS_ADMIN) && !c.cap(CAP_SYS_NICE) {
                        return Err(EPERM);
                    }
                }
                2 if data < 8 => {}
                3 => {}
                _ => return Err(EINVAL),
            }
            let v = if a[2] as u32 == 0 {
                NO_CLASS
            } else {
                a[2] as u32
            };
            for t in found {
                mine(p, t)?;
                slot(p, t as u64)?.2.store(v, SeqCst);
            }
            0
        }
        // sched_setattr(pid, attr, flags): {u32 size, policy; u64 flags; i32 nice; u32 prio; ..}
        314 => {
            if a[1] == 0 || (a[0] as i32) < 0 || a[2] != 0 {
                return Err(EINVAL);
            }
            let size: u32 = read_val(m, a[1])?;
            if size != 0 && !(48..=4096).contains(&size) {
                write_val(m, a[1], &56u32)?;
                return Err(E2BIG);
            }
            let s = slot(p, a[0])?.0;
            let policy: u32 = read_val(m, a[1] + 4)?;
            let prio: u32 = read_val(m, a[1] + 20)?;
            // only this call can ask for SCHED_DEADLINE
            if policy == 6 && prio == 0 && !p.cred.lock().unwrap().cap(CAP_SYS_NICE) {
                return Err(EPERM);
            }
            check_policy(p, policy, prio)?;
            mine(p, a[0] as u32)?;
            // nice is for OTHER and BATCH; a refusal is EPERM here, EACCES from setpriority
            if matches!(policy, 0 | 3) {
                set_nice(p, s, read_val(m, a[1] + 16)?).map_err(|_| EPERM)?;
            }
            s.store(s.load(SeqCst) & 0xff | policy << 8, SeqCst);
            0
        }
        315 => {
            let size = a[2] as u32;
            if a[1] == 0 || (a[0] as i32) < 0 || a[3] != 0 || !(48..=4096).contains(&size) {
                return Err(EINVAL);
            }
            let s = slot(p, a[0])?.0.load(SeqCst);
            let mut attr = [0u32; 12];
            attr[0] = 48;
            attr[1] = s >> 8;
            attr[4] = ((s & 0xff) as i32 - 20) as u32;
            write_val(m, a[1], &attr)?;
            0
        }
        _ => return Err(ENOSYS),
    })
}

pub(crate) fn sys_sched_yield() -> R<Flow> {
    std::thread::yield_now();
    ok(0)
}

pub(crate) fn sys_getcpu(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    for (at, v) in [(a[0], crate::sched::cpu(p)), (a[1], 0)] {
        if at != 0 {
            write_val(m, at, &v)?;
        }
    }
    ok(0)
}
