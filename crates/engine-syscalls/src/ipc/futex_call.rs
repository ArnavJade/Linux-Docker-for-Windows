//! The futex calls: checks and decoding of the arguments, robust lists. The queues are in futex.rs.
use crate::clock::{now, read_ts};
use crate::guest::{read_val, slice, slice_mut, write_val};
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

/// The thread `tid` ends: marks the futexes of its robust list `head` that it still holds
/// with FUTEX_OWNER_DIED and wakes a waiter of each (Linux: exit_robust_list).
/// shortcut: not after SIGKILL from outside (TerminateProcess) and not on exec.
pub fn robust_exit(p: &Process, tid: u32, head: u64) {
    use crate::futex::{Cross, FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};
    let Ok([first, offset, pending]) = read_val::<[u64; 3]>(&p.mem, head) else {
        return;
    };
    // bit 0 of an entry: a PI futex
    let died = |entry: u64, pending: bool| -> R<()> {
        let addr = (entry & !1).wrapping_add(offset);
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        slice_mut(&p.mem, addr, 4)?;
        // SAFETY: aligned and mapped writable (checked above), accessed atomically.
        let word = unsafe { std::sync::atomic::AtomicU32::from_ptr(addr as *mut u32) };
        let mut v = word.load(SeqCst);
        while v & FUTEX_TID_MASK == tid {
            let new = v & FUTEX_WAITERS | FUTEX_OWNER_DIED;
            match word.compare_exchange(v, new, SeqCst, SeqCst) {
                Ok(_) if v & FUTEX_WAITERS != 0 => {
                    p.futex.owner_died(addr);
                    if entry & 1 != 0 {
                        Cross::wake_pi(cross(p, addr));
                    } else {
                        futex_wake(p, addr); // and in other processes
                    }
                    return Ok(());
                }
                Ok(_) => return Ok(()),
                Err(now) => v = now,
            }
        }
        // it had released the lock but not woken anybody yet
        if pending && entry & 1 == 0 && v == 0 {
            p.futex.owner_died(addr);
            futex_wake(p, addr);
        }
        Ok(())
    };
    let mut e = first;
    for _ in 0..2048 {
        if e & !1 == head {
            break;
        }
        let next = read_val::<u64>(&p.mem, e & !1);
        if e & !1 != pending & !1 && died(e, false).is_err() {
            return;
        }
        let Ok(n) = next else { return };
        e = n;
    }
    if pending != 0 {
        let _ = died(pending, true);
    }
}

/// The word at `addr` as other processes see it, if it is in shared memory.
fn cross(p: &Process, addr: u64) -> Option<crate::futex::Cross> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let (o, offset) = p.mem.shared_at(addr)?;
    let mut h = DefaultHasher::new(); // the same in every process
    (o.ino, o.id, offset).hash(&mut h);
    Some(crate::futex::Cross {
        table: crate::futex_shared::table(&p.hostname),
        // the table's other users have keys without the top bit
        key: 1 << 63 | h.finish() >> 2,
        outside: o.ino != 0,
    })
}

/// FUTEX_WAKE for one waiter of `addr`.
pub fn futex_wake(p: &Process, addr: u64) {
    let _ = futex(p, [addr, 1, 1, 0, 0, 0]);
}

pub(crate) fn futex(p: &Process, a: [u64; 6]) -> R<Flow> {
    use crate::futex::Cross;
    use std::sync::atomic::AtomicU32;
    let (addr, op, val) = (a[0], a[1] as u32, a[2] as u32);
    let private = op & 128 != 0;
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    // Waits read the word, the PI calls write it; a private wake only takes its address.
    match op & 0x7f {
        0 | 4 | 9 | 11 | 12 => slice(&p.mem, addr, 4).map(drop)?,
        1 | 3 | 5 | 10 if !private => slice(&p.mem, addr, 4).map(drop)?,
        6 | 7 | 8 | 13 => slice_mut(&p.mem, addr, 4).map(drop)?,
        _ => {}
    }
    let queue = |addr: u64| crate::futex::key(addr, private);
    // SAFETY: the 4-byte aligned word is mapped for what the call does with it (checked
    // above; not used by a private wake); guest threads access it atomically as well.
    let word = unsafe { AtomicU32::from_ptr(addr as *mut u32) };
    let realtime = op & 256 != 0;
    // Absolute timeout at a[3] on CLOCK_REALTIME or CLOCK_MONOTONIC.
    let abs_deadline = |realtime: bool| -> R<Option<std::time::Instant>> {
        if a[3] == 0 {
            return Ok(None);
        }
        let t = read_ts(p, a[3])?;
        let now = if realtime {
            now()
        } else {
            crate::timer::mono()
        };
        Ok(Some(std::time::Instant::now() + t.saturating_sub(now)))
    };
    // Shared mapping without FUTEX_PRIVATE_FLAG: waiters and wakers in other processes.
    let shared = |addr: u64| cross(p, addr).filter(|_| !private);
    // Second futex word at a[4] (requeue, wake_op, requeue_pi), checked writable.
    let word2 = || -> R<&AtomicU32> {
        if a[4] & 3 != 0 {
            return Err(EINVAL);
        }
        slice_mut(&p.mem, a[4], 4)?;
        // SAFETY: aligned and mapped writable (checked above), accessed atomically.
        Ok(unsafe { AtomicU32::from_ptr(a[4] as *mut u32) })
    };
    // PI owner check: a private futex's owner tid must be one of our threads. A shared one's
    // may be anywhere, and of another process only the main thread can be looked up.
    let alive = |t: u32| p.gthreads.lock().unwrap().contains_key(&t);
    let alive_shared = |t: u32| {
        alive(t)
            || !t.is_multiple_of(4) // shortcut: another process's thread is taken as alive
            || crate::proctab::get(t).is_some_and(|i| !i.zombie())
    };
    let owner_alive = |cross: Option<Cross>| -> &dyn Fn(u32) -> bool {
        if cross.is_none() {
            &alive
        } else {
            &alive_shared
        }
    };
    match op & 0x7f {
        0 | 9 => {
            let bitset = if op & 0x7f == 9 { a[5] as u32 } else { !0 };
            let deadline = if op & 0x7f == 0 && a[3] != 0 {
                crate::signal::deadline(Some(read_ts(p, a[3])?)) // FUTEX_WAIT: relative
            } else {
                abs_deadline(realtime)?
            };
            p.futex.wait(
                queue(addr),
                word,
                val,
                deadline,
                bitset,
                &|| p.signal_pending(),
                shared(addr),
            )?;
            ok(0)
        }
        1 | 10 => {
            let bitset = if op & 0x7f == 10 { a[5] as u32 } else { !0 };
            if bitset == 0 {
                return Err(EINVAL);
            }
            let n = p.futex.wake(queue(addr), val, bitset)?;
            ok(Cross::wake_more(shared(addr), n, val.max(1), bitset))
        }
        3 | 4 => {
            word2()?;
            let cmp = (op & 0x7f == 4).then_some((word, a[5] as u32));
            let n2 = a[3] as u32;
            if val > i32::MAX as u32 || n2 > i32::MAX as u32 {
                return Err(EINVAL);
            }
            let n = (p.futex).requeue(queue(addr), cmp, val, queue(a[4]), n2)?;
            ok(Cross::requeue_more(shared(addr), shared(a[4]), n, val, n2))
        }
        5 => {
            let n2 = a[3] as u32;
            let (q, q2) = (queue(addr), queue(a[4]));
            let (n, more) = (p.futex).wake_op(q, val, q2, word2()?, n2, a[5] as u32)?;
            let n = Cross::wake_more(shared(addr), n, val.max(1), !0);
            let more = more.map(|m| Cross::wake_more(shared(a[4]), m, n2.max(1), !0));
            ok(n + more.unwrap_or(0))
        }
        // LOCK_PI (absolute CLOCK_REALTIME timeout), TRYLOCK_PI, LOCK_PI2 (clock per flag)
        6 | 8 | 13 => {
            let deadline = abs_deadline(op & 0x7f == 6 || realtime)?;
            let cross = shared(addr);
            p.futex.lock_pi(
                queue(addr),
                word,
                deadline,
                op & 0x7f == 8,
                owner_alive(cross),
                &|| p.zapped(),
                cross,
            )?;
            ok(0)
        }
        7 => {
            p.futex.unlock_pi(queue(addr), word)?;
            Cross::wake_pi(shared(addr));
            ok(0)
        }
        // FUTEX_WAIT_REQUEUE_PI: wait on the condvar word, then take the PI mutex.
        11 => {
            if a[4] == addr {
                return Err(EINVAL);
            }
            let w2 = word2()?;
            let deadline = abs_deadline(realtime)?;
            let cross = shared(a[4]);
            let intr = || p.signal_pending();
            p.futex
                .wait(queue(addr), word, val, deadline, !0, &intr, shared(addr))?;
            p.futex.lock_pi(
                queue(a[4]),
                w2,
                deadline,
                false,
                owner_alive(cross),
                &|| p.zapped(),
                cross,
            )?;
            ok(0)
        }
        // FUTEX_CMP_REQUEUE_PI: wake 1 + nr_requeue waiters; each then contends for
        // the PI mutex in its WAIT_REQUEUE_PI (same outcome as requeueing them onto it).
        12 => {
            if val != 1 || a[4] == addr {
                return Err(EINVAL);
            }
            word2()?;
            let n = 1u32.saturating_add(a[3] as u32);
            let cmp = Some((word, a[5] as u32));
            let woke = p.futex.requeue(queue(addr), cmp, n, queue(a[4]), 0)?;
            ok(Cross::wake_more(shared(addr), woke, n, !0))
        }
        _ => Err(ENOSYS),
    }
}

/// futex_waitv(waiters, how many, 0, absolute timeout, its clock).
pub(crate) fn futex_waitv(p: &Process, a: [u64; 6]) -> R<Flow> {
    use std::sync::atomic::AtomicU32;
    const SIZE_U32: u32 = 2;
    const PRIVATE: u32 = 128;
    let (list, n) = (a[0], a[1] as u32 as u64);
    if a[2] as u32 != 0 || list == 0 || !(1..=128).contains(&n) {
        return Err(EINVAL);
    }
    let deadline = match a[4] as u32 {
        _ if a[3] == 0 => None,
        clock @ 0..=1 => {
            let t = read_ts(p, a[3])?;
            let now = if clock == 0 {
                now()
            } else {
                crate::timer::mono()
            };
            Some(std::time::Instant::now() + t.saturating_sub(now))
        }
        _ => return Err(EINVAL),
    };
    let mut wants = Vec::with_capacity(n as usize);
    for i in 0..n {
        let at = list.checked_add(i * 24).ok_or(EFAULT)?;
        // value, address, flags with the reserved word above them
        let [val, addr, flags] = read_val::<[u64; 3]>(&p.mem, at)?;
        if flags & !u64::from(SIZE_U32 | PRIVATE) != 0 || flags as u32 & SIZE_U32 == 0 {
            return Err(EINVAL);
        }
        wants.push((addr, val as u32, flags as u32 & PRIVATE != 0));
    }
    let want = |&(addr, val, private): &(u64, u32, bool)| {
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        slice(&p.mem, addr, 4)?;
        Ok(crate::futex::Want {
            key: crate::futex::key(addr, private),
            // SAFETY: aligned and mapped (checked above), accessed atomically.
            word: unsafe { AtomicU32::from_ptr(addr as *mut u32) },
            val,
            cross: cross(p, addr).filter(|_| !private),
        })
    };
    let wants = wants.iter().map(want).collect::<R<Vec<_>>>()?;
    let i = (p.futex).wait_any(&wants, deadline, &|| p.signal_pending())?;
    ok(i as u64)
}

pub(crate) fn sys_set_robust_list(a: [u64; 6]) -> R<Flow> {
    crate::signal::thread_sig().robust.store(a[0], SeqCst);
    ok(0)
}

/// get_robust_list
pub(crate) fn sys_get_robust_list(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let sig = match a[0] as u32 {
        0 => crate::signal::thread_sig(),
        t => {
            let own = p.gthreads.lock().unwrap().get(&t).map(|t| t.sig.clone());
            // shortcut: of another process only whether we may ask
            own.ok_or_else(|| match crate::proctab::get(t) {
                Some(i) if !crate::procself::may_access(p, &i) => EPERM,
                _ => ESRCH,
            })?
        }
    };
    write_val(m, a[2], &24u64)?;
    write_val(m, a[1], &sig.robust.load(SeqCst))?;
    ok(0)
}
