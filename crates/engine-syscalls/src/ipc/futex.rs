//! Process-private futexes: one global wait-queue table keyed by guest address, plus 1 for
//! FUTEX_PRIVATE_FLAG (`key`): a private wake does not reach a shared waiter, nor the reverse.
//! The futex word is read under the table lock, so a waker that changes the word
//! and then calls wake() can never be missed. Words in shared memory (`Cross`) are waited for in
//! the container's table instead (futex_shared.rs), except those of PI locks.
use engine_abi::errno::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// PI futex word bits (Linux uapi): owner tid in the low 30 bits.
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

struct Waiter {
    woken: AtomicBool,
    thread: Arc<crate::signal::ThreadSig>,
    bitset: u32,
    /// Address of the queue the waiter sits in now (requeue moves it, B-G8).
    /// Only read or written under the table lock.
    key: AtomicU64,
    /// Guest tid, for PI lock handover.
    tid: u32,
    /// Waits for a PI lock: only `unlock_pi` may wake it.
    pi: bool,
}

/// The queue of the futex at `addr` (4-byte aligned).
pub fn key(addr: u64, private: bool) -> u64 {
    addr | private as u64
}

/// A word in shared memory: other processes wait for it and wake it too.
#[derive(Clone, Copy)]
pub struct Cross {
    pub table: Option<&'static crate::futex_shared::Table>,
    /// Of the word in that table.
    pub key: u64,
    /// In a file, which another container may have on a volume.
    pub outside: bool,
}

/// How long a waiter sleeps before it looks whether another container changed the word.
const OUTSIDE: Duration = Duration::from_millis(50);

impl Cross {
    /// Wakes those that wait in the table if the ones here were not enough (`woke` of `n`).
    pub fn wake_more(cross: Option<Cross>, woke: u32, n: u32, bitset: u32) -> u32 {
        match cross {
            Some(Cross {
                table: Some(t),
                key,
                ..
            }) if woke < n => woke + t.wake_some(key, n - woke, bitset),
            _ => woke,
        }
    }

    /// Makes those that wait for a PI lock in other processes look at it.
    pub fn wake_pi(cross: Option<Cross>) {
        if let Some((t, c)) = cross.and_then(|c| Some((c.table?, c))) {
            t.wake(c.key);
        }
    }

    /// FUTEX_[CMP_]REQUEUE: `ours` were woken and moved here, of `n` to wake and `n2` to
    /// move; the rest is for those in the table.
    pub fn requeue_more(
        cross: Option<Cross>,
        to: Option<Cross>,
        ours: u32,
        n: u32,
        n2: u32,
    ) -> u32 {
        let woke = ours.min(n);
        match (cross, to) {
            (
                Some(Cross {
                    table: Some(t),
                    key,
                    ..
                }),
                Some(to),
            ) => ours + t.requeue(key, n - woke, to.key, n2 - (ours - woke).min(n2)),
            _ => Cross::wake_more(cross, ours, n.saturating_add(n2), !0),
        }
    }
}

/// FUTEX_WAIT[_BITSET] in the table.
fn wait_cross(
    slot: &crate::futex_shared::Entry,
    c: Cross,
    word: &AtomicU32,
    val: u32,
    deadline: Option<Instant>,
    interrupted: &dyn Fn() -> bool,
) -> Result<(), i32> {
    let changed = || word.load(Ordering::SeqCst) != val;
    // A waker changes the word and then looks for us; one that has found us counted us.
    if changed() && slot.leave_from(c.key) {
        return Err(EAGAIN);
    }
    // A change seen in a look is given one look more: its waker may be about to come.
    let mut seen = false;
    while !slot.woken() {
        let now = Instant::now();
        let new = c.outside && changed();
        let end = if deadline.is_some_and(|d| now >= d) {
            Err(ETIMEDOUT)
        } else if interrupted() {
            Err(EINTR)
        } else if new && seen {
            Ok(()) // a permitted spurious wakeup
        } else {
            seen = new;
            let look = if c.outside {
                OUTSIDE
            } else {
                crate::waiter::LOOK
            };
            crate::waiter::sleep_or_look(&[slot.event()], deadline, Some(now + look));
            continue;
        };
        if slot.leave() {
            return end;
        }
    }
    Ok(())
}

/// One of the futexes that `wait_any` waits for.
pub struct Want<'a> {
    pub key: u64,
    /// Points at the (checked, mapped) word.
    pub word: &'a AtomicU32,
    pub val: u32,
    pub cross: Option<Cross>,
}

/// Where a `Want` is waited for.
enum At {
    Here(Arc<Waiter>),
    Table(crate::futex_shared::Entry),
}

impl At {
    fn woken(&self) -> bool {
        match self {
            At::Here(w) => w.woken.load(Ordering::SeqCst),
            At::Table(s) => s.woken(),
        }
    }
}

type Queues = HashMap<u64, VecDeque<Arc<Waiter>>>;

#[derive(Default)]
pub struct Futexes {
    q: Mutex<Queues>,
}

fn enqueue(q: &mut Queues, addr: u64, bitset: u32, pi: bool) -> Arc<Waiter> {
    let w = Arc::new(Waiter {
        woken: AtomicBool::new(false),
        thread: crate::signal::thread_sig(),
        bitset,
        key: AtomicU64::new(addr),
        tid: crate::current_tid(),
        pi,
    });
    q.entry(addr).or_default().push_back(w.clone());
    w
}

fn wake_one(w: &Waiter) {
    w.woken.store(true, Ordering::SeqCst);
    w.thread.wake.set();
}

/// Wakes up to `n` waiters of `addr` whose bitset intersects `bitset` (one for `n` = 0, as
/// Linux). EINVAL if they wait for a PI lock.
fn wake_locked(q: &mut Queues, addr: u64, n: u32, bitset: u32) -> Result<u32, i32> {
    let Some(v) = q.get_mut(&addr) else {
        return Ok(0);
    };
    if v[0].pi {
        return Err(EINVAL);
    }
    let n = n.max(1);
    let mut woke = 0;
    let mut i = 0;
    while i < v.len() && woke < n {
        if v[i].bitset & bitset != 0 {
            wake_one(&v.remove(i).unwrap());
            woke += 1;
        } else {
            i += 1;
        }
    }
    if v.is_empty() {
        q.remove(&addr);
    }
    Ok(woke)
}

impl Futexes {
    /// Sleeps until `w` is woken (Ok(true)), the deadline passes (ETIMEDOUT),
    /// `interrupted()` (EINTR) or `changed()` (Ok(false), a permitted spurious
    /// wakeup). What makes `interrupted` true must set the thread's wake event.
    /// `cross`: the word is shared between processes, and `changed` tells that one of them
    /// has written it. A waiter that gives up dequeues itself from the queue it sits in
    /// *now*; a wakeup that races it wins.
    fn sleep(
        &self,
        w: &Arc<Waiter>,
        deadline: Option<Instant>,
        interrupted: &dyn Fn() -> bool,
        cross: Option<Cross>,
        changed: &dyn Fn() -> bool,
    ) -> Result<bool, i32> {
        // Who gets here without a PI lock found no slot: then nobody but its own process can
        // wake it, and it looks at the word.
        let slot = cross.filter(|_| w.pi).and_then(|c| c.table?.enter(c.key));
        let look = if slot.is_some() {
            OUTSIDE
        } else {
            Duration::from_millis(2)
        };
        // A change seen first in a look is given one look more: its waker is about to come
        // and tells its caller how many it woke. Changed before we slept: go at once.
        let mut patience = 0;
        let mut why = ETIMEDOUT;
        while !w.woken.load(Ordering::SeqCst) {
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                break;
            }
            if interrupted() {
                why = EINTR;
                break;
            }
            let new = cross.is_some() && changed();
            if slot.as_ref().is_some_and(|s| s.woken()) || new && patience == 0 {
                why = 0;
                break;
            }
            patience = if slot.is_some() && !new { 1 } else { 0 };
            let look = cross.map(|_| now + look);
            let ev = slot.as_ref().map(|s| s.event());
            crate::waiter::sleep_or_look(ev.as_slice(), deadline, look);
        }
        if w.woken.load(Ordering::SeqCst) {
            return Ok(true);
        }
        match self.leave(w) {
            false => Ok(true), // a waker dequeued us before we got the lock
            true if why == 0 => Ok(false),
            true => Err(why),
        }
    }

    /// Takes `w` out of the queue it sits in now; false if a waker was faster.
    fn leave(&self, w: &Arc<Waiter>) -> bool {
        let mut q = self.q.lock().unwrap();
        let key = w.key.load(Ordering::Relaxed);
        let Some(v) = q.get_mut(&key) else {
            return false;
        };
        let Some(i) = v.iter().position(|x| Arc::ptr_eq(x, w)) else {
            return false;
        };
        v.remove(i);
        if v.is_empty() {
            q.remove(&key);
        }
        true
    }

    /// futex_waitv: sleeps until one of `wants` is woken and says which one, the last if there
    /// are several. Errors as `wait`.
    pub fn wait_any(
        &self,
        wants: &[Want],
        deadline: Option<Instant>,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<usize, i32> {
        let changed = |w: &Want| w.word.load(Ordering::SeqCst) != w.val;
        let mut at = Vec::with_capacity(wants.len());
        let mut end = None;
        for w in wants {
            // whoever changes the word from here on finds us
            let slot = w.cross.and_then(|c| c.table?.enter_futex(c.key, !0));
            let new = if let Some(s) = slot {
                at.push(At::Table(s));
                changed(w)
            } else {
                let mut q = self.q.lock().unwrap();
                let new = changed(w);
                if !new {
                    at.push(At::Here(enqueue(&mut q, w.key, !0, false)));
                }
                new
            };
            if new {
                end = Some(Err(EAGAIN));
                break;
            }
        }
        let events = at.iter().filter_map(|a| match a {
            At::Table(s) => Some(s.event()),
            At::Here(_) => None,
        });
        let events: Vec<_> = events.collect();
        // Words that others change unseen, and events that one sleep has no room for.
        let unseen = |w: &Want| w.cross.is_some_and(|c| c.outside || c.table.is_none());
        let look = if events.len() > crate::waiter::ROOM {
            Some(Duration::from_millis(2))
        } else if wants.iter().any(unseen) {
            Some(OUTSIDE)
        } else {
            (!events.is_empty()).then_some(crate::waiter::LOOK)
        };
        let mut seen = false;
        while end.is_none() && !at.iter().any(At::woken) {
            let now = Instant::now();
            let new = wants.iter().position(|w| unseen(w) && changed(w));
            end = match new {
                _ if deadline.is_some_and(|d| now >= d) => Some(Err(ETIMEDOUT)),
                _ if interrupted() => Some(Err(EINTR)),
                Some(i) if seen => Some(Ok(i)), // a permitted spurious wakeup
                _ => None,
            };
            if end.is_none() {
                seen = new.is_some();
                crate::waiter::sleep_or_look(&events, deadline, look.map(|l| now + l));
            }
        }
        let mut woken = None;
        for (i, a) in at.iter().enumerate() {
            let left = match a {
                At::Here(w) => self.leave(w),
                At::Table(s) => s.leave(),
            };
            if !left {
                woken = Some(i);
            }
        }
        woken.map_or_else(|| end.unwrap_or(Err(EAGAIN)), Ok)
    }

    /// FUTEX_WAIT[_BITSET]. `word` must point at the (checked, mapped) futex word.
    /// When `interrupted` is true the wait ends with EINTR.
    /// `cross`: the word is in shared memory.
    #[allow(clippy::too_many_arguments)]
    pub fn wait(
        &self,
        addr: u64,
        word: &AtomicU32,
        val: u32,
        deadline: Option<Instant>,
        bitset: u32,
        interrupted: &dyn Fn() -> bool,
        cross: Option<Cross>,
    ) -> Result<(), i32> {
        if bitset == 0 {
            return Err(EINVAL);
        }
        if let Some(c) = cross
            && let Some(slot) = c.table.and_then(|t| t.enter_futex(c.key, bitset))
        {
            return wait_cross(&slot, c, word, val, deadline, interrupted);
        }
        let w = {
            let mut q = self.q.lock().unwrap();
            if word.load(Ordering::SeqCst) != val {
                return Err(EAGAIN);
            }
            enqueue(&mut q, addr, bitset, false)
        };
        let changed = || word.load(Ordering::SeqCst) != val;
        self.sleep(&w, deadline, interrupted, cross, &changed)
            .map(|_| ())
    }

    /// FUTEX_WAKE[_BITSET]: wakes up to `n` waiters; returns how many.
    pub fn wake(&self, addr: u64, n: u32, bitset: u32) -> Result<u32, i32> {
        wake_locked(&mut self.q.lock().unwrap(), addr, n, bitset)
    }

    /// The owner of the lock at `addr` died: a waiter of any kind has to look at the word.
    pub fn owner_died(&self, addr: u64) {
        let mut q = self.q.lock().unwrap();
        for k in [key(addr, false), key(addr, true)] {
            if let Some(v) = q.get_mut(&k) {
                wake_one(&v.pop_front().unwrap()); // queues are never empty
                if v.is_empty() {
                    q.remove(&k);
                }
            }
        }
    }

    /// FUTEX_[CMP_]REQUEUE: wake `n`, move up to `n2` remaining waiters to `addr2`.
    pub fn requeue(
        &self,
        addr: u64,
        cmp: Option<(&AtomicU32, u32)>,
        n: u32,
        addr2: u64,
        n2: u32,
    ) -> Result<u32, i32> {
        let mut q = self.q.lock().unwrap();
        if let Some((word, c)) = cmp
            && word.load(Ordering::SeqCst) != c
        {
            return Err(EAGAIN);
        }
        if q.get(&addr).is_some_and(|v| v[0].pi) {
            return Err(EINVAL);
        }
        let Some(mut v) = q.remove(&addr) else {
            return Ok(0);
        };
        let mut done = 0;
        while done < n {
            let Some(w) = v.pop_front() else { break };
            wake_one(&w);
            done += 1;
        }
        let moved: Vec<_> = (0..n2).map_while(|_| v.pop_front()).collect();
        done += moved.len() as u32;
        for w in &moved {
            w.key.store(addr2, Ordering::Relaxed);
        }
        if !moved.is_empty() {
            q.entry(addr2).or_default().extend(moved);
        }
        if !v.is_empty() {
            q.entry(addr).or_default().extend(v); // `addr2` may be `addr`
        }
        Ok(done)
    }

    /// FUTEX_WAKE_OP: atomically `*word2 = op(*word2, oparg)`, wake `n` on `addr`
    /// and, if `cmp(old, cmparg)` holds, `n2` on `addr2` (glibc <= 2.24 condvars). How many
    /// of `addr`, and of `addr2` if it came to that.
    pub fn wake_op(
        &self,
        addr: u64,
        n: u32,
        addr2: u64,
        word2: &AtomicU32,
        n2: u32,
        val3: u32,
    ) -> Result<(u32, Option<u32>), i32> {
        let (op, cmp) = ((val3 >> 28) & 7, (val3 >> 24) & 0xf);
        let mut oparg = (((val3 << 8) as i32) >> 20) as u32; // bits 12..24, signed
        let cmparg = ((val3 << 20) as i32) >> 20; // bits 0..12, signed
        if val3 & (8 << 28) != 0 {
            oparg = 1 << (oparg & 31); // FUTEX_OP_OPARG_SHIFT
        }
        if op > 4 || cmp > 5 {
            return Err(ENOSYS);
        }
        let mut q = self.q.lock().unwrap();
        let old = word2
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |o| {
                Some(match op {
                    0 => oparg,
                    1 => o.wrapping_add(oparg),
                    2 => o | oparg,
                    3 => o & !oparg,
                    _ => o ^ oparg,
                })
            })
            .unwrap() as i32;
        let woke = wake_locked(&mut q, addr, n, !0)?;
        let hit = match cmp {
            0 => old == cmparg,
            1 => old != cmparg,
            2 => old < cmparg,
            3 => old <= cmparg,
            4 => old > cmparg,
            _ => old >= cmparg,
        };
        let more = hit
            .then(|| wake_locked(&mut q, addr2, n2, !0))
            .transpose()?;
        Ok((woke, more))
    }

    /// FUTEX_LOCK_PI / TRYLOCK_PI (`try_only`): take the lock word for the calling
    /// thread (keeping FUTEX_OWNER_DIED, which glibc turns into EOWNERDEAD) or sleep
    /// with FUTEX_WAITERS set until `unlock_pi` hands it over. `owner_alive` gives ESRCH
    /// for an owner tid that does not exist, as Linux does; an owner that dies while we
    /// wait for it (shared futexes) leaves the lock to us, with FUTEX_OWNER_DIED.
    /// No priority inheritance: Windows thread priorities are left alone.
    /// shortcut: a signal does not interrupt the wait (Linux restarts LOCK_PI after the
    /// handler anyway); it is delivered once the lock is taken. `aborted` ends it (exec).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_pi(
        &self,
        addr: u64,
        word: &AtomicU32,
        deadline: Option<Instant>,
        try_only: bool,
        owner_alive: &dyn Fn(u32) -> bool,
        aborted: &dyn Fn() -> bool,
        cross: Option<Cross>,
    ) -> Result<(), i32> {
        let me = crate::current_tid();
        loop {
            let w = {
                let mut q = self.q.lock().unwrap();
                loop {
                    let v = word.load(Ordering::SeqCst);
                    let owner = v & FUTEX_TID_MASK;
                    if owner == me {
                        return Err(EDEADLK);
                    }
                    if q.get(&addr).is_some_and(|v| !v[0].pi) {
                        return Err(EINVAL);
                    }
                    if owner == 0 {
                        let queued = q.get(&addr).is_some_and(|v| !v.is_empty());
                        let new =
                            me | (v & FUTEX_OWNER_DIED) | if queued { FUTEX_WAITERS } else { 0 };
                        if word
                            .compare_exchange(v, new, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            return Ok(());
                        }
                        continue;
                    }
                    if !owner_alive(owner) {
                        return Err(ESRCH);
                    }
                    if try_only {
                        return Err(EAGAIN);
                    }
                    if v & FUTEX_WAITERS != 0
                        || word
                            .compare_exchange(
                                v,
                                v | FUTEX_WAITERS,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .is_ok()
                    {
                        break;
                    }
                }
                enqueue(&mut q, addr, !0, true)
            };
            // An owner in another process unlocks, or dies, without seeing our queue.
            let gone = |v: u32| v & FUTEX_TID_MASK != 0 && !owner_alive(v & FUTEX_TID_MASK);
            let free = || {
                let v = word.load(Ordering::SeqCst);
                v & FUTEX_TID_MASK == 0 || gone(v)
            };
            self.sleep(&w, deadline, aborted, cross, &free)?;
            let v = word.load(Ordering::SeqCst);
            if v & FUTEX_TID_MASK == me {
                return Ok(()); // handed over by unlock_pi
            }
            let mine = me | FUTEX_OWNER_DIED | FUTEX_WAITERS;
            if gone(v)
                && word
                    .compare_exchange(v, mine, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Ok(());
            }
        }
    }

    /// FUTEX_UNLOCK_PI: EPERM unless the caller owns the word; hands the lock to the
    /// first queued waiter (word = its tid | FUTEX_WAITERS, as Linux) or clears it.
    pub fn unlock_pi(&self, addr: u64, word: &AtomicU32) -> Result<(), i32> {
        let mut q = self.q.lock().unwrap();
        if word.load(Ordering::SeqCst) & FUTEX_TID_MASK != crate::current_tid() {
            return Err(EPERM);
        }
        if q.get(&addr).is_some_and(|v| !v[0].pi) {
            return Err(EINVAL);
        }
        let next = q.get_mut(&addr).and_then(|v| v.pop_front());
        if q.get(&addr).is_some_and(|v| v.is_empty()) {
            q.remove(&addr);
        }
        match next {
            Some(w) => {
                word.store(w.tid | FUTEX_WAITERS, Ordering::SeqCst);
                wake_one(&w);
            }
            None => word.store(0, Ordering::SeqCst),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_wake_timeout() {
        let f = Arc::new(Futexes::default());
        let word = Arc::new(AtomicU32::new(0));
        assert_eq!(f.wait(1, &word, 5, None, !0, &|| false, None), Err(EAGAIN));
        let dl = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            f.wait(1, &word, 0, Some(dl), !0, &|| false, None),
            Err(ETIMEDOUT)
        );
        let (f2, w2) = (f.clone(), word.clone());
        let t = std::thread::spawn(move || f2.wait(1, &w2, 0, None, !0, &|| false, None));
        while f.wake(1, 1, !0) == Ok(0) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(t.join().unwrap(), Ok(()));
        assert_eq!(f.wake(1, 1, !0), Ok(0));
    }

    /// B-G8: a requeued waiter that times out leaves no corpse in the new queue.
    #[test]
    fn requeue_then_timeout() {
        let f = Arc::new(Futexes::default());
        let word = Arc::new(AtomicU32::new(0));
        let (f2, w2) = (f.clone(), word.clone());
        let t = std::thread::spawn(move || {
            let dl = Instant::now() + Duration::from_millis(150);
            f2.wait(1, &w2, 0, Some(dl), !0, &|| false, None)
        });
        while f.requeue(1, None, 0, 2, 1).unwrap() == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(t.join().unwrap(), Err(ETIMEDOUT));
        assert_eq!(
            f.wake(2, 1, !0),
            Ok(0),
            "stale waiter left in the requeued queue"
        );
    }

    #[test]
    fn wake_op_encoding() {
        let f = Futexes::default();
        let w2 = AtomicU32::new(5);
        // FUTEX_OP(SET, 1, CMP_GT, 4): *w2 = 1, wake addr2 if old > 4
        let op = (1 << 12) | (4 << 24) | 4;
        assert_eq!(f.wake_op(1, 1, 2, &w2, 1, op), Ok((0, Some(0))));
        assert_eq!(w2.load(Ordering::SeqCst), 1);
        // ADD with OPARG_SHIFT: += 1 << 3
        let op = (8 << 28) | (1 << 28) | (3 << 12);
        f.wake_op(1, 1, 2, &w2, 1, op).unwrap();
        assert_eq!(w2.load(Ordering::SeqCst), 9);
        assert_eq!(f.wake_op(1, 1, 2, &w2, 1, 6 << 28), Err(ENOSYS));
    }
}
