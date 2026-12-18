//! Process-private futexes: one global wait-queue table keyed by guest address.
//! The futex word is read under the table lock, so a waker that changes the word
//! and then calls wake() can never be missed.
use engine_abi::errno::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

struct Waiter {
    woken: Mutex<bool>,
    cv: Condvar,
    bitset: u32,
}

#[derive(Default)]
pub struct Futexes {
    q: Mutex<HashMap<u64, VecDeque<Arc<Waiter>>>>,
}

impl Futexes {
    /// FUTEX_WAIT[_BITSET]. `word` must point at the (checked, mapped) futex word.
    /// `interrupted` is polled every 20 ms; when true the wait ends with EINTR.
    /// `cross_process`: the word is in shared memory, where wakers in other processes
    /// cannot reach this queue; the word is polled (2 ms) and a change ends the wait
    /// like a (permitted) spurious wakeup.
    #[allow(clippy::too_many_arguments)]
    pub fn wait(
        &self,
        addr: u64,
        word: &AtomicU32,
        val: u32,
        deadline: Option<Instant>,
        bitset: u32,
        interrupted: &dyn Fn() -> bool,
        cross_process: bool,
    ) -> Result<(), i32> {
        if bitset == 0 {
            return Err(EINVAL);
        }
        let w = Arc::new(Waiter {
            woken: Mutex::new(false),
            cv: Condvar::new(),
            bitset,
        });
        {
            let mut q = self.q.lock().unwrap();
            if word.load(Ordering::SeqCst) != val {
                return Err(EAGAIN);
            }
            q.entry(addr).or_default().push_back(w.clone());
        }
        let slice = std::time::Duration::from_millis(if cross_process { 2 } else { 20 });
        let mut woken = w.woken.lock().unwrap();
        let mut why = ETIMEDOUT;
        while !*woken {
            let now = Instant::now();
            if deadline.is_some_and(|d| now >= d) {
                break;
            }
            if interrupted() {
                why = EINTR;
                break;
            }
            if cross_process && word.load(Ordering::SeqCst) != val {
                why = 0;
                break;
            }
            let nap = deadline.map_or(slice, |d| (d - now).min(slice));
            woken = w.cv.wait_timeout(woken, nap).unwrap().0;
        }
        if *woken {
            return Ok(());
        }
        drop(woken);
        // Timed out: dequeue ourselves unless a waker raced us.
        let mut q = self.q.lock().unwrap();
        if let Some(v) = q.get_mut(&addr)
            && let Some(i) = v.iter().position(|x| Arc::ptr_eq(x, &w))
        {
            v.remove(i);
            if v.is_empty() {
                q.remove(&addr);
            }
            return if why == 0 { Ok(()) } else { Err(why) };
        }
        Ok(())
    }

    /// FUTEX_WAKE[_BITSET]: wakes up to `n` waiters; returns how many.
    pub fn wake(&self, addr: u64, n: u32, bitset: u32) -> u32 {
        let mut q = self.q.lock().unwrap();
        let Some(v) = q.get_mut(&addr) else { return 0 };
        let mut woke = 0;
        let mut i = 0;
        while i < v.len() && woke < n {
            if v[i].bitset & bitset != 0 {
                let w = v.remove(i).unwrap();
                *w.woken.lock().unwrap() = true;
                w.cv.notify_one();
                woke += 1;
            } else {
                i += 1;
            }
        }
        if v.is_empty() {
            q.remove(&addr);
        }
        woke
    }

    /// FUTEX_[CMP_]REQUEUE: wake `n`, move up to `n2` remaining waiters to `addr2`.
    pub fn requeue(
        &self,
        addr: u64,
        word: &AtomicU32,
        cmp: Option<u32>,
        n: u32,
        addr2: u64,
        n2: u32,
    ) -> Result<u32, i32> {
        let mut q = self.q.lock().unwrap();
        if let Some(c) = cmp
            && word.load(Ordering::SeqCst) != c
        {
            return Err(EAGAIN);
        }
        let Some(mut v) = q.remove(&addr) else {
            return Ok(0);
        };
        let mut done = 0;
        while done < n {
            let Some(w) = v.pop_front() else { break };
            *w.woken.lock().unwrap() = true;
            w.cv.notify_one();
            done += 1;
        }
        let moved: Vec<_> = (0..n2).map_while(|_| v.pop_front()).collect();
        done += moved.len() as u32;
        if !moved.is_empty() {
            q.entry(addr2).or_default().extend(moved);
        }
        if !v.is_empty() {
            q.insert(addr, v);
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn wait_wake_timeout() {
        let f = Arc::new(Futexes::default());
        let word = Arc::new(AtomicU32::new(0));
        assert_eq!(f.wait(1, &word, 5, None, !0, &|| false, false), Err(EAGAIN));
        let dl = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            f.wait(1, &word, 0, Some(dl), !0, &|| false, false),
            Err(ETIMEDOUT)
        );
        let (f2, w2) = (f.clone(), word.clone());
        let t = std::thread::spawn(move || f2.wait(1, &w2, 0, None, !0, &|| false, false));
        while f.wake(1, 1, !0) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(t.join().unwrap(), Ok(()));
        assert_eq!(f.wake(1, 1, !0), 0);
    }
}
