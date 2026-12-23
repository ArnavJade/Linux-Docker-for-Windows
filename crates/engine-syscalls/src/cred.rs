//! Credentials are per thread on Linux: raw setresuid, setgroups, capset and the like change
//! only the caller (the C library sends every thread through them). Nearly always all threads
//! have the same, so there is one `Cred`, and only a thread that differs has its own.
use crate::{Cred, current_tid};
use std::collections::HashMap;
use std::convert::Infallible;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};

struct State {
    all: Cred,
    /// By tid: the threads that differ from `all`.
    own: HashMap<u32, Cred>,
    /// How many threads there are.
    live: usize,
}

impl State {
    /// Back to one `Cred` when nobody differs, or all differ in the same way.
    fn tidy(&mut self) {
        if self.own.len() >= self.live {
            let mut v = self.own.values();
            if let Some(first) = v.next()
                && v.all(|c| c == first)
            {
                self.all = first.clone();
            }
        }
        self.own.retain(|_, c| *c != self.all);
    }
}

pub struct Creds {
    /// The main thread, whose credentials are the process's (/proc, kill).
    leader: AtomicU32,
    s: Mutex<State>,
}

impl Default for Creds {
    fn default() -> Creds {
        Creds {
            leader: AtomicU32::new(0),
            s: Mutex::new(State {
                all: Cred::default(),
                own: HashMap::new(),
                live: 1,
            }),
        }
    }
}

pub struct Guard<'a> {
    s: MutexGuard<'a, State>,
    tid: u32,
    wrote: bool,
}

impl Creds {
    fn tid(&self) -> u32 {
        match current_tid() {
            0 => self.leader.load(Relaxed), // a thread of the engine
            t => t,
        }
    }

    /// The calling thread's credentials (the shape of `Mutex::lock`).
    pub fn lock(&self) -> Result<Guard<'_>, Infallible> {
        Ok(Guard {
            s: self.s.lock().unwrap(),
            tid: self.tid(),
            wrote: false,
        })
    }

    pub fn leader(&self) -> Cred {
        let s = self.s.lock().unwrap();
        let t = self.leader.load(Relaxed);
        s.own.get(&t).unwrap_or(&s.all).clone()
    }

    pub fn set_leader(&self, tid: u32) {
        self.leader.store(tid, Relaxed);
    }

    /// The calling thread makes the thread `tid`, which starts with its credentials.
    pub fn born(&self, tid: u32) {
        let by = self.tid();
        let mut s = self.s.lock().unwrap();
        if let Some(c) = s.own.get(&by).cloned() {
            s.own.insert(tid, c);
        }
        s.live += 1;
    }

    /// The thread `tid` ended.
    pub fn gone(&self, tid: u32) {
        let mut s = self.s.lock().unwrap();
        s.own.remove(&tid);
        s.live = s.live.saturating_sub(1).max(1);
        if !s.own.is_empty() {
            s.tidy();
        }
    }

    /// execve: the calling thread is the only one left, and its credentials the process's.
    pub fn exec(&self) {
        let by = self.tid();
        let mut s = self.s.lock().unwrap();
        if let Some(c) = s.own.remove(&by) {
            s.all = c;
        }
        s.own.clear();
        s.live = 1;
    }
}

impl Deref for Guard<'_> {
    type Target = Cred;
    fn deref(&self) -> &Cred {
        self.s.own.get(&self.tid).unwrap_or(&self.s.all)
    }
}

impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut Cred {
        self.wrote = true;
        let s = &mut *self.s;
        if s.live == 1 && s.own.is_empty() {
            return &mut s.all;
        }
        s.own.entry(self.tid).or_insert_with(|| s.all.clone())
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.wrote && !self.s.own.is_empty() {
            self.s.tidy();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_differs_until_all_agree() {
        let c = Creds::default();
        c.set_leader(1);
        c.born(5);
        c.born(9);
        // this thread (of the engine, so the leader) changes alone
        c.lock().unwrap().uid = [7; 3];
        assert_eq!(c.s.lock().unwrap().own.len(), 1);
        assert_eq!(c.leader().uid, [7; 3]);
        let other = |tid| {
            c.set_leader(tid);
            let v = c.lock().unwrap().uid;
            c.set_leader(1);
            v
        };
        assert_eq!(other(5), [0; 3]);
        for t in [5, 9] {
            c.set_leader(t);
            c.lock().unwrap().uid = [7; 3];
        }
        c.set_leader(1);
        let s = c.s.lock().unwrap();
        assert!(s.own.is_empty() && s.all.uid == [7; 3]);
    }
}
