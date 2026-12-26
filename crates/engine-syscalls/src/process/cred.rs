//! Credentials are per thread on Linux: raw setresuid, setgroups, capset and the like change
//! only the caller (the C library sends every thread through them). Nearly always all threads
//! have the same, so there is one `Cred`, and only a thread that differs has its own.
use crate::guest::{read_val, write_val};
use crate::sys::ok;
use crate::{CAP_SETPCAP, Cred, Flow, Process, R, current_tid};
use engine_abi::errno::*;
use std::collections::HashMap;
use std::convert::Infallible;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};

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
    /// Those of a process of one thread.
    pub(crate) fn new(all: Cred, leader: u32) -> Creds {
        let c = Creds::default();
        c.set_leader(leader);
        c.s.lock().unwrap().all = all;
        c
    }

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
        self.of(self.leader.load(Relaxed))
    }

    /// The credentials of thread `tid`.
    pub fn of(&self, tid: u32) -> Cred {
        let s = self.s.lock().unwrap();
        s.own.get(&tid).unwrap_or(&s.all).clone()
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

/// setuid (105), setgid (106)
pub(crate) fn sys_setuid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    // setuid/setgid: privileged sets all three, otherwise only the effective id
    let mut c = p.cred.lock().unwrap();
    let v = a[0] as u32;
    if v == u32::MAX {
        return Err(EINVAL);
    }
    let new = if c.may_set(nr == 106) {
        [v; 3]
    } else {
        [u32::MAX, v, u32::MAX]
    };
    c.set(nr == 106, new)?;
    drop(c);
    crate::proctab::update(p);
    ok(0)
}

/// setreuid (113), setregid (114)
pub(crate) fn sys_setreuid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    // setreuid/setregid: saved id follows the new effective id when real changes
    let mut c = p.cred.lock().unwrap();
    c.set_re(nr == 114, a[0] as u32, a[1] as u32)?;
    drop(c);
    crate::proctab::update(p);
    ok(0)
}

/// setresuid (117), setresgid (119)
pub(crate) fn sys_setresuid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let new = [a[0] as u32, a[1] as u32, a[2] as u32];
    p.cred.lock().unwrap().set(nr == 119, new)?;
    crate::proctab::update(p);
    ok(0)
}

/// getresuid (118), getresgid (120)
pub(crate) fn sys_getresuid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let c = p.cred.lock().unwrap();
    let ids = if nr == 118 { c.uid } else { c.gid };
    for (&at, v) in a[..3].iter().zip(ids) {
        write_val(m, at, &v)?;
    }
    ok(0)
}

/// setfsuid (122), setfsgid (123)
pub(crate) fn sys_setfsuid(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let old = p.cred.lock().unwrap().set_fs(nr == 123, a[0] as u32);
    if old != a[0] as u32 {
        crate::proctab::creds(p);
    }
    ok(old)
}

pub(crate) fn sys_setgroups(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let mut c = p.cred.lock().unwrap();
    if !c.may_set(true) {
        return Err(EPERM);
    }
    if a[0] > 65536 {
        return Err(EINVAL);
    }
    c.groups = (0..a[0])
        .map(|i| read_val::<u32>(m, a[1] + i * 4))
        .collect::<R<_>>()?;
    drop(c);
    crate::proctab::creds(p);
    ok(0)
}

pub(crate) fn sys_getgroups(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    if (a[0] as i32) < 0 {
        return Err(EINVAL);
    }
    let c = p.cred.lock().unwrap();
    let n = c.groups.len() as u64;
    if a[0] != 0 {
        if a[0] < n {
            return Err(EINVAL);
        }
        for (i, g) in c.groups.iter().enumerate() {
            write_val(m, a[1] + i as u64 * 4, g)?;
        }
    }
    ok(n)
}

/// capget (125), capset (126)
pub(crate) fn sys_capget(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // capget/capset(hdr {version, pid}, data[n] {eff, perm, inh}).
    let n = match read_val::<u32>(m, a[0])? {
        0x1998_0330 => 1,
        0x2007_1026 | 0x2008_0522 => 2,
        _ => {
            write_val(m, a[0], &0x2008_0522u32)?; // preferred version
            // libcap probes with data == NULL: success after the write-back.
            return if nr == 125 && a[1] == 0 {
                ok(0)
            } else {
                Err(EINVAL)
            };
        }
    };
    let pid = read_val::<i32>(m, a[0] + 4)?;
    if pid < 0 {
        return Err(EINVAL);
    }
    let me = pid == 0 || pid as u32 == p.pid;
    if !me && (nr == 126 || crate::proctab::get(pid as u32).is_none()) {
        return Err(if nr == 126 { EPERM } else { ESRCH });
    }
    if a[1] == 0 {
        return ok(0);
    }
    let mut c = p.cred.lock().unwrap();
    if nr == 125 {
        let k = match me {
            true => c.caps,
            false => crate::proctab::cred_of(pid as u32).ok_or(ESRCH)?.caps,
        };
        for i in 0..n {
            let w = |v: u64| (v >> (32 * i)) as u32;
            write_val(m, a[1] + 12 * i, &[w(k.eff), w(k.perm), w(k.inh)])?;
        }
        return ok(0);
    }
    let mut new = [0u64; 3];
    for i in 0..n {
        let d = read_val::<[u32; 3]>(m, a[1] + 12 * i)?;
        for (v, x) in new.iter_mut().zip(d) {
            *v |= (x as u64) << (32 * i);
        }
    }
    let [eff, perm, inh] = new;
    let k = &mut c.caps;
    let setpcap = k.eff & CAP_SETPCAP != 0;
    if perm & !k.perm != 0
        || eff & !perm != 0
        || (!setpcap && inh & !(k.inh | k.perm) != 0)
        || inh & !(k.inh | k.bnd) != 0
    {
        return Err(EPERM);
    }
    (k.eff, k.perm, k.inh) = (eff, perm, inh);
    k.amb &= perm & inh;
    drop(c);
    crate::proctab::creds(p);
    ok(0)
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
