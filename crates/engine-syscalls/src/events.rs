//! epoll and eventfd. Readiness is computed on demand (no host event plumbing yet),
//! so waiters poll with a short backoff. EPOLLET is emulated (see `Epoll::collect`).
//! shortcut: readiness is polled, not event-driven; upgrade when latency matters.
use crate::vfs::{FileKind, OpenFile, Stdio, std_handle};
use engine_abi::errno::*;
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, Weak};

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLERR: u32 = 0x8;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub struct Interest {
    pub file: Weak<OpenFile>,
    pub events: u32,
    pub data: u64,
    /// EPOLLET: bits reported and still ready since then.
    pub last: u32,
    /// EPOLLET: `file.eagain` when `last` was set.
    pub seen: u32,
}

#[derive(Default)]
pub struct Epoll {
    pub interest: Mutex<BTreeMap<i32, Interest>>,
    /// Next fd to scan from: the ready list rotates like Linux's, so with
    /// maxevents < ready count the high fds are not starved.
    pub cursor: std::sync::atomic::AtomicI32,
}

impl Epoll {
    /// Ready (events, data) pairs, at most `max`.
    pub fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut m = self.interest.lock().unwrap();
        m.retain(|_, i| i.file.strong_count() > 0);
        use std::sync::atomic::Ordering::Relaxed;
        let start = self.cursor.load(Relaxed);
        let keys: Vec<i32> = m
            .range(start..)
            .chain(m.range(..start))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            if out.len() >= max {
                break;
            }
            let i = m.get_mut(&k).unwrap();
            // a fired EPOLLONESHOT interest stays silent (even HUP/ERR) until MOD
            if i.events == EPOLLONESHOT {
                continue;
            }
            let Some(f) = i.file.upgrade() else { continue };
            let r = readiness(&f, i.events | EPOLLHUP);
            if i.events & EPOLLET != 0 {
                // Edge emulation: a bit fires when it newly became ready, or again
                // after the app hit EAGAIN on the file (Linux would see new data
                // arrive then). Level reporting made Go's netpoller spin forever.
                let now = f.eagain.load(std::sync::atomic::Ordering::Relaxed);
                if now != i.seen {
                    i.seen = now;
                    i.last = 0;
                }
                i.last &= r;
                let new = r & !i.last;
                if new == 0 {
                    continue;
                }
                i.last |= r;
            } else if r == 0 {
                continue;
            }
            out.push((r, i.data));
            self.cursor.store(k.wrapping_add(1), Relaxed);
            if i.events & EPOLLONESHOT != 0 {
                i.events = EPOLLONESHOT; // disarmed until EPOLL_CTL_MOD
            }
        }
        out
    }
}

pub struct EventFd {
    pub count: Mutex<u64>,
    pub cv: Condvar,
    pub semaphore: bool,
}

impl EventFd {
    pub fn read(&self, nonblock: bool) -> Result<u64, i32> {
        let mut c = self.count.lock().unwrap();
        while *c == 0 {
            if nonblock {
                return Err(EAGAIN);
            }
            // timed slices: a blocked reader must see signals (EINTR)
            c = self
                .cv
                .wait_timeout(c, std::time::Duration::from_millis(20))
                .unwrap()
                .0;
            if *c == 0 && crate::signal::interrupted() {
                return Err(EINTR);
            }
        }
        let v = if self.semaphore { 1 } else { *c };
        *c -= v;
        Ok(v)
    }
    pub fn write(&self, v: u64) -> Result<(), i32> {
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let mut c = self.count.lock().unwrap();
        if *c > u64::MAX - 1 - v {
            return Err(EAGAIN);
        }
        *c += v;
        self.cv.notify_all();
        Ok(())
    }
}

/// poll/epoll readiness of one open file for `events` (POLLIN 1, POLLOUT 4, HUP 0x10).
pub fn readiness(f: &OpenFile, events: u32) -> u32 {
    let pipe_in = |h| match crate::pipe::available(h) {
        Some(0) => 0,
        Some(_) => events & EPOLLIN,
        None => (events & EPOLLIN) | EPOLLHUP,
    };
    match &f.kind {
        FileKind::Pipe(h) if f.readable() => pipe_in(h.0),
        // shortcut: two readers blocked at once can read as "full" (quota 0), until A1 waiters.
        FileKind::Pipe(h) => match crate::pipe::write_quota(h.0) {
            Some(q) if q >= 4096 => events & EPOLLOUT,
            Some(_) => 0,
            None => (events & EPOLLOUT) | EPOLLERR,
        },
        FileKind::Unix(u) => u.poll(events),
        FileKind::Netlink(n) => {
            (if n.readable() { events & EPOLLIN } else { 0 }) | (events & EPOLLOUT)
        }
        FileKind::Socket(s) => s.poll_now(events),
        FileKind::Pty(t) => t.poll(events),
        FileKind::Stdio(Stdio::In) if !f.is_tty() => pipe_in(std_handle(Stdio::In)),
        FileKind::EventFd(e) => {
            let c = *e.count.lock().unwrap();
            (if c > 0 { events & EPOLLIN } else { 0 })
                | (if c < u64::MAX - 1 {
                    events & EPOLLOUT
                } else {
                    0
                })
        }
        FileKind::TimerFd(t) => {
            if t.ready() {
                events & EPOLLIN
            } else {
                0
            }
        }
        FileKind::PidFd(pf) => {
            if pf.exited() {
                events & EPOLLIN
            } else {
                0
            }
        }
        FileKind::SignalFd(m) => {
            if crate::signal::pending_in(m.load(std::sync::atomic::Ordering::Relaxed)) {
                events & EPOLLIN
            } else {
                0
            }
        }
        FileKind::Inotify(i) => {
            if i.ready() {
                events & EPOLLIN
            } else {
                0
            }
        }
        FileKind::Epoll(ep) => {
            if ep.collect(1).is_empty() {
                0
            } else {
                events & EPOLLIN
            }
        }
        _ => events & (EPOLLIN | EPOLLOUT),
    }
}
