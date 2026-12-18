//! epoll and eventfd. Readiness is computed on demand (no host event plumbing yet),
//! so waiters poll with a short backoff. shortcut: EPOLLET is treated as
//! level-triggered (spurious wakeups are legal; correct ET users then see EAGAIN);
//! upgrade to event-driven readiness when latency matters (S3-01 follow-up).
use crate::vfs::{FileKind, OpenFile, Stdio, std_handle};
use engine_abi::errno::*;
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, Weak};

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLONESHOT: u32 = 1 << 30;

/// (open file, requested events, user data)
pub type Interest = (Weak<OpenFile>, u32, u64);

#[derive(Default)]
pub struct Epoll {
    pub interest: Mutex<BTreeMap<i32, Interest>>,
}

impl Epoll {
    /// Ready (events, data) pairs, at most `max`.
    pub fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        let mut out = Vec::new();
        let mut m = self.interest.lock().unwrap();
        m.retain(|_, (w, ..)| w.strong_count() > 0);
        for (w, ev, data) in m.values_mut() {
            if out.len() >= max {
                break;
            }
            let Some(f) = w.upgrade() else { continue };
            let r = readiness(&f, *ev | EPOLLHUP);
            if r != 0 {
                out.push((r, *data));
                if *ev & EPOLLONESHOT != 0 {
                    *ev = 0; // disarmed until EPOLL_CTL_MOD
                }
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
            c = self.cv.wait(c).unwrap();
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
        FileKind::Unix(u) => u.poll(events),
        FileKind::Socket(s) => s.poll_now(events),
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
        FileKind::SignalFd(m) => {
            if crate::signal::pending_in(m.load(std::sync::atomic::Ordering::Relaxed)) {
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
