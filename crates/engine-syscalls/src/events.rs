//! poll/epoll readiness and eventfd. Readiness is computed on demand from the level-triggered
//! truth; `WaitSet` (waiter.rs) says when to look again. EPOLLET is emulated (`Epoll::collect`).
use crate::vfs::{FileKind, OpenFile, Stdio, std_handle};
use crate::waiter::{Reg, SockPoll, WaitSet, Waiters, Wake};
use engine_abi::errno::*;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLERR: u32 = 0x8;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub struct Interest {
    pub file: Weak<OpenFile>,
    pub events: u32,
    pub data: u64,
    /// EPOLLET: bits reported and still ready since then.
    last: u32,
    /// EPOLLET: `file.edges` when `last` was set.
    seen: [u32; 2],
    /// The pending request for a socket that was not ready.
    poll: Option<Box<SockPoll>>,
    /// The file tells the epoll instance about its changes.
    _reg: Reg,
}

pub struct Epoll {
    pub interest: Mutex<BTreeMap<i32, Interest>>,
    /// Next fd to scan from: the ready list rotates like Linux's, so with
    /// maxevents < ready count the high fds are not starved.
    cursor: std::sync::atomic::AtomicI32,
    /// Set when an interest may have become ready.
    pub wake: Arc<Wake>,
}

impl Default for Epoll {
    fn default() -> Epoll {
        Epoll {
            interest: Default::default(),
            cursor: Default::default(),
            wake: Wake::epoll(),
        }
    }
}

impl Epoll {
    /// EPOLL_CTL_ADD and MOD.
    pub fn insert(&self, fd: i32, file: &Arc<OpenFile>, events: u32, data: u64) {
        let i = Interest {
            file: Arc::downgrade(file),
            events,
            data,
            last: 0,
            seen: file.edges(),
            poll: None,
            _reg: file.waiters.add(&self.wake),
        };
        self.interest.lock().unwrap().insert(fd, i);
        self.wake.set(); // a thread that waits in it now must wait for this too
    }

    /// Ready (events, data) pairs, at most `max`. With `set`: also what to wait for, valid
    /// if nothing is ready.
    pub fn collect(&self, max: usize, mut set: Option<&mut WaitSet>) -> Vec<(u32, u64)> {
        // Dropped after the lock: the last reference to a file may go here.
        let mut files: Vec<(i32, Arc<OpenFile>, u32)> = Vec::new();
        let mut out = Vec::new();
        let mut m = self.interest.lock().unwrap();
        if let Some(set) = set.as_deref_mut() {
            set.epoll(&self.wake);
            self.wake.reset();
        }
        m.retain(|_, i| i.file.strong_count() > 0);
        let start = self.cursor.load(SeqCst);
        let mut look = |k: &i32, i: &mut Interest| {
            let Some(f) = i.file.upgrade() else { return };
            // a fired EPOLLONESHOT interest stays silent (even HUP/ERR) until MOD
            if i.events == EPOLLONESHOT {
                return;
            }
            let ev = i.events | EPOLLHUP;
            if ev & EPOLLET != 0 {
                // Edge emulation: a bit fires when it newly became ready, or again after
                // the app read from the file or its write found it full (Linux would see
                // new data or space arrive then). Level reporting made Go's netpoller
                // spin forever.
                // shortcut: data that arrives on top of unread data is no new edge, except
                // for eventfds; until a program needs it.
                let now = f.edges();
                if now[0] != i.seen[0] {
                    i.last &= EPOLLOUT;
                }
                if now[1] != i.seen[1] {
                    i.last &= !EPOLLOUT;
                }
                i.seen = now;
            }
            // The request for a socket still pends: nothing new, and no system call.
            if let (FileKind::Socket(s), Some(p)) = (&f.kind, &i.poll)
                && p.quiet(s.driver_events(ev & !i.last))
            {
                return;
            }
            i.poll = None;
            files.push((*k, f, ev));
        };
        for (k, i) in m.range_mut(start..) {
            look(k, i);
        }
        for (k, i) in m.range_mut(..start) {
            look(k, i);
        }
        let it = files.iter().map(|(_, f, ev)| (f, *ev));
        let ready = readiness_all(it, set.as_deref_mut());
        for ((k, f, ev), mut r) in files.iter().zip(ready) {
            if out.len() >= max {
                break;
            }
            let i = m.get_mut(k).unwrap();
            if ev & EPOLLET != 0 {
                i.last &= r;
                r &= !i.last;
                i.last |= r;
            }
            if r != 0 {
                out.push((r, i.data));
                self.cursor.store(k.wrapping_add(1), SeqCst);
                if i.events & EPOLLONESHOT != 0 {
                    i.events = EPOLLONESHOT; // disarmed until EPOLL_CTL_MOD
                }
            } else if let Some(set) = set.as_deref_mut() {
                let want = ev & !i.last;
                if let FileKind::Socket(s) = &f.kind {
                    let ev = s.driver_events(want);
                    if ev != 0 {
                        i.poll = SockPoll::start(s.base(), ev, &self.wake);
                        if i.poll.is_none() {
                            set.within(Duration::from_millis(5));
                        }
                    }
                } else {
                    arm(f, want, set);
                }
            }
        }
        if let Some(set) = set
            && out.is_empty()
        {
            // Starting a request resets the event: look for those that ended before that.
            let ended = |i: &Interest| i.poll.as_ref().is_some_and(|p| p.ended());
            if m.values().any(ended) {
                set.within(Duration::ZERO);
            }
        }
        out
    }
}

pub struct EventFd {
    pub count: Mutex<u64>,
    pub semaphore: bool,
}

impl EventFd {
    /// `w`: the waiters of the open file.
    pub fn read(&self, nonblock: bool, w: &Arc<Waiters>) -> Result<u64, i32> {
        let _reg = w.join();
        loop {
            let mut c = self.count.lock().unwrap();
            if *c > 0 {
                let v = if self.semaphore { 1 } else { *c };
                *c -= v;
                return Ok(v);
            }
            drop(c);
            if nonblock {
                return Err(EAGAIN);
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            crate::waiter::sleep(&[], None);
        }
    }
    /// The caller notifies the waiters of the open file.
    pub fn write(&self, v: u64) -> Result<(), i32> {
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let mut c = self.count.lock().unwrap();
        if *c > u64::MAX - 1 - v {
            return Err(EAGAIN);
        }
        *c += v;
        Ok(())
    }
}

/// Readiness of many files (all sockets in one system call). With `set`, first registers
/// with those that announce their changes, so that none is missed after this look.
pub fn readiness_all<'a>(
    files: impl Iterator<Item = (&'a Arc<OpenFile>, u32)> + Clone,
    mut set: Option<&mut WaitSet>,
) -> Vec<u32> {
    let socks: Vec<_> = files
        .clone()
        .filter_map(|(f, ev)| match &f.kind {
            FileKind::Socket(s) => Some((s, ev)),
            _ => None,
        })
        .collect();
    let mut polled = crate::net::poll_many(&socks).into_iter();
    files
        .map(|(f, ev)| {
            if matches!(f.kind, FileKind::Socket(_)) {
                return polled.next().unwrap_or(0);
            }
            if let Some(set) = set.as_deref_mut() {
                match &f.kind {
                    FileKind::Epoll(ep) => {
                        // its own interests: what to wait for comes with the look at them
                        return if ep.collect(1, Some(set)).is_empty() {
                            0
                        } else {
                            ev & EPOLLIN
                        };
                    }
                    FileKind::EventFd(_) | FileKind::TimerFd(_) | FileKind::Netlink(_) => {
                        set.on(&f.waiters)
                    }
                    FileKind::Unix(u) => {
                        set.on(&f.waiters);
                        u.watch(set);
                    }
                    FileKind::Mq(m) => m.watch(f, set),
                    _ => {}
                }
            }
            readiness(f, ev)
        })
        .collect()
}

/// Adds the kernel objects to `set` that tell when one of `want` comes up in `f`, which is
/// not ready now. Files that notify their waiters are registered already.
pub fn arm(f: &Arc<OpenFile>, want: u32, set: &mut WaitSet) {
    // For kinds that announce nothing (console, inotify, full pipes, ptys).
    const LOOK: Duration = Duration::from_millis(10);
    let input = want & (EPOLLIN | EPOLLRDHUP) != 0;
    match &f.kind {
        FileKind::Socket(s) => s.arm(want, set),
        FileKind::Pipe(h) if f.readable() => {
            if input {
                set.pipe(h.0);
            }
        }
        FileKind::Pipe(_) if want & EPOLLOUT != 0 => set.within(LOOK),
        // only EPOLLERR (reader gone) can come
        FileKind::Pipe(_) => set.within(Duration::from_millis(200)),
        FileKind::Unix(u) if input => u.arm(set),
        FileKind::TimerFd(t) if input => {
            if let Some(t) = t.next() {
                set.by(t);
            }
        }
        FileKind::PidFd(pf) if input => set.object(f, pf.h.0),
        FileKind::Unix(_)
        | FileKind::TimerFd(_)
        | FileKind::PidFd(_)
        | FileKind::EventFd(_)
        | FileKind::Netlink(_)
        | FileKind::Epoll(_)
        | FileKind::Mq(_)
        | FileKind::SignalFd(_) => {} // signals wake every thread they may concern
        _ => set.within(LOOK),
    }
}

/// Blocks until `f` may be ready for `events`, a signal comes or `deadline` passes.
pub fn block_on(f: &Arc<OpenFile>, events: u32, deadline: Option<std::time::Instant>) {
    let mut set = WaitSet::default();
    if readiness_all([(f, events)].into_iter(), Some(&mut set))[0] == 0
        && !crate::signal::interrupted()
    {
        arm(f, events, &mut set);
        set.wait(deadline);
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
        // shortcut: two readers blocked at once can read as "full" (quota 0): looked at again
        // every 10 ms.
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
        FileKind::Mq(m) => m.poll(events),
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
            if ep.collect(1, None).is_empty() {
                0
            } else {
                events & EPOLLIN
            }
        }
        _ => events & (EPOLLIN | EPOLLOUT),
    }
}
