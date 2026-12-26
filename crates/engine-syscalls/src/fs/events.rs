//! poll/epoll readiness and eventfd. Readiness is computed on demand from the level-triggered
//! truth; `WaitSet` (waiter.rs) says when to look again. EPOLLET is emulated (`Epoll::collect`).
use crate::clock::read_ts;
use crate::guest::{read_val, write_val};
use crate::poll::wait_ready;
use crate::sigcalls::{restore_mask, swap_mask};
use crate::sys::ok;
use crate::vfs::{Dev, FileKind, OpenFile, Stdio, std_handle};
use crate::waiter::{Reg, SockPoll, WaitSet, Wake};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{O_CLOEXEC, O_RDWR};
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
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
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
            seen: edges_of(file),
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
                // Pipes and eventfds count their writes; for other files data that arrives
                // on top of unread data is no new edge. shortcut: until a program needs it.
                let now = edges_of(&f);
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
                && s.quiet()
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
                // an edge of any bit reports all that is ready (Linux polls the file then)
                if r & !std::mem::replace(&mut i.last, r) == 0 {
                    r = 0;
                }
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
                    if let Some(d) = s.redial() {
                        set.within(d);
                    } else if ev != 0 {
                        i.poll = SockPoll::start(s.base(), ev, &self.wake);
                        if i.poll.is_none() {
                            set.within(Duration::from_millis(5));
                        }
                    }
                } else {
                    arm(f, want, set);
                    // a reported bit that is still up: only another write is news
                    if ev & EPOLLET != 0 && ev & EPOLLIN != 0 && want & EPOLLIN == 0 {
                        match &f.kind {
                            FileKind::Pipe(h) => h.arm_writes(i.seen[0], set),
                            FileKind::EventFd(e) => e.arm_writes(i.seen[0], f, set),
                            // one that came since `seen` was read has woken nobody
                            FileKind::Unix(_) if edges_of(f)[0] != i.seen[0] => {
                                set.within(Duration::ZERO)
                            }
                            _ => {}
                        }
                    }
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

/// What makes a new edge for EPOLLET on the read (0) and write (1) side.
pub(crate) fn edges_of(f: &OpenFile) -> [u32; 2] {
    match &f.kind {
        FileKind::Pipe(h) => h.edges(),
        FileKind::EventFd(e) => [e.writes(), f.edges()[1]],
        FileKind::Uring(u) => [u.tail(), 0],
        FileKind::Unix(u) => [f.edges()[0].wrapping_add(u.arrivals()), f.edges()[1]],
        _ => f.edges(),
    }
}

/// What our own shutdown(SHUT_RD) adds to the readiness of a socket.
fn shut_bits(f: &OpenFile, events: u32) -> u32 {
    if f.rd_shut.load(SeqCst) {
        events & (EPOLLIN | EPOLLRDHUP)
    } else {
        0
    }
}

/// Can `from` reach the epoll instance `to`, or is it nested `left` instances deep?
fn nests(from: &OpenFile, to: &OpenFile, left: u32) -> bool {
    let FileKind::Epoll(e) = &from.kind else {
        return false;
    };
    if std::ptr::eq(from, to) || left == 0 {
        return true;
    }
    let inner: Vec<_> = (e.interest.lock().unwrap().values())
        .filter_map(|i| i.file.upgrade())
        .collect();
    inner.iter().any(|f| nests(f, to, left - 1))
}

/// epoll_ctl(epfd, op, fd, event). The order of the checks is Linux's.
/// sizeof(struct epoll_event) of this process.
pub fn event_size() -> u64 {
    if engine_cpu::a64::active() { 16 } else { 12 }
}

pub fn ctl(p: &Process, a: [u64; 6]) -> R<Flow> {
    const ADD: u64 = 1;
    const DEL: u64 = 2;
    const MOD: u64 = 3;
    const WAKEUP: u32 = 1 << 29;
    let (op, fd) = (a[1], a[2] as i32);
    // struct epoll_event is packed (u32 + u64) on x86-64 only
    let ev: [u32; 3] = if op == DEL {
        [0; 3]
    } else if engine_cpu::a64::active() {
        let [events, _, lo, hi]: [u32; 4] = read_val(&p.mem, a[3])?;
        [events, lo, hi]
    } else {
        read_val(&p.mem, a[3])?
    };
    let (ep, target) = (p.fd(a[0])?, p.fd(fd as u64)?);
    // files without a poll method (regular files, dirs, /dev/null|zero|full) cannot be
    // watched: EPERM, which libuv & co. use to pick a fallback. (/proc files stay allowed:
    // some, like mountinfo, are pollable. So does stdio redirected to a disk file: it is a
    // pipe for the guest, as Docker's.)
    if matches!(
        target.kind,
        FileKind::Host { .. }
            | FileKind::Empty { .. }
            | FileKind::Dir { .. }
            | FileKind::Dev(Dev::Null | Dev::Zero | Dev::Full)
    ) {
        return Err(EPERM);
    }
    let FileKind::Epoll(e) = &ep.kind else {
        return Err(EINVAL);
    };
    if Arc::ptr_eq(&ep, &target) {
        return Err(EINVAL);
    }
    let (events, data) = (ev[0], ev[1] as u64 | (ev[2] as u64) << 32);
    let nested = matches!(target.kind, FileKind::Epoll(_));
    let allowed = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | WAKEUP | EPOLLET | EPOLLEXCLUSIVE;
    if events & EPOLLEXCLUSIVE != 0
        && (op == MOD || op == ADD && (nested || events & !allowed != 0))
    {
        return Err(EINVAL);
    }
    // shortcut: Linux also counts the instances that `ep` is in
    if op == ADD && nested && nests(&target, &ep, 4) {
        return Err(ELOOP);
    }
    let have = (e.interest.lock().unwrap().get(&fd))
        .filter(|i| i.file.strong_count() > 0)
        .map(|i| i.events);
    match (op, have) {
        (ADD, Some(_)) => return Err(EEXIST),
        (ADD, None) => e.insert(fd, &target, events, data),
        (MOD | DEL, None) => return Err(ENOENT),
        (MOD, Some(old)) if old & EPOLLEXCLUSIVE != 0 => return Err(EINVAL),
        (MOD, Some(_)) => e.insert(fd, &target, events, data),
        (DEL, Some(_)) => _ = e.interest.lock().unwrap().remove(&fd),
        _ => return Err(EINVAL),
    }
    Ok(Flow::Ret(0))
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
    if let Some(set) = set.as_deref_mut() {
        for (f, _) in files.clone() {
            if matches!(f.kind, FileKind::Socket(_)) {
                set.on(&f.waiters); // connect(), shutdown()
            }
        }
    }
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
                    FileKind::EventFd(_)
                    | FileKind::TimerFd(_)
                    | FileKind::Netlink(_)
                    | FileKind::Uring(_) => set.on(&f.waiters),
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
    // For kinds that announce nothing (console, inotify).
    const LOOK: Duration = Duration::from_millis(10);
    let input = want & (EPOLLIN | EPOLLRDHUP) != 0;
    match &f.kind {
        FileKind::Socket(s) => s.arm(want, set),
        // a frame that arrives is something to read of the socket that takes them
        FileKind::Packet(k) => k.sock.arm(want & EPOLLIN, set),
        FileKind::Pipe(h) => h.arm(want, set),
        FileKind::Pty(t) => t.arm(want, f, set),
        // unread data is no news for one who waits for EPOLLRDHUP alone (after an edge)
        FileKind::Unix(u) => u.arm(want & EPOLLIN != 0, want & EPOLLOUT != 0, set),
        FileKind::TimerFd(t) if input => {
            if let Some(t) = t.next() {
                set.by(t);
            }
        }
        FileKind::PidFd(pf) if input => set.object(f.clone(), pf.h.0),
        FileKind::EventFd(e) => e.arm(want, f, set),
        FileKind::TimerFd(_)
        | FileKind::PidFd(_)
        | FileKind::Netlink(_)
        | FileKind::Uring(_)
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
        FileKind::Pipe(h) => h.poll(events),
        FileKind::Unix(u) => u.poll(events) | shut_bits(f, events),
        FileKind::Netlink(n) => {
            (if n.readable() { events & EPOLLIN } else { 0 }) | (events & EPOLLOUT)
        }
        FileKind::Socket(s) => s.poll_now(events),
        FileKind::Packet(k) => k.readiness(events),
        FileKind::Mq(m) => m.poll(events),
        FileKind::Pty(t) => t.poll(events),
        FileKind::Stdio(Stdio::In) if !f.is_tty() => pipe_in(std_handle(Stdio::In)),
        FileKind::EventFd(e) => e.poll() & events,
        FileKind::TimerFd(t) => {
            if t.ready() {
                events & EPOLLIN
            } else {
                0
            }
        }
        FileKind::Uring(u) if !u.readable() => events & EPOLLOUT,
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

/// epoll_create (213), epoll_create1 (291)
pub(crate) fn sys_epoll_create(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    if nr == 291 && a[0] as u32 & !O_CLOEXEC != 0 || nr == 213 && a[0] as i32 <= 0 {
        return Err(EINVAL);
    }
    let f = OpenFile::new(FileKind::Epoll(Default::default()), O_RDWR);
    ok(p.fds
        .lock()
        .unwrap()
        .insert(f, nr == 291 && a[0] as u32 & O_CLOEXEC != 0)?)
}

/// epoll_wait (232), epoll_pwait (281), epoll_pwait2 (441)
pub(crate) fn sys_epoll_wait(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let old = if nr == 232 {
        None
    } else {
        swap_mask(p, a[4], a[5])?
    };
    let r = (|| -> R<Flow> {
        let (evs, max) = (a[1], a[2] as i32);
        // the timeout and the count are checked before the fd, as Linux
        let timeout = if nr == 441 {
            if a[3] == 0 {
                None
            } else {
                Some(read_ts(p, a[3])?)
            }
        } else {
            (a[3] as i32 >= 0).then(|| Duration::from_millis(a[3] as i32 as u64))
        };
        if max <= 0 || max > i32::MAX / crate::events::event_size() as i32 {
            return Err(EINVAL);
        }
        let ep = p.fd(a[0])?;
        let FileKind::Epoll(e) = &ep.kind else {
            return Err(EINVAL);
        };
        let mut ready = Vec::new();
        wait_ready(p, timeout, |set| {
            ready = e.collect(max as usize, set);
            Ok(ready.len() as u64)
        })?;
        if !ready.is_empty() {
            e.wake.set(); // the other threads that wait in it look for themselves
        }
        for (i, (ev, data)) in ready.iter().enumerate() {
            let (lo, hi) = (*data as u32, (*data >> 32) as u32);
            let at = evs + i as u64 * crate::events::event_size();
            if engine_cpu::a64::active() {
                write_val(m, at, &[*ev, 0, lo, hi])?;
            } else {
                write_val(m, at, &[*ev, lo, hi])?;
            }
        }
        ok(ready.len())
    })();
    restore_mask(old, &r);
    r
}
