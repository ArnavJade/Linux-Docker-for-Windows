//! Software pseudo-terminals: /dev/ptmx and /dev/pts/N (E1, rest of S3-03).
//!
//! One pty = a named pagefile section `Local\winlinux-pty-<host>-<n>` holding the
//! tty state the kernel keeps (termios, winsize, foreground group, session, the
//! canonical line being edited) and two byte rings: `inq` (master -> slave, already
//! cooked by the N_TTY line discipline) and `outq` (slave -> master, after OPOST).
//! Every process of the container that has either end open maps it; a named mutex
//! guards it. The line discipline runs in whichever process writes: master writes
//! do ICRNL/ISIG/ICANON/ECHO, slave writes do OPOST/ONLCR.
//! Liveness without refcounts (a killed process never decrements anything): each
//! open master description holds a handle to the named event `...-M`, each slave
//! one to `...-S`; "is any slave open" = does `OpenEventW(...-S)` succeed. The
//! kernel closes those handles when a process dies, so master reads see EIO once
//! the last slave holder is gone, even after a TerminateProcess.
//! Four named events (`Ev`) end the waits: who finds nothing to do resets his event under the
//! mutex and sleeps on it; who changes a ring sets the event of the end that waits for that.
//! Numbering starts at 1: /dev/pts/0 is the host console (D27) when there is one.
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use crate::waiter::{LOOK, WaitSet};
use crate::{Process, R};
use engine_abi::errno::*;
use engine_abi::{Termios, Winsize};
use engine_vfs::named::{
    CreateEventW, CreateFileMappingW, CreateMutexW, OpenEventW, OpenFileMappingW,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

/// Highest pty number (Linux default max is 4096; a container rarely needs many).
pub const MAX: u32 = 255;
const RING: usize = 16384;
const CANON: usize = 4096;

// termios bits (asm-generic)
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const INLCR: u32 = 0o100;
const ISTRIP: u32 = 0o40;
const OPOST: u32 = 0o1;
const ONLCR: u32 = 0o4;
const OCRNL: u32 = 0o10;
const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const TOSTOP: u32 = 0o400;
const IXON: u32 = 0o2000;
const IUTF8: u32 = 0o40000;
const IEXTEN: u32 = 0o100000;
// c_cc indexes
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VEOL2: usize = 16;

#[repr(C)]
struct Ring {
    /// Free-running write / read counters (len = head - tail).
    head: u32,
    tail: u32,
    data: [u8; RING],
    /// Per-slot bits: the last byte of a canonical line / an EOF (^D) marker.
    delim: [u8; RING / 8],
    eof: [u8; RING / 8],
}

impl Ring {
    fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail) as usize
    }
    fn room(&self) -> usize {
        RING - self.len()
    }
    fn bit(map: &[u8], i: usize) -> bool {
        map[i / 8] & (1 << (i % 8)) != 0
    }
    fn set(map: &mut [u8], i: usize, on: bool) {
        if on {
            map[i / 8] |= 1 << (i % 8);
        } else {
            map[i / 8] &= !(1 << (i % 8));
        }
    }
    fn push(&mut self, c: u8, delim: bool, eof: bool) {
        let i = self.head as usize % RING;
        self.data[i] = c;
        Ring::set(&mut self.delim, i, delim);
        Ring::set(&mut self.eof, i, eof);
        self.head = self.head.wrapping_add(1);
    }
    /// (byte, delim, eof) at the read end.
    fn front(&self) -> (u8, bool, bool) {
        let i = self.tail as usize % RING;
        (
            self.data[i],
            Ring::bit(&self.delim, i),
            Ring::bit(&self.eof, i),
        )
    }
    fn pop(&mut self) {
        self.tail = self.tail.wrapping_add(1);
    }
}

#[repr(C)]
struct Shared {
    termios: Termios,
    /// TIOCSLCKTRMIOS: what TCSETS* cannot change. All zero, as in a new section: nothing.
    lock_mask: Termios,
    ws: Winsize,
    /// TIOCSPTLCK: the slave cannot be opened while set.
    locked: u32,
    /// Foreground process group and session (controlling tty of `sid`); 0 = none.
    fg: u32,
    sid: u32,
    /// A slave was opened at least once (master reads EIO only after that).
    slave_seen: u32,
    /// TIOCPKT on the master, and what its next read reports (`TIOCPKT_*`).
    packet: u32,
    pktstatus: u32,
    /// Complete canonical lines (delim/eof slots) in `inq`.
    lines: u32,
    canon_len: u32,
    /// Windows pid of the host process relaying this pty (relay.rs); 0 = none.
    relay: u32,
    canon: [u8; CANON],
    inq: Ring,
    outq: Ring,
}

const SIZE: usize = size_of::<Shared>();

fn wide(s: String) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn name(host: &[u8], n: u32, what: &str) -> Vec<u16> {
    wide(format!(
        "Local\\winlinux-pty{what}-{}-{n}",
        String::from_utf8_lossy(host)
    ))
}

/// What a wait is for: output for the master, room in `inq` for it, input for the slave, room
/// in `outq` for it.
const EVS: usize = 4;

/// One open end (an open file description; shared by dup, re-opened by fork).
pub struct Pty {
    pub n: u32,
    pub master: bool,
    /// Opened as /dev/tty: the fd keeps that name and device number.
    pub ctty: bool,
    host: Vec<u8>,
    sh: *mut Shared,
    sec: HANDLE,
    mtx: HANDLE,
    /// Our `-M` / `-S` liveness token.
    token: HANDLE,
    ev: [HANDLE; EVS],
}

// SAFETY: the view and the handles are process-wide; all access to the view goes
// through the cross-process mutex.
unsafe impl Send for Pty {}
unsafe impl Sync for Pty {}

/// Is any description of that end (`M` or `S`) open in any process?
fn alive(host: &[u8], n: u32, end: &str) -> bool {
    let nm = name(host, n, end);
    // SAFETY: open + close of a named event; no other effect.
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, nm.as_ptr());
        if h.is_null() {
            return false;
        }
        CloseHandle(h);
        true
    }
}

/// Does pty `n` exist (either end open somewhere)?
pub fn exists(host: &[u8], n: u32) -> bool {
    let nm = name(host, n, "");
    // SAFETY: open + close of a named section.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_READ, 0, nm.as_ptr());
        if h.is_null() {
            return false;
        }
        CloseHandle(h);
        true
    }
}

/// Numbers of the existing ptys (for /dev/pts listings).
pub fn list(host: &[u8]) -> Vec<u32> {
    (1..=MAX).filter(|&n| exists(host, n)).collect()
}

/// Resizes the pty that host process `relay` relays (docker resize); false if it
/// has none (yet).
pub fn resize(host: &[u8], relay: u32, rows: u16, cols: u16) -> bool {
    for n in list(host) {
        if let Ok(t) = Pty::attach(host, n, true, false)
            && t.lock().relay == relay
        {
            t.resize(rows, cols);
            return true;
        }
    }
    false
}

/// The pty whose controlling session is `sid` (for /dev/tty).
pub fn ctty_of(host: &[u8], sid: u32) -> Option<u32> {
    list(host).into_iter().find(|&n| {
        let nm = name(host, n, "");
        // SAFETY: read-only view of a section that exists; `sid` is read as one
        // aligned word without the mutex (a racing TIOCSCTTY is fine either way).
        unsafe {
            let h = OpenFileMappingW(FILE_MAP_READ, 0, nm.as_ptr());
            if h.is_null() {
                return false;
            }
            let v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, SIZE);
            let hit = !v.Value.is_null()
                && std::ptr::read_volatile(&(*(v.Value as *const Shared)).sid) == sid;
            if !v.Value.is_null() {
                UnmapViewOfFile(v);
            }
            CloseHandle(h);
            hit
        }
    })
}

struct Guard<'a> {
    pty: &'a Pty,
    /// `marks` when the lock was taken.
    was: [u32; EVS],
}

/// A change of number `i` is what `ev[i]` announces.
fn marks(s: &Shared) -> [u32; EVS] {
    // a new line discipline can make bytes readable that are there already
    let input = s.inq.head ^ (s.termios.c_lflag & ICANON) << 30;
    [s.outq.head, s.inq.tail, input, s.outq.tail]
}

impl std::ops::Deref for Guard<'_> {
    type Target = Shared;
    fn deref(&self) -> &Shared {
        // SAFETY: the view lives as long as the Pty and the mutex is held.
        unsafe { &*self.pty.sh }
    }
}
impl std::ops::DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut Shared {
        // SAFETY: as in deref; exclusive while the mutex is held (no nesting).
        unsafe { &mut *self.pty.sh }
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let now = marks(self);
        // SAFETY: we own the mutex (acquired in `lock`); our own event handles.
        unsafe {
            ReleaseMutex(self.pty.mtx);
            for i in (0..EVS).filter(|&i| now[i] != self.was[i]) {
                SetEvent(self.pty.ev[i]);
            }
        }
    }
}

impl Pty {
    /// Opens /dev/ptmx: a new master with the lowest free number.
    pub fn create(host: &[u8]) -> R<Pty> {
        for n in 1..=MAX {
            let nm = name(host, n, "");
            // SAFETY: creates (or finds) a named pagefile section; closed again if taken.
            let sec = unsafe {
                let h = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    SIZE as u32,
                    nm.as_ptr(),
                );
                if h.is_null() {
                    return Err(ENOSPC);
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(h);
                    continue;
                }
                h
            };
            let t = Pty::from_section(host, n, true, sec, None)?;
            {
                let mut s = t.lock();
                s.termios = crate::tty::default_termios();
                s.locked = 1; // like Linux: until unlockpt (TIOCSPTLCK 0)
            }
            return Ok(t);
        }
        Err(ENOSPC)
    }

    /// Opens an existing pty end.
    /// A slave open checks the lock (EIO) when `check` is set.
    pub fn attach(host: &[u8], n: u32, master: bool, check: bool) -> R<Pty> {
        let nm = name(host, n, "");
        // SAFETY: plain open of a named section.
        let sec = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, nm.as_ptr()) };
        if sec.is_null() {
            return Err(if master { EIO } else { ENOENT });
        }
        let t = Pty::from_section(host, n, master, sec, None)?;
        if !master {
            let mut s = t.lock();
            if check && s.locked != 0 {
                return Err(EIO);
            }
            s.slave_seen = 1;
        }
        Ok(t)
    }

    /// What another process needs to have this end open from the moment it gets them. By name
    /// it would open it a little later, and may find that the last one here closed it.
    pub fn handles(&self) -> [u64; 2] {
        [self.sec as u64, self.token as u64]
    }

    /// `handles` of another process, copied to this one.
    pub fn from_handles(host: &[u8], n: u32, master: bool, h: [u64; 2]) -> R<Pty> {
        let [sec, token] = h.map(|h| h as HANDLE);
        if sec.is_null() || token.is_null() {
            for h in [sec, token] {
                if !h.is_null() {
                    // SAFETY: a handle given to us, closed once.
                    unsafe { CloseHandle(h) };
                }
            }
            return Err(EIO);
        }
        Pty::from_section(host, n, master, sec, Some(token))
    }

    fn from_section(
        host: &[u8],
        n: u32,
        master: bool,
        sec: HANDLE,
        token: Option<HANDLE>,
    ) -> R<Pty> {
        let (mn, tn) = (
            name(host, n, "-m"),
            name(host, n, if master { "-M" } else { "-S" }),
        );
        // SAFETY: maps the section for the Pty's lifetime; named mutex/event creates
        // open the existing objects when present. Failures close what was opened.
        unsafe {
            let v = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, SIZE);
            let mtx = CreateMutexW(std::ptr::null(), 0, mn.as_ptr());
            let token = token.unwrap_or_else(|| CreateEventW(std::ptr::null(), 1, 0, tn.as_ptr()));
            let ev = [0, 1, 2, 3].map(|i| {
                let en = name(host, n, &format!("-e{i}"));
                CreateEventW(std::ptr::null(), 1, 0, en.as_ptr())
            });
            let hs = [mtx, token, ev[0], ev[1], ev[2], ev[3]];
            if v.Value.is_null() || hs.iter().any(|h| h.is_null()) {
                if !v.Value.is_null() {
                    UnmapViewOfFile(v);
                }
                for h in hs.into_iter().chain([sec]) {
                    if !h.is_null() {
                        CloseHandle(h);
                    }
                }
                return Err(ENOMEM);
            }
            Ok(Pty {
                n,
                master,
                ctty: false,
                host: host.to_vec(),
                sh: v.Value as *mut Shared,
                sec,
                mtx,
                token,
                ev,
            })
        }
    }

    /// Makes this new master the terminal of the session that `sid` is about to lead,
    /// relayed by this host process.
    pub fn lead(&self, sid: u32) {
        let mut s = self.lock();
        s.locked = 0;
        (s.sid, s.fg) = (sid, sid);
        // docker resize knows the supervisor's pid, not that of the process it confines
        let outer = std::env::var(engine_vfs::sandbox::ENV_SUPERVISOR).ok();
        s.relay = outer
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(std::process::id);
    }

    /// Sets the window size; true if it changed.
    fn set_size(&self, ws: Winsize) -> bool {
        let mut s = self.lock();
        let key = |w: &Winsize| (w.ws_row, w.ws_col, w.ws_xpixel, w.ws_ypixel);
        let changed = key(&s.ws) != key(&ws);
        s.ws = ws;
        changed
    }

    /// Window size change seen by the relaying host process: SIGWINCH if it changed.
    pub fn resize(&self, ws_row: u16, ws_col: u16) {
        let ws = Winsize {
            ws_row,
            ws_col,
            ..Default::default()
        };
        if self.set_size(ws) {
            let fg = self.lock().fg;
            // `peek`: the caller may be outside the container (winlinux-dockerd)
            for i in crate::proctab::peek(&self.host) {
                if i.pgid == fg {
                    let _ = crate::sigbox::post(&self.host, std::process::id(), i.pid, 28, 0);
                }
            }
        }
    }

    fn lock(&self) -> Guard<'_> {
        // SAFETY: waits on our own mutex handle; WAIT_ABANDONED (an owner died) also
        // grants ownership, and the state is still consistent at byte granularity.
        unsafe { WaitForSingleObject(self.mtx, INFINITE) };
        // SAFETY: the view lives as long as the Pty and the mutex is held.
        let was = marks(unsafe { &*self.sh });
        Guard { pty: self, was }
    }

    fn peer_alive(&self) -> bool {
        alive(&self.host, self.n, if self.master { "-S" } else { "-M" })
    }

    /// Runs `step` under the lock until it returns Some; between tries it sleeps until this
    /// end can go on reading or writing (`wr`). `step` gets `last` = the deadline passed and
    /// must then answer.
    fn wait<T>(
        &self,
        wr: bool,
        nonblock: bool,
        deadline: Option<Instant>,
        mut step: impl FnMut(&mut Shared, bool) -> Option<R<T>>,
    ) -> R<T> {
        let ev = self.event(wr);
        loop {
            let last = deadline.is_some_and(|d| Instant::now() >= d);
            let death = crate::futex_shared::death_event();
            {
                let mut s = self.lock();
                if let Some(r) = step(&mut s, last) {
                    return r;
                }
                if nonblock {
                    return Err(EAGAIN);
                }
                // SAFETY: our own event handle.
                unsafe { ResetEvent(ev) };
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            let look = Instant::now() + LOOK;
            let hs = [ev, death.unwrap_or(ev)];
            let n = 1 + death.is_some() as usize;
            crate::waiter::sleep_or_look(&hs[..n], deadline, Some(look));
        }
    }

    fn event(&self, wr: bool) -> HANDLE {
        self.ev[2 * !self.master as usize + wr as usize]
    }

    /// Sleeps until the master may have output to read (relay.rs).
    pub fn idle(&self) {
        {
            let s = self.lock();
            if s.outq.len() > 0 {
                return;
            }
            // SAFETY: our own event handle.
            unsafe { ResetEvent(self.ev[0]) };
        }
        crate::waiter::sleep_or_look(&[self.ev[0]], None, Some(Instant::now() + LOOK));
    }

    pub fn read(&self, buf: &mut [u8], nonblock: bool) -> R<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.master {
            return self.wait(false, nonblock, None, |s, _| {
                if s.packet != 0 && s.pktstatus != 0 {
                    buf[0] = std::mem::take(&mut s.pktstatus) as u8;
                    return Some(Ok(1));
                }
                // packet mode: a zero byte before the data
                let skip = (s.packet != 0) as usize;
                let n = s.outq.len().min(buf.len() - skip);
                if n > 0 {
                    buf[0] = 0;
                    for b in &mut buf[skip..skip + n] {
                        *b = s.outq.front().0;
                        s.outq.pop();
                    }
                    return Some(Ok(skip + n));
                }
                // Linux: EIO once every slave is closed (after one was opened)
                (s.slave_seen != 0 && !self.peer_alive()).then_some(Err(EIO))
            });
        }
        self.background(SIGTTIN)?;
        let t = self.lock().termios;
        let (vmin, vtime) = (t.c_cc[VMIN] as usize, t.c_cc[VTIME] as u64);
        let limit =
            (t.c_lflag & ICANON == 0 && vtime > 0).then(|| Duration::from_millis(vtime * 100));
        let deadline = crate::signal::deadline(limit);
        self.wait(false, nonblock, deadline, |s, last| {
            let hung = s.inq.len() == 0 && !self.peer_alive();
            if s.termios.c_lflag & ICANON != 0 {
                if s.lines == 0 {
                    return hung.then_some(Ok(0));
                }
                let mut n = 0;
                while n < buf.len() {
                    let (c, delim, eof) = s.inq.front();
                    s.inq.pop();
                    if delim || eof {
                        s.lines -= 1;
                    }
                    if eof {
                        break; // ^D: the line so far (empty = end of file)
                    }
                    buf[n] = c;
                    n += 1;
                    if delim {
                        break;
                    }
                }
                return Some(Ok(n));
            }
            let want = vmin.clamp(1, buf.len());
            if s.inq.len() < want && !last && !hung && !(vmin == 0 && vtime == 0) {
                return None;
            }
            let mut n = 0;
            while n < buf.len() && s.inq.len() > 0 {
                let (c, delim, eof) = s.inq.front();
                s.inq.pop();
                if delim || eof {
                    s.lines -= 1;
                }
                if !eof {
                    buf[n] = c;
                    n += 1;
                }
            }
            Some(Ok(n))
        })
    }

    pub fn write(&self, buf: &[u8], nonblock: bool) -> R<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.master {
            if self.lock().termios.c_lflag & TOSTOP != 0 {
                self.background(SIGTTOU)?;
            }
            return self.wait(true, nonblock, None, |s, _| {
                if !self.peer_alive() {
                    return Some(Err(EIO)); // hung up
                }
                let t = s.termios;
                let mut n = 0;
                for &c in buf {
                    if s.outq.room() < 2 {
                        break;
                    }
                    opost(&t, c, &mut s.outq);
                    n += 1;
                }
                (n > 0).then_some(Ok(n))
            });
        }
        let mut sigs = Vec::new();
        let r = self.wait(true, nonblock, None, |s, _| {
            let mut n = 0;
            for &c in buf {
                if s.inq.room() < 2 {
                    break;
                }
                if let Some(sig) = input(s, c) {
                    sigs.push(sig);
                }
                n += 1;
            }
            (n > 0).then_some(Ok(n))
        });
        let fg = self.lock().fg;
        for sig in sigs {
            signal_pgrp(&self.host, fg, sig);
        }
        r
    }

    /// poll/epoll readiness (POLLIN 1, POLLOUT 4, POLLERR 8, POLLHUP 0x10).
    pub fn poll(&self, events: u32) -> u32 {
        self.state(&self.lock()) & (events | 0x10)
    }

    /// Job control of the controlling terminal (tty_check_change): a background group gets
    /// `sig` instead of reading (SIGTTIN), writing with TOSTOP or changing it (SIGTTOU).
    fn background(&self, sig: u32) -> R<()> {
        let Some(p) = crate::signal::bound() else {
            return Ok(());
        };
        let (pgid, sid) = crate::proctab::my_ids(p);
        let (tsid, fg) = {
            let s = self.lock();
            (s.sid, s.fg)
        };
        if self.master || tsid != sid || fg == 0 || fg == pgid {
            return Ok(());
        }
        if p.sig.lock().unwrap().actions[sig as usize].handler == 1
            || crate::signal::mask() & crate::signal::bit(sig) != 0
        {
            return if sig == SIGTTIN { Err(EIO) } else { Ok(()) };
        }
        if crate::proctab::pgrp_orphaned(p) {
            return Err(EIO);
        }
        for i in crate::proctab::list() {
            if i.pgid == pgid && i.pid != p.pid {
                let _ = crate::sigbox::post(&self.host, std::process::id(), i.pid, sig, 0);
            }
        }
        // ourselves at once, or the call would run again before the signal arrives
        p.raise(crate::signal::SigInfo::user(sig, p.pid));
        Err(EINTR)
    }

    /// Something for a master in packet mode to report.
    fn report(&self, s: &mut Shared, clear: u32, set: u32) {
        if !self.master && s.packet != 0 {
            s.pktstatus = s.pktstatus & !clear | set;
            // SAFETY: the master's read event, our own handle.
            unsafe { SetEvent(self.ev[0]) };
        }
    }

    /// Wake up when one of `want` comes up, which was not there a moment ago.
    pub fn arm(&self, want: u32, owner: &Arc<crate::vfs::OpenFile>, wait: &mut WaitSet) {
        let death = crate::futex_shared::death_event();
        let s = self.lock();
        if self.state(&s) & (want | 0x10) != 0 {
            return wait.within(Duration::ZERO);
        }
        for (wr, bit) in [(false, 1), (true, 4)] {
            if want & bit != 0 {
                // SAFETY: our own event handle.
                unsafe { ResetEvent(self.event(wr)) };
                wait.object(owner.clone(), self.event(wr));
            }
        }
        wait.within(LOOK);
        if let Some(d) = death {
            wait.deaths(d);
        }
    }

    fn state(&self, s: &Shared) -> u32 {
        let (rd, room) = if self.master {
            (s.outq.len() > 0, s.inq.room() >= 2)
        } else if s.termios.c_lflag & ICANON != 0 {
            (s.lines > 0, s.outq.room() >= 2)
        } else {
            (s.inq.len() > 0, s.outq.room() >= 2)
        };
        let hup = if self.master {
            s.slave_seen != 0 && !self.peer_alive()
        } else {
            !self.peer_alive()
        };
        // a hung-up slave reads end of file at once; a master has nothing to read
        let pri = self.master && s.packet != 0 && s.pktstatus != 0;
        (rd || pri || hup && !self.master) as u32
            | (pri as u32) << 1
            | (room as u32) << 2
            | (hup as u32) << 4
    }

    /// Bytes a read would return now (FIONREAD).
    pub fn readable(&self) -> usize {
        let s = self.lock();
        if self.master {
            s.outq.len()
        } else {
            s.inq.len()
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        // SAFETY: closing our token once (it is not used again).
        unsafe {
            CloseHandle(self.token);
            self.ev.iter().for_each(|&e| _ = SetEvent(e)); // the other end looks whether it is alone now
        }
        // Last master closed: hang up the slave side's session (SIGHUP + SIGCONT to
        // the session leader, SIGHUP to the foreground group), like tty_vhangup.
        // shortcut: a master killed without closing hangs up nobody (slave reads
        // still see EOF and writes EIO through the token check).
        if self.master && !alive(&self.host, self.n, "-M") {
            let (sid, fg) = {
                let s = self.lock();
                (s.sid, s.fg)
            };
            if sid != 0 {
                let _ = crate::sigbox::post(&self.host, std::process::id(), sid, 1, 0);
                let _ = crate::sigbox::post(&self.host, std::process::id(), sid, 18, 0);
            }
            if fg != sid {
                signal_pgrp(&self.host, fg, 1);
            }
        }
        // SAFETY: unmapping our view and closing our handles, once.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.sh as *mut _,
            });
            CloseHandle(self.mtx);
            CloseHandle(self.sec);
            self.ev.iter().for_each(|&e| _ = CloseHandle(e));
        }
    }
}

/// Sends `sig` to every process of group `pgrp` (tty-generated signals).
fn signal_pgrp(host: &[u8], pgrp: u32, sig: u32) {
    if pgrp == 0 {
        return;
    }
    for i in crate::proctab::list() {
        if i.pgid == pgrp {
            let _ = crate::sigbox::post(host, std::process::id(), i.pid, sig, 0);
        }
    }
}

/// OPOST output processing of one byte into `q` (caller checked room >= 2).
fn opost(t: &Termios, c: u8, q: &mut Ring) {
    if t.c_oflag & OPOST != 0 {
        if c == b'\n' && t.c_oflag & ONLCR != 0 {
            q.push(b'\r', false, false);
        } else if c == b'\r' && t.c_oflag & OCRNL != 0 {
            q.push(b'\n', false, false);
            return;
        }
    }
    q.push(c, false, false);
}

/// Echo of one input byte (ECHOCTL shows control characters as ^X).
fn echo(s: &mut Shared, c: u8) {
    let t = s.termios;
    if s.outq.room() < 3 {
        return; // shortcut: echo dropped when the master does not read
    }
    if t.c_lflag & ECHOCTL != 0 && (c < 32 && c != b'\n' && c != b'\t' || c == 127) {
        s.outq.push(b'^', false, false);
        s.outq.push(c ^ 0x40, false, false);
    } else {
        opost(&t, c, &mut s.outq);
    }
}

fn erase_echo(s: &mut Shared, k: usize) {
    for _ in 0..k {
        if s.outq.room() >= 3 {
            for b in *b"\x08 \x08" {
                s.outq.push(b, false, false);
            }
        }
    }
}

/// Pushes the canonical line into the slave's queue: delimiter on its last byte,
/// or an EOF marker for an empty line (^D at the start of a line).
fn push_line(s: &mut Shared) {
    let n = s.canon_len as usize;
    for i in 0..n {
        let last = i + 1 == n;
        let c = s.canon[i];
        s.inq.push(c, last, false);
    }
    if n == 0 {
        s.inq.push(0, false, true);
    }
    s.lines += 1;
    s.canon_len = 0;
}

/// N_TTY input processing of one byte written to the master. Returns a signal to
/// raise in the foreground group (sent after the lock is released).
fn input(s: &mut Shared, mut c: u8) -> Option<u32> {
    let t = s.termios;
    let (lf, cc) = (t.c_lflag, t.c_cc);
    if t.c_iflag & ISTRIP != 0 {
        c &= 0x7f;
    }
    if c == b'\r' {
        if t.c_iflag & IGNCR != 0 {
            return None;
        }
        if t.c_iflag & ICRNL != 0 {
            c = b'\n';
        }
    } else if c == b'\n' && t.c_iflag & INLCR != 0 {
        c = b'\r';
    }
    let is = |i: usize| cc[i] != 0 && c == cc[i];
    if lf & ISIG != 0 {
        let sig = if is(VINTR) {
            2
        } else if is(VQUIT) {
            3
        } else if is(VSUSP) {
            20
        } else {
            0
        };
        if sig != 0 {
            if lf & NOFLSH == 0 {
                s.inq.tail = s.inq.head;
                s.lines = 0;
                s.canon_len = 0;
            }
            if lf & ECHO != 0 {
                echo(s, c);
            }
            return Some(sig);
        }
    }
    if lf & ICANON == 0 {
        s.inq.push(c, false, false);
        if lf & ECHO != 0 {
            echo(s, c);
        }
        return None;
    }
    if is(VERASE) {
        if s.canon_len > 0 {
            // IUTF8: a whole character, not its last byte
            while t.c_iflag & IUTF8 != 0
                && s.canon_len > 1
                && s.canon[s.canon_len as usize - 1] & 0xc0 == 0x80
            {
                s.canon_len -= 1;
            }
            s.canon_len -= 1;
            if lf & ECHO != 0 && lf & ECHOE != 0 {
                erase_echo(s, 1);
            }
        }
        return None;
    }
    if is(VKILL) {
        let k = s.canon_len as usize;
        s.canon_len = 0;
        if lf & ECHO != 0 && lf & (ECHOK | ECHOKE) != 0 {
            erase_echo(s, k);
        }
        return None;
    }
    if is(VWERASE) && lf & IEXTEN != 0 {
        let old = s.canon_len as usize;
        let mut k = old;
        while k > 0 && s.canon[k - 1] == b' ' {
            k -= 1;
        }
        while k > 0 && s.canon[k - 1] != b' ' {
            k -= 1;
        }
        s.canon_len = k as u32;
        if lf & ECHO != 0 && lf & ECHOE != 0 {
            erase_echo(s, old - k);
        }
        return None;
    }
    if is(VEOF) {
        push_line(s);
        return None;
    }
    let nl = c == b'\n' || is(VEOL) || is(VEOL2);
    if (s.canon_len as usize) < CANON - 1 || nl {
        let i = (s.canon_len as usize).min(CANON - 1);
        s.canon[i] = c;
        s.canon_len = i as u32 + 1;
    }
    if lf & ECHO != 0 || nl && c == b'\n' && lf & ECHONL != 0 {
        echo(s, c);
    }
    if nl {
        push_line(s);
    }
    None
}

// ioctl numbers
const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540A;
const TCFLSH: u32 = 0x540B;
const TIOCEXCL: u32 = 0x540C;
const TIOCNXCL: u32 = 0x540D;
const TIOCSCTTY: u32 = 0x540E;
const TIOCGPGRP: u32 = 0x540F;
const TIOCSPGRP: u32 = 0x5410;
const TIOCOUTQ: u32 = 0x5411;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const FIONREAD: u32 = 0x541B;
const TIOCPKT: u32 = 0x5420;
const TIOCGPKT: u32 = 0x8004_5438;
const SIGTTIN: u32 = 21;
const SIGTTOU: u32 = 22;
const PKT_FLUSHREAD: u32 = 1;
const PKT_FLUSHWRITE: u32 = 2;
const PKT_STOP: u32 = 4;
const PKT_START: u32 = 8;
const PKT_NOSTOP: u32 = 16;
const PKT_DOSTOP: u32 = 32;
const TIOCNOTTY: u32 = 0x5422;
const TCSBRKP: u32 = 0x5425;
const TIOCGSID: u32 = 0x5429;
const TIOCGPTN: u32 = 0x8004_5430;
const TIOCSPTLCK: u32 = 0x4004_5431;
const TIOCGPTLCK: u32 = 0x8004_5439;
const TIOCGPTPEER: u32 = 0x5441;
const TIOCGLCKTRMIOS: u32 = 0x5456;
const TIOCSLCKTRMIOS: u32 = 0x5457;
const CAP_CHECKPOINT_RESTORE: u32 = 40;

/// What TCSETS* makes of `new` where `mask` keeps `old`: flags bit by bit, c_line and the
/// control characters whole.
fn locked(new: Termios, old: &Termios, mask: &Termios) -> Termios {
    let bits = |new: u32, old: u32, mask: u32| new & !mask | old & mask;
    let byte = |new: u8, old: u8, mask: u8| if mask != 0 { old } else { new };
    Termios {
        c_iflag: bits(new.c_iflag, old.c_iflag, mask.c_iflag),
        c_oflag: bits(new.c_oflag, old.c_oflag, mask.c_oflag),
        c_cflag: bits(new.c_cflag, old.c_cflag, mask.c_cflag),
        c_lflag: bits(new.c_lflag, old.c_lflag, mask.c_lflag),
        c_line: byte(new.c_line, old.c_line, mask.c_line),
        c_cc: std::array::from_fn(|i| byte(new.c_cc[i], old.c_cc[i], mask.c_cc[i])),
    }
}

/// Terminal ioctls on a pty end. None = not a tty ioctl (caller handles FIONBIO etc.).
pub fn ioctl(p: &Process, t: &Pty, req: u32, arg: u64) -> Option<R<u64>> {
    use crate::guest::{read_val, write_val};
    if matches!(req, 0x5421 | 0x5450 | 0x5451 | 0x5452) {
        return None; // FIONBIO FIONCLEX FIOCLEX FIOASYNC: generic fd ioctls
    }
    let m = &p.mem;
    let long = crate::tty::long_form(req);
    let req = long.unwrap_or(req);
    Some((|| -> R<u64> {
        if matches!(
            req,
            TCSETS | TCSETSW | TCSETSF | TCFLSH | TCXONC | TIOCSPGRP
        ) {
            t.background(SIGTTOU)?;
        }
        match req {
            TCGETS => write_val(m, arg, &t.lock().termios)?,
            crate::tty::TCGETA => {
                let now = t.lock().termios;
                crate::guest::write(m, arg, &crate::tty::short(&now))?
            }
            TCSETS | TCSETSW | TCSETSF => {
                let new: Termios = match long {
                    Some(_) => crate::tty::with_short(t.lock().termios, read_val(m, arg)?),
                    None => read_val(m, arg)?,
                };
                let mut s = t.lock();
                let new = locked(new, &s.termios, &s.lock_mask);
                if req == TCSETSF {
                    s.inq.tail = s.inq.head;
                    s.lines = 0;
                    t.report(&mut s, 0, PKT_FLUSHREAD);
                }
                // ^S / ^Q flow control, which a packet-mode master does for the slave
                let flow = |m: &Termios| m.c_iflag & IXON != 0 && m.c_cc[8..10] == [17, 19];
                if flow(&s.termios) != flow(&new) {
                    let set = if flow(&new) { PKT_DOSTOP } else { PKT_NOSTOP };
                    t.report(&mut s, PKT_DOSTOP | PKT_NOSTOP, set);
                }
                // back to canonical mode: what is queued makes one line
                if s.termios.c_lflag & ICANON == 0 && new.c_lflag & ICANON != 0 {
                    let (tail, len) = (s.inq.tail as usize, s.inq.len());
                    for k in 0..len {
                        let i = (tail + k) % RING;
                        Ring::set(&mut s.inq.delim, i, k + 1 == len);
                        Ring::set(&mut s.inq.eof, i, false);
                    }
                    s.lines = (len > 0) as u32;
                }
                // leaving canonical mode: the pending partial line becomes readable
                if s.termios.c_lflag & ICANON != 0 && new.c_lflag & ICANON == 0 {
                    for i in 0..s.canon_len as usize {
                        let c = s.canon[i];
                        s.inq.push(c, false, false);
                    }
                    s.canon_len = 0;
                }
                s.termios = new;
            }
            // the master's are the slave's, as with its termios
            TIOCGLCKTRMIOS => write_val(m, arg, &t.lock().lock_mask)?,
            TIOCSLCKTRMIOS => {
                let c = p.cred.lock().unwrap().clone();
                if !c.cap(crate::perm::CAP_SYS_ADMIN) && !c.cap(CAP_CHECKPOINT_RESTORE) {
                    return Err(EPERM);
                }
                let mask: Termios = read_val(m, arg)?;
                t.lock().lock_mask = mask;
            }
            TIOCGWINSZ => write_val(m, arg, &t.lock().ws)?,
            TIOCSWINSZ => {
                let ws: Winsize = read_val(m, arg)?;
                if t.set_size(ws) {
                    let fg = t.lock().fg;
                    signal_pgrp(&t.host, fg, 28); // SIGWINCH
                }
            }
            TIOCGPGRP => {
                let s = t.lock();
                // the slave answers only to its session (its controlling tty)
                if !t.master && s.sid != crate::proctab::my_ids(p).1 {
                    return Err(ENOTTY);
                }
                let fg = s.fg;
                drop(s);
                write_val(m, arg, &(fg as i32))?
            }
            TIOCSPGRP => {
                let g: i32 = read_val(m, arg)?;
                if g <= 0 {
                    return Err(EINVAL);
                }
                let mut s = t.lock();
                if !t.master && s.sid != crate::proctab::my_ids(p).1 {
                    return Err(ENOTTY);
                }
                s.fg = g as u32;
            }
            TIOCGSID => {
                let sid = t.lock().sid;
                if sid == 0 || !t.master && sid != crate::proctab::my_ids(p).1 {
                    return Err(ENOTTY);
                }
                write_val(m, arg, &(sid as i32))?
            }
            TIOCSCTTY => {
                let (pgid, sid) = crate::proctab::my_ids(p);
                if sid != p.pid {
                    return Err(EPERM); // only a session leader acquires a ctty
                }
                let mut s = t.lock();
                if s.sid != 0 && s.sid != sid && session_alive(s.sid) && arg != 1 {
                    return Err(EPERM);
                }
                s.sid = sid;
                s.fg = pgid;
            }
            TIOCNOTTY => {
                let (sid, mut s) = (crate::proctab::my_ids(p).1, t.lock());
                if t.master || s.sid != sid {
                    return Err(ENOTTY);
                }
                // shortcut: another process than the leader gives up the terminal for itself
                // only; it still finds /dev/tty here
                if sid == p.pid {
                    let fg = std::mem::take(&mut s.fg);
                    s.sid = 0;
                    drop(s);
                    signal_pgrp(&t.host, fg, 1); // SIGHUP
                    signal_pgrp(&t.host, fg, 18); // SIGCONT
                }
            }
            TCFLSH => {
                let mut s = t.lock();
                // queue selector 0 = input (TCIFLUSH), 1 = output, 2 = both, as seen
                // from the side that asks
                let (inp, out) = match (arg, t.master) {
                    (0, false) | (1, true) => (true, false),
                    (1, false) | (0, true) => (false, true),
                    (2, _) => (true, true),
                    _ => return Err(EINVAL),
                };
                if inp {
                    s.inq.tail = s.inq.head;
                    s.lines = 0;
                    s.canon_len = 0;
                }
                if out {
                    s.outq.tail = s.outq.head;
                }
                let flushed = if inp { PKT_FLUSHREAD } else { 0 };
                t.report(&mut s, 0, flushed | if out { PKT_FLUSHWRITE } else { 0 });
            }
            FIONREAD => write_val(m, arg, &(t.readable() as i32))?,
            TIOCOUTQ => {
                let s = t.lock();
                let q = if t.master { s.inq.len() } else { s.outq.len() };
                drop(s);
                write_val(m, arg, &(q as i32))?
            }
            TCSBRK | TCSBRKP | TIOCEXCL | TIOCNXCL => {}
            // TCOOFF, TCOON; shortcut: output is not held back
            TCXONC => match arg {
                0 => t.report(&mut t.lock(), PKT_START, PKT_STOP),
                1 => t.report(&mut t.lock(), PKT_STOP, PKT_START),
                2 | 3 => {}
                _ => return Err(EINVAL),
            },
            TIOCPKT if t.master => {
                let on = (read_val::<i32>(m, arg)? != 0) as u32;
                let mut s = t.lock();
                if on > s.packet {
                    s.pktstatus = 0;
                }
                s.packet = on;
            }
            TIOCGPKT if t.master => write_val(m, arg, &(t.lock().packet as i32))?,
            TIOCGPTN if t.master => write_val(m, arg, &t.n)?,
            TIOCSPTLCK if t.master => {
                let on: i32 = read_val(m, arg)?;
                t.lock().locked = (on != 0) as u32;
            }
            TIOCGPTLCK if t.master => write_val(m, arg, &(t.lock().locked as i32))?,
            TIOCGPTPEER if t.master => {
                let flags = arg as u32;
                let s = Pty::attach(&t.host, t.n, false, true)?;
                let f = crate::vfs::OpenFile::new(
                    crate::vfs::FileKind::Pty(s),
                    (flags & !engine_abi::flags::O_CLOEXEC) | engine_abi::flags::O_RDWR,
                );
                let cloexec = flags & engine_abi::flags::O_CLOEXEC != 0;
                return Ok(p.fds.lock().unwrap().insert(f, cloexec)? as u64);
            }
            _ => return Err(ENOTTY),
        }
        Ok(0)
    })())
}

/// Does any process of session `sid` still run? (Linux drops the controlling tty
/// when the session leader exits; a killed leader runs no code, so the next
/// claimant checks instead.)
fn session_alive(sid: u32) -> bool {
    crate::proctab::list().iter().any(|i| i.sid == sid)
}

/// Opening /dev/pts/N: a session leader without a controlling tty acquires it
/// (unless O_NOCTTY), like Linux.
pub fn open_slave(p: &Process, n: u32, noctty: bool) -> R<Pty> {
    let t = Pty::attach(&p.hostname, n, false, true)?;
    if !noctty {
        let (pgid, sid) = crate::proctab::my_ids(p);
        if sid == p.pid && ctty_of(&p.hostname, sid).is_none() {
            let mut s = t.lock();
            if s.sid == 0 || !session_alive(s.sid) {
                s.sid = sid;
                s.fg = pgid;
            }
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> Box<Shared> {
        // SAFETY: Shared is plain old data; all-zero is a valid (empty) state.
        let mut s: Box<Shared> = unsafe { Box::new_zeroed().assume_init() };
        s.termios = crate::tty::default_termios();
        s
    }

    fn drain(q: &mut Ring) -> Vec<u8> {
        let mut v = Vec::new();
        while q.len() > 0 {
            v.push(q.front().0);
            q.pop();
        }
        v
    }

    #[test]
    fn locked_termios_bits_stay() {
        let old = crate::tty::default_termios();
        let mut new = old;
        (new.c_iflag, new.c_oflag, new.c_cflag, new.c_lflag) = (0, 0, 0, 0);
        (new.c_line, new.c_cc[VINTR], new.c_cc[VEOF]) = (2, 9, 7);
        assert_eq!(
            locked(new, &old, &Termios::default()).c_cc[..],
            new.c_cc[..]
        );
        let mut mask = Termios {
            c_iflag: ICRNL,
            c_oflag: ONLCR,
            c_lflag: ECHO,
            c_line: 1,
            ..Default::default()
        };
        mask.c_cc[VINTR] = 1;
        let t = locked(new, &old, &mask);
        assert_eq!(
            (t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag),
            (ICRNL, ONLCR, 0, ECHO)
        );
        assert_eq!((t.c_line, t.c_cc[VINTR], t.c_cc[VEOF]), (0, 3, 7));
    }

    #[test]
    fn canonical_editing_echo_and_eof() {
        let mut s = shared();
        for &c in b"ab\x7fc\r" {
            assert_eq!(input(&mut s, c), None);
        }
        assert_eq!(s.lines, 1);
        assert_eq!(drain(&mut s.outq), b"ab\x08 \x08c\r\n");
        // line = "ac\n", delimiter on the newline
        let mut got = Vec::new();
        while s.inq.len() > 0 {
            let (c, d, e) = s.inq.front();
            assert!(!e);
            got.push((c, d));
            s.inq.pop();
        }
        assert_eq!(got, vec![(b'a', false), (b'c', false), (b'\n', true)]);
        // ^D on an empty line = an EOF marker; ^C = SIGINT and flush
        input(&mut s, 4);
        assert_eq!((s.inq.len(), s.inq.front().2), (1, true));
        input(&mut s, b'x');
        assert_eq!(input(&mut s, 3), Some(2));
        assert_eq!((s.inq.len(), s.canon_len, s.lines), (0, 0, 0));
        assert_eq!(drain(&mut s.outq), b"x^C");
    }

    #[test]
    fn raw_mode_and_opost() {
        let mut s = shared();
        s.termios.c_lflag &= !(ICANON | ECHO | ISIG);
        s.termios.c_iflag &= !ICRNL;
        for &c in b"\r\x03q" {
            assert_eq!(input(&mut s, c), None);
        }
        assert_eq!(drain(&mut s.inq), b"\r\x03q");
        assert_eq!(s.outq.len(), 0);
        let t = s.termios;
        for &c in b"a\nb" {
            opost(&t, c, &mut s.outq);
        }
        assert_eq!(drain(&mut s.outq), b"a\r\nb");
    }
}
