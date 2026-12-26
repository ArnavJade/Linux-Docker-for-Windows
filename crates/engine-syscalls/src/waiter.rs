//! Event-driven waiting (A1, B5). Every thread owns one auto-reset wake event (in its
//! `ThreadSig`, so a signal can set it). A blocking call registers with what it waits for,
//! checks once more, and then sleeps on that event plus the kernel objects of its wait:
//! one AFD request for all sockets, a zero-byte read per pipe, a high-resolution timer.
//! An epoll instance has an event of its own (`Wake`), which its sockets' requests set: they
//! stay pending between waits, so a wait does not cost more with many idle sockets.
//! The check after registering is what makes a lost wake-up impossible; every wake-up may
//! be spurious, so callers always check again.
use crate::signal::thread_sig;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, NtCreateFile};
use windows_sys::Wdk::System::IO::NtDeviceIoControlFile;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_READ, FILE_SHARE_WRITE, ReadFile, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Threading::*;

/// An auto-reset event that wakes one thread out of `sleep`.
pub struct Event(HANDLE);

// SAFETY: Win32 event handles may be used from any thread.
unsafe impl Send for Event {}
unsafe impl Sync for Event {}

impl Default for Event {
    fn default() -> Event {
        // SAFETY: plain event creation.
        Event(unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) })
    }
}

impl Event {
    pub fn set(&self) {
        // SAFETY: we own the handle.
        unsafe { SetEvent(self.0) };
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// What a change wakes: a thread (its own event) or those that wait in an epoll instance.
pub struct Wake {
    ev: Event,
    /// Threads that sleep on `ev` or are about to; without any, `set` costs no system call.
    waiting: AtomicU32,
}

impl Wake {
    pub fn thread() -> Arc<Wake> {
        Arc::new(Wake {
            ev: Event::default(),
            waiting: 1.into(),
        })
    }
    /// Manual-reset: it wakes every waiting thread, and stays set until `reset`.
    pub fn epoll() -> Arc<Wake> {
        Arc::new(Wake {
            ev: manual_event(),
            waiting: 0.into(),
        })
    }
    pub fn set(&self) {
        if self.waiting.load(SeqCst) > 0 {
            self.ev.set();
        }
    }
    /// Before looking at the state that `set` announces.
    pub fn reset(&self) {
        // SAFETY: we own the handle.
        unsafe { ResetEvent(self.ev.0) };
    }
}

/// Counts a thread that waits in an epoll instance.
struct Waiting(Arc<Wake>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, SeqCst);
    }
}

/// Who waits for something that has no kernel object of its own.
#[derive(Default)]
pub struct Waiters(Mutex<Vec<Arc<Wake>>>);

impl Waiters {
    /// Wakes them all; call it after the state they check has changed.
    pub fn notify(&self) {
        for w in self.0.lock().unwrap().iter() {
            w.set();
        }
    }

    /// Registers the calling thread until the result is dropped.
    pub fn join(self: &Arc<Self>) -> Reg {
        self.add(&thread_sig().wake)
    }

    pub fn add(self: &Arc<Self>, w: &Arc<Wake>) -> Reg {
        self.0.lock().unwrap().push(w.clone());
        Reg(self.clone(), w.clone())
    }
}

pub struct Reg(Arc<Waiters>, Arc<Wake>);

impl Drop for Reg {
    fn drop(&mut self) {
        let mut v = self.0.0.lock().unwrap();
        if let Some(i) = v.iter().position(|t| Arc::ptr_eq(t, &self.1)) {
            v.swap_remove(i);
        }
    }
}

struct Pending {
    /// Event of the read, manual-reset.
    ev: Event,
    o: Box<OVERLAPPED>,
}

/// Kernel objects a thread uses for its waits, created on first use.
#[derive(Default)]
struct Tools {
    timer: Option<Event>,
    afd: Option<Event>,
    reads: Vec<Pending>,
}

thread_local! {
    static TOOLS: RefCell<Tools> = RefCell::default();
}

fn manual_event() -> Event {
    // SAFETY: plain event creation.
    Event(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
}

/// How long a wait on something that several processes share goes on without a look: for
/// processes that died without a parent of ours.
pub const LOOK: Duration = Duration::from_millis(500);

/// Limit of WaitForMultipleObjects.
const MAX_HANDLES: usize = 64;
/// So many handles of its caller `sleep` waits for, besides its own two.
pub const ROOM: usize = MAX_HANDLES - 2;

/// A timer goes off on a tick of the system clock, up to half a millisecond late: it is set
/// this much early and the rest is spun away.
const SPIN: Duration = Duration::from_micros(700);

/// Ticks of 0.5 ms instead of whatever the rest of the system asks for (up to 15.6 ms).
fn fine_ticks() {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetTimerResolution(hundred_ns: u32, set: u8, current: *mut u32) -> i32;
    }
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let mut now = 0;
        // SAFETY: plain call; the output is a local.
        unsafe { NtSetTimerResolution(5000, 1, &mut now) };
    });
}

/// Sets this thread's timer to go off at `t`.
fn timer(t: Instant) -> HANDLE {
    TOOLS.with_borrow_mut(|k| {
        let h = k
            .timer
            .get_or_insert_with(|| {
                fine_ticks();
                // SAFETY: plain creation; high resolution = not rounded up to 15.6 ms.
                Event(unsafe {
                    CreateWaitableTimerExW(
                        std::ptr::null(),
                        std::ptr::null(),
                        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                        TIMER_ALL_ACCESS,
                    )
                })
            })
            .0;
        let left = t.saturating_duration_since(Instant::now());
        let ticks = left.as_nanos().div_ceil(100).min(i64::MAX as u128) as i64;
        // SAFETY: our timer handle; negative = relative, in 100 ns.
        unsafe { SetWaitableTimer(h, &-ticks, 0, None, std::ptr::null(), 0) };
        h
    })
}

/// Sleeps until this thread's wake event is set, one of `hs` is signalled (its index is
/// returned) or `until` has passed. May return early for no reason.
pub fn sleep(hs: &[HANDLE], until: Option<Instant>) -> Option<usize> {
    sleep_or_look(hs, until, None)
}

/// `sleep` that also ends at `look`: the time to look at something that nothing announces.
/// `until` is a time the guest asked for and is kept to some microseconds, `look` is not.
pub fn sleep_or_look(
    hs: &[HANDLE],
    until: Option<Instant>,
    look: Option<Instant>,
) -> Option<usize> {
    let me = thread_sig();
    let mut v = [std::ptr::null_mut(); MAX_HANDLES];
    let n = hs.len().min(v.len() - 2);
    v[0] = me.wake.ev.0;
    v[1..=n].copy_from_slice(&hs[..n]);
    let mut all = 1 + n;
    let early = until.map(|t| t.checked_sub(SPIN).unwrap_or(t));
    let at = early.into_iter().chain(look).min();
    if let Some(t) = at {
        v[all] = timer(t);
        all += 1;
    }
    // As on Linux, a program whose time has come goes before those that only compute: Windows
    // would let them finish their time slices first. (The engine's own threads set their own.)
    let ahead = until.is_some() && crate::signal::bound().is_some();
    let rank = |p| {
        if ahead {
            // SAFETY: the pseudo-handle of this thread.
            unsafe { SetThreadPriority(GetCurrentThread(), p) };
        }
    };
    crate::proctab::sleeping(true);
    rank(THREAD_PRIORITY_HIGHEST);
    // SAFETY: `all` live handles.
    let r = unsafe { WaitForMultipleObjects(all as u32, v.as_ptr(), 0, INFINITE) };
    rank(THREAD_PRIORITY_NORMAL);
    crate::proctab::sleeping(false);
    match r as usize {
        i @ 1.. if i <= n => Some(i - 1),
        i if i < all => {
            if i > n && at == early {
                // the guest's own deadline. Not yield_now: under load it gives a whole slice away.
                while until.is_some_and(|t| Instant::now() < t) {
                    std::hint::spin_loop();
                }
            }
            None
        }
        _ => {
            // a handle that is not valid any more: the caller must look again, not spin
            std::thread::sleep(Duration::from_millis(1));
            None
        }
    }
}

pub const AFD_RECEIVE: u32 = 0x1;
pub const AFD_SEND: u32 = 0x4;
pub const AFD_DISCONNECT: u32 = 0x8;
pub const AFD_ABORT: u32 = 0x10;
pub const AFD_LOCAL_CLOSE: u32 = 0x20;
pub const AFD_ACCEPT: u32 = 0x80;
pub const AFD_CONNECT_FAIL: u32 = 0x100;
const IOCTL_AFD_POLL: u32 = 0x0001_2024;

/// Handle on the socket driver that carries our poll requests; null if it is refused.
fn afd() -> HANDLE {
    static AFD: OnceLock<usize> = OnceLock::new();
    *AFD.get_or_init(|| {
        let name: Vec<u16> = r"\Device\Afd\Winlinux".encode_utf16().collect();
        let len = (name.len() * 2) as u16;
        let us = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: name.as_ptr() as *mut _,
        };
        let mut h = std::ptr::null_mut();
        // SAFETY: plain data; every pointer is to a local that outlives the call.
        let st = unsafe {
            let mut oa: OBJECT_ATTRIBUTES = std::mem::zeroed();
            oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
            oa.ObjectName = &us;
            let mut io: IO_STATUS_BLOCK = std::mem::zeroed();
            NtCreateFile(
                &mut h,
                SYNCHRONIZE,
                &oa,
                &mut io,
                std::ptr::null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                0,
                std::ptr::null(),
                0,
            )
        };
        if st >= 0 { h as usize } else { 0 }
    }) as HANDLE
}

/// What one blocking call waits for. Fill it, check once more, then `wait`.
#[derive(Default)]
pub struct WaitSet {
    regs: Vec<Reg>,
    /// (base socket handle, AFD events)
    socks: Vec<[u64; 2]>,
    pipes: Vec<HANDLE>,
    /// Handles to wait on directly, kept open by their owners.
    objs: Vec<HANDLE>,
    futexes: Vec<crate::futex_shared::Entry>,
    keep: Vec<Arc<dyn std::any::Any + Send + Sync>>,
    /// This thread's `futex_shared::death_event`.
    death: Option<HANDLE>,
    epolls: Vec<Waiting>,
    until: Option<Instant>,
    look: Option<Instant>,
}

impl WaitSet {
    /// Wake up when `w` is notified. Register BEFORE looking at the state.
    pub fn on(&mut self, w: &Arc<Waiters>) {
        self.regs.push(w.join());
    }
    /// Wake up when socket `base` has one of the AFD `events`. It may be closed meanwhile.
    pub fn socket(&mut self, base: usize, events: u32) {
        self.socks.push([base as u64, events as u64]);
    }
    /// Wake up when pipe `h` (overlapped) has data or its writer is gone.
    pub fn pipe(&mut self, h: HANDLE) {
        self.pipes.push(h);
    }
    /// Wake up when `h`, a handle that `owner` keeps open, is signalled.
    pub fn object(&mut self, owner: Arc<dyn std::any::Any + Send + Sync>, h: HANDLE) {
        self.keep.push(owner);
        self.objs.push(h);
    }
    /// Wake up when another process wakes the futex key of `e`.
    pub fn futex(&mut self, e: crate::futex_shared::Entry) {
        self.objs.push(e.event());
        self.futexes.push(e);
    }
    pub fn deaths(&mut self, h: HANDLE) {
        self.death = Some(h);
    }
    /// Wake up when something changes in the epoll instance of `w`. Before looking at it.
    pub fn epoll(&mut self, w: &Arc<Wake>) {
        w.waiting.fetch_add(1, SeqCst);
        self.epolls.push(Waiting(w.clone()));
        self.objs.push(w.ev.0);
    }
    pub fn by(&mut self, t: Instant) {
        self.until = Some(self.until.map_or(t, |u| u.min(t)));
    }
    /// Look again after `d`: for state that nothing announces.
    pub fn within(&mut self, d: Duration) {
        let t = Instant::now() + d;
        self.look = Some(self.look.map_or(t, |u| u.min(t)));
    }

    /// Sleeps; true if a socket, pipe or object woke it.
    pub fn wait(mut self, deadline: Option<Instant>) -> bool {
        if let Some(d) = deadline {
            self.by(d);
        }
        let mut hs = Vec::with_capacity(self.objs.len() + self.pipes.len() + 1);
        let mut io = IO_STATUS_BLOCK::default();
        let mut req = Vec::new();
        if !self.socks.is_empty() {
            match poll_sockets(&self.socks, &mut req, &mut io) {
                Some(ev) => hs.push(ev),
                None => self.within(Duration::from_millis(5)),
            }
        }
        hs.extend(self.death);
        hs.extend(&self.objs);
        let mut reads = Vec::new();
        for &h in &self.pipes {
            let r = start_read(h);
            hs.push(r.ev.0);
            reads.push((h, r));
        }
        let rest = (hs.len() > ROOM).then(|| Rest::new(&hs.split_off(ROOM - 1)));
        hs.extend(rest.as_ref().map(|r| r.ev.0));
        let hit = sleep_or_look(&hs, self.until, self.look).is_some();
        drop(rest);
        if !req.is_empty() {
            finish_sockets(&mut io, hs[0]);
        }
        for (h, r) in reads {
            finish_read(h, r);
        }
        hit
    }
}

/// More objects than one wait takes: the thread pool waits for them and sets `ev`.
struct Rest {
    ev: Event,
    waits: Vec<HANDLE>,
}

impl Rest {
    fn new(hs: &[HANDLE]) -> Rest {
        unsafe extern "system" fn hit(ev: *mut std::ffi::c_void, _: bool) {
            // SAFETY: `drop` waits for this callback before it closes the event.
            unsafe { SetEvent(ev) };
        }
        let ev = manual_event();
        let mut waits = Vec::with_capacity(hs.len());
        for &h in hs {
            let mut w = std::ptr::null_mut();
            let flags = WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD;
            // SAFETY: the objects stay open during the wait (`WaitSet::keep`).
            let ok =
                unsafe { RegisterWaitForSingleObject(&mut w, h, Some(hit), ev.0, INFINITE, flags) };
            if ok == 0 {
                ev.set(); // look again rather than miss it
            } else {
                waits.push(w);
            }
        }
        Rest { ev, waits }
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        for &w in &self.waits {
            // SAFETY: ends our own registration, and waits for a callback that runs.
            unsafe { UnregisterWaitEx(w, INVALID_HANDLE_VALUE) };
        }
    }
}

/// Guards a wait loop against an object that is signalled although the caller finds nothing
/// ready: after a few such wake-ups it naps, longer each time.
#[derive(Default)]
pub struct Pace {
    spins: u32,
    napped: bool,
}

impl Pace {
    pub fn wait(&mut self, set: WaitSet, deadline: Option<Instant>) {
        let t0 = Instant::now();
        if self.spins > 3 && !self.napped {
            self.napped = true;
            let nap = t0 + Duration::from_millis(1 << (self.spins - 4).min(3));
            sleep_or_look(&[], deadline, Some(nap));
            return; // the nap may have used up a wake-up: look before waiting again
        }
        self.napped = false;
        let hit = set.wait(deadline);
        if hit && t0.elapsed() < Duration::from_millis(1) {
            self.spins += 1;
        } else {
            self.spins = 0;
        }
    }
}

/// Sends one poll request for all `socks`; the event that is set when it completes. `req`
/// and `io` must live until `finish_sockets`.
fn poll_sockets(
    socks: &[[u64; 2]],
    req: &mut Vec<[u64; 2]>,
    io: &mut IO_STATUS_BLOCK,
) -> Option<HANDLE> {
    let ev = TOOLS.with_borrow_mut(|k| k.afd.get_or_insert_with(manual_event).0);
    // AFD_POLL_INFO: timeout (none), number of handles, not exclusive; then
    // {handle, events, status} each.
    req.push([i64::MAX as u64, socks.len() as u64]);
    req.extend_from_slice(socks);
    io.Anonymous.Status = STATUS_PENDING;
    // SAFETY: `finish_sockets` waits for the completion.
    if unsafe { submit(req, io, ev) } {
        return Some(ev);
    }
    // refused at once (a socket was closed meanwhile): nothing is pending
    req.clear();
    None
}

/// A poll request for one socket of an epoll instance, which outlives the waits.
pub struct SockPoll {
    io: IO_STATUS_BLOCK,
    req: [[u64; 2]; 2],
}

// SAFETY: the kernel handles in it may be used from any thread.
unsafe impl Send for SockPoll {}

impl SockPoll {
    /// Sets `w` once socket `base` has one of `events`. None if the driver refuses it.
    pub fn start(base: usize, events: u32, w: &Wake) -> Option<Box<SockPoll>> {
        let mut p = Box::new(SockPoll {
            io: IO_STATUS_BLOCK::default(),
            req: [[i64::MAX as u64, 1], [base as u64, events as u64]],
        });
        p.io.Anonymous.Status = STATUS_PENDING;
        let SockPoll { io, req } = &mut *p;
        // SAFETY: the box is not freed before the request has ended (`drop`).
        unsafe { submit(req, io, w.ev.0) }.then_some(p)
    }
    pub fn ended(&self) -> bool {
        !self.quiet(self.req[1][1] as u32)
    }
    /// Not completed: none of `events` has come up since `start`. A request also completes
    /// when its socket is closed or the thread that sent it ends.
    pub fn quiet(&self, events: u32) -> bool {
        // SAFETY: written by the kernel at completion, hence volatile.
        let st = unsafe { std::ptr::read_volatile(&raw const self.io.Anonymous.Status) };
        st == STATUS_PENDING && self.req[1][1] as u32 == events
    }
}

impl Drop for SockPoll {
    fn drop(&mut self) {
        if !self.ended() {
            // SAFETY: cancels exactly this request; the memory goes after its completion.
            unsafe { CancelIoEx(afd(), (&raw const self.io).cast()) };
            while !self.ended() {
                std::thread::yield_now();
            }
        }
    }
}

/// Issues a poll request; true if it is on its way (or done).
///
/// # Safety
/// `req` and `io` must stay valid and unmoved until the driver has completed the request.
unsafe fn submit(req: &mut [[u64; 2]], io: &mut IO_STATUS_BLOCK, ev: HANDLE) -> bool {
    let len = size_of_val(req) as u32;
    let p = req.as_mut_ptr();
    // SAFETY: the driver copies `len` bytes in and at most `len` out; the caller keeps them.
    let st = unsafe {
        NtDeviceIoControlFile(
            afd(),
            ev,
            None,
            std::ptr::null(),
            io,
            IOCTL_AFD_POLL,
            p.cast(),
            len,
            p.cast(),
            len,
        )
    };
    st >= 0
}

fn finish_sockets(io: &mut IO_STATUS_BLOCK, ev: HANDLE) {
    // SAFETY: cancels exactly our request (matched by the address of `io`) and waits until
    // the driver is done with the buffers. The status is written by the kernel: volatile.
    unsafe {
        if std::ptr::read_volatile(&raw const io.Anonymous.Status) == STATUS_PENDING {
            CancelIoEx(afd(), (io as *const IO_STATUS_BLOCK).cast());
            WaitForSingleObject(ev, INFINITE);
        }
    }
}

/// A read of zero bytes: pends until the pipe has data or its writer is gone, and takes
/// nothing out.
fn start_read(h: HANDLE) -> Pending {
    let mut r = TOOLS
        .with_borrow_mut(|k| {
            // skip those whose read never ended (see `finish_read`)
            let i = k.reads.iter().position(|r| r.done())?;
            Some(k.reads.swap_remove(i))
        })
        .unwrap_or_else(|| Pending {
            ev: manual_event(),
            // SAFETY: OVERLAPPED is plain data.
            o: Box::new(unsafe { std::mem::zeroed() }),
        });
    // SAFETY: as above; the box stays allocated until the read is done (`finish_read`).
    unsafe {
        *r.o = std::mem::zeroed();
        r.o.hEvent = r.ev.0;
        let mut b = 0u8;
        if ReadFile(h, &mut b, 0, std::ptr::null_mut(), &mut *r.o) == 0
            && GetLastError() != ERROR_IO_PENDING
        {
            // data (message mode), end of file or a closed handle: look again now
            r.o.Internal = 0;
            SetEvent(r.ev.0);
        }
    }
    r
}

impl Pending {
    fn done(&self) -> bool {
        // SAFETY: written by the kernel when the read completes, hence volatile.
        unsafe { std::ptr::read_volatile(&raw const self.o.Internal) != STATUS_PENDING as usize }
    }
}

fn finish_read(h: HANDLE, r: Pending) {
    if !r.done() {
        // SAFETY: cancels exactly this read. Another thread may have closed `h` while a
        // forked child still has the pipe: then the read stays pending and cannot be
        // cancelled, so its memory stays in the pool until it completes.
        unsafe {
            if CancelIoEx(h, &*r.o) != 0 || GetLastError() == ERROR_NOT_FOUND {
                WaitForSingleObject(r.ev.0, 100);
            }
        }
    }
    TOOLS.with_borrow_mut(|k| k.reads.push(r));
}

impl Drop for Tools {
    fn drop(&mut self) {
        for r in self.reads.drain(..) {
            if !r.done() {
                std::mem::forget(r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Sock, poll_many};
    use crate::pipe;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::windows::io::IntoRawSocket;

    const MS: Duration = Duration::from_millis(1);

    fn wrap(s: impl IntoRawSocket) -> Sock {
        Sock::wrap(s.into_raw_socket() as usize, 1, 2, crate::tcp::UP)
    }

    /// True if a wait for `want` on `s` ends at once.
    fn fires(s: &Sock, want: u32) -> bool {
        let mut set = WaitSet::default();
        s.arm(want, &mut set);
        set.wait(Some(Instant::now() + 30 * MS))
    }

    /// The wait must end exactly when `poll_many` reports something, else it hangs or spins.
    #[test]
    fn sockets_wake_when_ready() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let ls = wrap(l.try_clone().unwrap());
        let check = |s: &Sock, name: &str, ready: u32| {
            for want in [1, 4, 0x10, 0x2001, 5] {
                let r = poll_many(&[(s, want)])[0];
                assert_eq!(r, ready & (want | 0x18), "{name}: want {want:#x}");
                assert_eq!(fires(s, want), r != 0, "{name}: wake for {want:#x}");
            }
        };
        check(&ls, "listening", 0);
        let mut c = TcpStream::connect(addr).unwrap();
        check(&ls, "connection waits", 1);
        let (a, _) = l.accept().unwrap();
        let a = wrap(a);
        check(&a, "connected", 4);
        c.write_all(b"x").unwrap();
        std::thread::sleep(20 * MS);
        check(&a, "data", 5);
        c.shutdown(Shutdown::Write).unwrap();
        a.recv(&mut [0; 8], 0, true, None).unwrap();
        std::thread::sleep(20 * MS);
        check(&a, "peer sends no more", 0x2005);
        drop(a);
        assert_eq!(c.read(&mut [0; 8]).unwrap(), 0);
        // reset: closed with unread data
        let mut c = TcpStream::connect(addr).unwrap();
        let (a, _) = l.accept().unwrap();
        c.write_all(b"x").unwrap();
        std::thread::sleep(20 * MS);
        drop(a);
        std::thread::sleep(20 * MS);
        check(&wrap(c), "reset", 0x201d);
    }

    /// Closing a socket in another thread ends a wait on it and is not delayed by it.
    #[test]
    fn close_ends_the_wait() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let a = wrap(l.accept().unwrap().0);
        let mut set = WaitSet::default();
        a.arm(1, &mut set);
        let t = std::thread::spawn(move || {
            std::thread::sleep(50 * MS);
            drop(a);
        });
        let t0 = Instant::now();
        set.wait(Some(t0 + 5000 * MS)); // false if the close came first (busy machine)
        assert!(t0.elapsed() < 1000 * MS);
        assert_eq!(c.read(&mut [0; 1]).unwrap(), 0); // the peer sees the end
        t.join().unwrap();
    }

    #[test]
    fn pipe_wait_takes_nothing() {
        let (r, w) = pipe::pipe().unwrap();
        let wait = |ms: u32| {
            let mut set = WaitSet::default();
            set.pipe(r.0);
            set.wait(Some(Instant::now() + ms * MS))
        };
        assert!(!wait(20));
        // a pending zero-byte read leaves the writer its whole space (unlike F35)
        let p = start_read(r.0);
        assert!(!p.done());
        assert_eq!(pipe::write_quota(w.0), Some(65536));
        pipe::write(w.0, b"abc").unwrap();
        finish_read(r.0, p);
        assert!(wait(1000));
        assert_eq!(pipe::read(r.0, &mut [0; 8], false), Ok(3));
        assert!(!wait(20));
        drop(w);
        assert!(wait(1000), "end of file");
    }

    #[test]
    fn timers_and_wakes_are_exact() {
        let t0 = Instant::now();
        while t0.elapsed() < 3 * MS {
            sleep(&[], Some(t0 + 3 * MS));
        }
        assert!(t0.elapsed() < 12 * MS, "{:?}", t0.elapsed()); // not the 15.6 ms tick
        let w = Arc::new(Waiters::default());
        let (w2, t0) = (w.clone(), Instant::now());
        let reg = w.join();
        w2.notify(); // before the sleep: not lost
        sleep(&[], Some(t0 + 5000 * MS));
        assert!(t0.elapsed() < 1000 * MS);
        drop(reg);
        assert!(w.0.lock().unwrap().is_empty());
    }

    /// The timer of a wait that something else ended goes off later. To set it again takes that
    /// back, else the next wait would end at once.
    #[test]
    fn a_timer_set_again_is_not_signalled() {
        let ev = manual_event();
        ev.set();
        // SAFETY: a live handle.
        let signalled = |h| unsafe { WaitForMultipleObjects(1, &h, 0, 0) } == 0;
        for again in [false, true] {
            assert_eq!(sleep(&[ev.0], Some(Instant::now() + SPIN + MS)), Some(0));
            std::thread::sleep(5 * MS);
            let h = match again {
                false => TOOLS.with_borrow(|k| k.timer.as_ref().unwrap().0),
                true => timer(Instant::now() + 3000 * MS),
            };
            assert_eq!(signalled(h), !again, "set again: {again}");
        }
    }
}
