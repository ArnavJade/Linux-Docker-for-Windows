//! Cross-process signals. Every winlinux process owns a mailbox: a named one-page
//! section `Local\winlinux-sig-<container>-<pid>` holding {pending bits, sender pid
//! per signal} plus an auto-reset event. kill() sets a bit and the event; the
//! target's listener thread raises the signal like a local kill, so guest handlers
//! run (SIGTERM/SIGHUP/SIGUSR1 no longer simply terminate). Names are scoped to the
//! container id, so kill() can never reach a foreign Windows process.
use crate::signal::{self, SigInfo};
use crate::{Exit, Process, R};
use engine_abi::errno::*;
use engine_vfs::named::{CreateEventW, CreateFileMappingW, OpenEventW, OpenFileMappingW};
use engine_vfs::peer;
use engine_vfs::sandbox::Owned;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

#[repr(C)]
pub struct Mailbox {
    pending: AtomicU64,
    from: [AtomicU32; 65],
    /// si_code (SI_USER 0, queued ones negative); positive for SIGCHLD job-control
    /// notices: si_code << 16 | si_status.
    code: [AtomicU32; 65],
    /// si_uid and si_value of the signal.
    uid: [AtomicU32; 65],
    value: [AtomicU64; 65],
    /// A message queue with SIGEV_THREAD of this process has fired.
    queue_fired: AtomicU32,
    /// We have new children to take (`fork::adopt`).
    adopt: AtomicU32,
    /// ptrace: threads that something is asked of or said about, `PT_*` | tid; 0 = free.
    trace: [AtomicU32; 64],
    /// Questions about our /proc files (procask.rs); 0 = free.
    ask: [AtomicU64; 16],
}
/// The thread is traced by the owner of this mailbox.
const PT_TRACED: u32 = 1 << 30;
/// The owner's thread is traced from now on.
const PT_ATTACH: u32 = 2 << 30;
/// PTRACE_INTERRUPT for the owner's thread.
const PT_INTERRUPT: u32 = 3 << 30;
const _: () = assert!(size_of::<Mailbox>() <= 4096);

fn wide(s: String) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn names(host: &[u8], pid: u32) -> (Vec<u16>, Vec<u16>) {
    let h = String::from_utf8_lossy(host);
    (
        wide(format!("Local\\winlinux-sig-{h}-{pid}")),
        wide(format!("Local\\winlinux-sigev-{h}-{pid}")),
    )
}

/// Default action of `sig` kills the process (not ignore / stop / continue).
fn fatal_by_default(sig: u32) -> bool {
    !matches!(sig, 17 | 18 | 19 | 20 | 21 | 22 | 23 | 28)
}

/// This process's mailbox, the event that rings it, and the section it is in.
pub(crate) struct Mail(&'static Mailbox, usize, usize);

/// Creates this process's mailbox (once per process): from now on a signal to it waits there.
pub(crate) fn open(p: &Process) -> Option<Mail> {
    let (sec, ev) = names(&p.hostname, p.pid);
    // SAFETY: pagefile-backed named section of one page and a named event, both
    // kept open (and the view mapped) until the listener of `serve` ends.
    let mail = unsafe {
        let h = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            4096,
            sec.as_ptr(),
        );
        let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        let e = CreateEventW(std::ptr::null(), 0, 0, ev.as_ptr());
        if h.is_null() || v.Value.is_null() || e.is_null() {
            return None;
        }
        Mail(&*(v.Value as *const Mailbox), e as usize, h as usize)
    };
    p.mail.set(mail.0).ok()?;
    Some(mail)
}

/// The listener of a mailbox.
pub(crate) type Listener = Option<std::thread::JoinHandle<()>>;

/// The mailbox of the task `t`, which has ended, is gone when this returns: whoever reaps the
/// task finds nobody to signal any more.
pub(crate) fn hang_up(t: &Process, listener: Listener) {
    _ = ring_pid(&t.hostname, t.pid, |_| ());
    if let Some(l) = listener {
        _ = l.join();
    }
}

/// Starts the listener of the mailbox. Only once the process has its row in the table: what
/// the listener does with a signal is counted there (`proctab::posts`), and a signal counted
/// as not yet seen shows the process as running.
pub(crate) fn serve(p: &Arc<Process>, mail: Option<Mail>) -> Listener {
    mail.map(|Mail(mb, ev, sec)| {
        // Weak: an Arc here would keep the Process (and its sockets) from being
        // dropped at exit; Windows then resets unclosed sockets (peer sees RST).
        let weak = Arc::downgrade(p);
        let task = crate::proctab::is_task(p.pid);
        std::thread::spawn(move || {
            if task {
                crate::task::be(&weak);
            }
            loop {
                // SAFETY: event handle owned by this process until this thread ends.
                unsafe { WaitForSingleObject(ev as HANDLE, INFINITE) };
                let Some(p) = weak.upgrade() else { return };
                if task && p.threads.load(Ordering::SeqCst) == 0 {
                    // SAFETY: made by `open`. Only the thread of the task looks into `p.mail`,
                    // and that is past its last call.
                    unsafe {
                        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                            Value: std::ptr::from_ref(mb) as _,
                        });
                        CloseHandle(ev as _);
                        CloseHandle(sec as _);
                    }
                    return;
                }
                if mb.queue_fired.swap(0, Ordering::SeqCst) != 0 {
                    crate::mqueue::fired();
                }
                if mb.adopt.swap(0, Ordering::SeqCst) != 0 {
                    crate::fork::adopt(&p);
                }
                crate::ptrace::adopt(&p);
                for a in &mb.ask {
                    match a.swap(0, Ordering::SeqCst) {
                        0 => {}
                        id => crate::procask::answer(&p, id),
                    }
                }
                for t in &mb.trace {
                    let v = t.load(Ordering::SeqCst);
                    let tid = v & !PT_INTERRUPT;
                    match v & PT_INTERRUPT {
                        PT_ATTACH => crate::ptrace::attached(&p, tid),
                        PT_INTERRUPT => crate::ptrace::interrupted(&p, tid),
                        _ => continue,
                    }
                    t.store(0, Ordering::SeqCst);
                }
                let posts = crate::proctab::posts();
                let mut bits = mb.pending.swap(0, Ordering::SeqCst);
                while bits != 0 {
                    let sig = bits.trailing_zeros() + 1;
                    bits &= bits - 1;
                    let i = sig as usize;
                    let info = SigInfo {
                        code: mb.code[i].swap(0, Ordering::SeqCst) as i32,
                        uid: mb.uid[i].load(Ordering::SeqCst),
                        value: mb.value[i].load(Ordering::SeqCst),
                        ..SigInfo::user(sig, mb.from[i].load(Ordering::SeqCst))
                    };
                    receive(&p, info);
                }
                crate::proctab::took(posts);
            }
        })
    })
}

/// Parent side of fork: creates the child's mailbox before the child runs and moves
/// the handles into it (keeping the objects alive), so a signal sent right after
/// fork() is queued for the child's listener instead of killing it (B-G11).
pub fn precreate(p: &Process, pid: u32, child_h: usize) {
    let (sec, ev) = names(&p.hostname, pid);
    // SAFETY: handles created here are duplicated into the child with
    // DUPLICATE_CLOSE_SOURCE (which closes ours even on failure).
    unsafe {
        let h = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            4096,
            sec.as_ptr(),
        );
        let e = CreateEventW(std::ptr::null(), 0, 0, ev.as_ptr());
        for x in [h, e] {
            let mut out = std::ptr::null_mut();
            if !x.is_null() {
                let flags = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
                DuplicateHandle(GetCurrentProcess(), x, child_h as _, &mut out, 0, 0, flags);
            }
        }
    }
}

fn receive(p: &Arc<Process>, info: SigInfo) {
    let sig = info.signo as u32;
    let task = crate::proctab::is_task(p.pid);
    if sig == signal::SIGKILL && task {
        // only its thread ends, at the next look for signals
        *p.stop.sig.lock().unwrap() = 0;
        p.stop.cv.notify_all();
        p.raise(info);
        return;
    }
    if sig == signal::SIGKILL {
        p.exit_now(Exit::Signal(sig as i32));
    }
    if sig == signal::SIGCHLD && info.code > 0 {
        // A child stopped or continued: wake wait4(WUNTRACED/WCONTINUED) at once.
        p.children.wake();
        if p.sig.lock().unwrap().actions[sig as usize].flags & crate::signal::SA_NOCLDSTOP != 0 {
            return;
        }
        p.raise(SigInfo {
            code: info.code >> 16,
            status: info.code & 0xffff,
            ..info
        });
        return;
    }
    let dfl = p.sig.lock().unwrap().actions[sig as usize].handler == 0;
    // The container's init ignores signals it has no handler for (Linux pid-ns rule)
    // unless it blocks them (sigwait/signalfd).
    if dfl && p.pid == 1 && !p.blocked_everywhere(sig) {
        return;
    }
    p.raise(info);
    if task || !dfl || !fatal_by_default(sig) || p.blocked_everywhere(sig) {
        return;
    }
    // A thread at a syscall boundary or in an interruptible wait delivers it and
    // the process dies with the right status. One stuck in guest code or an
    // uninterruptible read does not; end the process here after a grace period.
    // shortcut: until async injection exists (S2-03), see HANDOFF D28.
    std::thread::sleep(Duration::from_millis(200));
    let still = p.sig_pending.load(Ordering::SeqCst) & signal::bit(sig) != 0;
    // A stopped process keeps the signal pending until SIGCONT (Linux).
    if still
        && !p.stopped()
        && !crate::ptrace::any()
        && p.sig.lock().unwrap().actions[sig as usize].handler == 0
    {
        p.exit_now(Exit::Signal(sig as i32));
    }
}

/// kill(pid, sig) to another winlinux process of this container. sig 0 only
/// checks that it exists. ESRCH if `pid` has no mailbox.
pub fn send(p: &Process, pid: u32, sig: u32) -> R<()> {
    let uid = p.cred.lock().unwrap().uid[0];
    let info = SigInfo {
        uid,
        ..SigInfo::user(sig, p.pid)
    };
    post_info(&p.hostname, pid, info)
}

/// `send` with a SIGCHLD job-control notice (si_code << 16 | si_status).
pub fn send_code(p: &Process, pid: u32, sig: u32, code: u32) -> R<()> {
    post(&p.hostname, p.pid, pid, sig, code)
}

/// `send_code` without a `Process` (container `host`, sender pid `from`): the tty
/// layer raises signals from Drop and from other processes' input.
pub fn post(host: &[u8], from: u32, pid: u32, sig: u32, code: u32) -> R<()> {
    let info = SigInfo {
        code: code as i32,
        ..SigInfo::user(sig, from)
    };
    post_info(host, pid, info)
}

/// Puts `info` into the mailbox of `pid` (signal 0: only looks for it).
pub fn post_info(host: &[u8], pid: u32, info: SigInfo) -> R<()> {
    let sig = info.signo as u32;
    let (sec, ev) = names(host, pid);
    // SAFETY: handles and view are local to this call and closed before return.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_WRITE, 0, sec.as_ptr());
        if h.is_null() {
            return Err(ESRCH);
        }
        // opened before it hears of its end: gone afterwards, it was there and is killed
        let kill = sig == signal::SIGKILL && pid != 1 && !crate::proctab::is_task(pid);
        let victim = kill.then(|| peer::open(pid, peer::END | peer::WAIT));
        let r = if sig == 0 || pid == 1 && (sig == signal::SIGKILL || sig == signal::SIGSTOP) {
            Ok(()) // Linux: init ignores SIGKILL/SIGSTOP from inside its pid namespace
        } else {
            let put = ring(h, &ev, |mb| {
                let i = sig as usize;
                mb.from[i].store(info.pid, Ordering::SeqCst);
                mb.code[i].store(info.code as u32, Ordering::SeqCst);
                mb.uid[i].store(info.uid, Ordering::SeqCst);
                mb.value[i].store(info.value, Ordering::SeqCst);
                mb.pending.fetch_or(signal::bit(sig), Ordering::SeqCst);
                crate::proctab::posted(pid);
            });
            match victim {
                Some(v) => v.ok_or(ESRCH).and_then(|v| end(&v, pid)),
                None => put,
            }
        };
        CloseHandle(h);
        r
    }
}

/// SIGKILL: the process ends itself on what `post_info` put into its mailbox, so that its
/// robust futexes are let go of (F110). One that does not within a second is terminated.
fn end(victim: &Owned, pid: u32) -> R<()> {
    let code = crate::fork::SIGNALED | signal::SIGKILL;
    let h = victim.0;
    // SAFETY: a live handle.
    let ended =
        unsafe { WaitForSingleObject(h, 1000) == WAIT_OBJECT_0 || TerminateProcess(h, code) != 0 };
    if !ended {
        return Err(ESRCH);
    }
    crate::proctab::set_exited(pid, code);
    Ok(())
}

/// Fills the mailbox in section `h` with `f` and wakes its listener (event `ev`).
fn ring(h: HANDLE, ev: &[u16], f: impl FnOnce(&Mailbox)) -> R<()> {
    // SAFETY: a mailbox section is one page holding a Mailbox; view and event are closed
    // before return.
    unsafe {
        let v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 4096);
        let e = OpenEventW(EVENT_MODIFY_STATE, 0, ev.as_ptr());
        let r = if v.Value.is_null() || e.is_null() {
            Err(ESRCH)
        } else {
            f(&*(v.Value as *const Mailbox));
            SetEvent(e);
            Ok(())
        };
        if !v.Value.is_null() {
            UnmapViewOfFile(v);
        }
        if !e.is_null() {
            CloseHandle(e);
        }
        r
    }
}

/// `ring` for the process `pid` of container `host`.
fn ring_pid(host: &[u8], pid: u32, f: impl FnOnce(&Mailbox)) -> R<()> {
    let (sec, ev) = names(host, pid);
    // SAFETY: a handle that lives for this call.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_WRITE, 0, sec.as_ptr());
        if h.is_null() {
            return Err(ESRCH);
        }
        let r = ring(h, &ev, f);
        CloseHandle(h);
        r
    }
}

/// Tells `pid` that one of its SIGEV_THREAD registrations has fired.
pub fn queue_fired(host: &[u8], pid: u32) -> R<()> {
    ring_pid(host, pid, |mb| mb.queue_fired.store(1, Ordering::SeqCst))
}

fn trace_note(host: &[u8], pid: u32, v: u32) -> R<()> {
    ring_pid(host, pid, |mb| {
        let put = |t: &AtomicU32| {
            t.compare_exchange(0, v, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        };
        // full: its listener empties it in a moment
        for _ in 0..1000 {
            if mb.trace.iter().any(put) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })
}

/// Tells process `tracer` that it traces thread `tid`.
pub fn traced(host: &[u8], tracer: u32, tid: u32) {
    _ = trace_note(host, tracer, PT_TRACED | tid);
}

/// The threads of `traced` that were not taken yet.
pub fn take_traced(p: &Process) -> Vec<u32> {
    let Some(mb) = p.mail.get() else {
        return vec![];
    };
    let take = |t: &AtomicU32| {
        let v = t.load(Ordering::SeqCst);
        if v & PT_INTERRUPT != PT_TRACED {
            return None;
        }
        t.store(0, Ordering::SeqCst);
        Some(v & !PT_INTERRUPT)
    };
    mb.trace.iter().filter_map(take).collect()
}

/// Tells process `pid` that its thread `tid` is traced.
pub fn attach(host: &[u8], pid: u32, tid: u32) -> R<()> {
    trace_note(host, pid, PT_ATTACH | tid)
}

/// Puts question `id` to process `pid`.
pub fn ask(host: &[u8], pid: u32, id: u64) -> R<()> {
    let mut put = false;
    ring_pid(host, pid, |mb| {
        put = mb.ask.iter().any(|a| {
            a.compare_exchange(0, id, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        });
    })?;
    if put { Ok(()) } else { Err(ENOENT) }
}

/// PTRACE_INTERRUPT for thread `tid` of process `pid`.
pub fn interrupt(host: &[u8], pid: u32, tid: u32) -> R<()> {
    trace_note(host, pid, PT_INTERRUPT | tid)
}

/// Tells `pid` that processes were reparented to it.
pub fn notify_adopt(p: &Process, pid: u32) {
    let _ = ring_pid(&p.hostname, pid, |mb| mb.adopt.store(1, Ordering::SeqCst));
}
