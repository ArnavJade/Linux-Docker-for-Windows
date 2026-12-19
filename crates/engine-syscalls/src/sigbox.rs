//! Cross-process signals. Every winlinux process owns a mailbox: a named one-page
//! section `Local\winlinux-sig-<container>-<pid>` holding {pending bits, sender pid
//! per signal} plus an auto-reset event. kill() sets a bit and the event; the
//! target's listener thread raises the signal like a local kill, so guest handlers
//! run (SIGTERM/SIGHUP/SIGUSR1 no longer simply terminate). Names are scoped to the
//! container id, so kill() can never reach a foreign Windows process.
use crate::signal::{self, SigInfo};
use crate::{Exit, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

#[repr(C)]
struct Mailbox {
    pending: AtomicU64,
    from: [AtomicU32; 65],
    /// si_code << 16 | si_status for SIGCHLD job-control notices; 0 = SI_USER.
    code: [AtomicU32; 65],
}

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

/// Creates this process's mailbox and its listener thread (once per process).
pub fn listen(p: &Arc<Process>) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let (sec, ev) = names(&p.hostname, p.pid);
        // SAFETY: pagefile-backed named section of one page and a named event, both
        // kept open (and the view mapped) for the life of the process.
        let (mb, ev) = unsafe {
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
                return;
            }
            (&*(v.Value as *const Mailbox), e as usize)
        };
        // Weak: an Arc here would keep the Process (and its sockets) from being
        // dropped at exit; Windows then resets unclosed sockets (peer sees RST).
        let weak = Arc::downgrade(p);
        std::thread::spawn(move || {
            loop {
                // SAFETY: event handle owned by this process for its whole life.
                unsafe { WaitForSingleObject(ev as HANDLE, INFINITE) };
                let Some(p) = weak.upgrade() else { return };
                let mut bits = mb.pending.swap(0, Ordering::SeqCst);
                while bits != 0 {
                    let sig = bits.trailing_zeros() + 1;
                    bits &= bits - 1;
                    let code = mb.code[sig as usize].swap(0, Ordering::SeqCst);
                    receive(&p, sig, mb.from[sig as usize].load(Ordering::SeqCst), code);
                }
            }
        });
    });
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

fn receive(p: &Arc<Process>, sig: u32, from: u32, code: u32) {
    if sig == signal::SIGCHLD && code != 0 {
        // A child stopped or continued: wake wait4(WUNTRACED/WCONTINUED) at once.
        p.children.wake();
        if p.sig.lock().unwrap().actions[sig as usize].flags & crate::signal::SA_NOCLDSTOP != 0 {
            return;
        }
        let mut info = SigInfo::user(sig, from);
        (info.code, info.status) = ((code >> 16) as i32, (code & 0xffff) as i32);
        p.raise(info);
        return;
    }
    let dfl = p.sig.lock().unwrap().actions[sig as usize].handler == 0;
    // The container's init ignores signals it has no handler for (Linux pid-ns rule)
    // unless it blocks them (sigwait/signalfd).
    if dfl && p.pid == 1 && !p.blocked_everywhere(sig) {
        return;
    }
    p.raise(SigInfo::user(sig, from));
    if !dfl || !fatal_by_default(sig) || p.blocked_everywhere(sig) {
        return;
    }
    // A thread at a syscall boundary or in an interruptible wait delivers it and
    // the process dies with the right status. One stuck in guest code or an
    // uninterruptible read does not; end the process here after a grace period.
    // shortcut: until async injection exists (S2-03), see HANDOFF D28.
    std::thread::sleep(Duration::from_millis(200));
    let still = p.sig_pending.load(Ordering::SeqCst) & signal::bit(sig) != 0;
    // A stopped process keeps the signal pending until SIGCONT (Linux).
    if still && !p.stopped() && p.sig.lock().unwrap().actions[sig as usize].handler == 0 {
        p.exit_now(Exit::Signal(sig as i32));
    }
}

/// kill(pid, sig) to another winlinux process of this container. sig 0 only
/// checks that it exists. ESRCH if `pid` has no mailbox.
pub fn send(p: &Process, pid: u32, sig: u32) -> R<()> {
    send_code(p, pid, sig, 0)
}

/// `send` with a SIGCHLD job-control notice (si_code << 16 | si_status).
pub fn send_code(p: &Process, pid: u32, sig: u32, code: u32) -> R<()> {
    let (sec, _) = names(&p.hostname, pid);
    // SAFETY: handles and view are local to this call and closed before return.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_WRITE, 0, sec.as_ptr());
        if h.is_null() {
            return Err(ESRCH);
        }
        let r = if sig == 0 || pid == 1 && (sig == signal::SIGKILL || sig == signal::SIGSTOP) {
            Ok(()) // Linux: init ignores SIGKILL/SIGSTOP from inside its pid namespace
        } else if sig == signal::SIGKILL {
            let ph = OpenProcess(PROCESS_TERMINATE, 0, pid);
            let ok = !ph.is_null() && TerminateProcess(ph, crate::fork::SIGNALED | sig) != 0;
            if !ph.is_null() {
                CloseHandle(ph);
            }
            if ok { Ok(()) } else { Err(ESRCH) }
        } else {
            post(&p.hostname, pid, sig, p.pid, code)
        };
        CloseHandle(h);
        r
    }
}

/// Posts `sig` to process `pid` of container `host` without being a guest process
/// (the Docker API daemon: `from` = 0). Not for SIGKILL (terminate the host process).
pub fn post(host: &[u8], pid: u32, sig: u32, from: u32, code: u32) -> R<()> {
    let (sec, ev) = names(host, pid);
    // SAFETY: handles and view are local to this call and closed before return.
    unsafe {
        let h = OpenFileMappingW(FILE_MAP_WRITE, 0, sec.as_ptr());
        if h.is_null() {
            return Err(ESRCH);
        }
        let v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 4096);
        let e = OpenEventW(EVENT_MODIFY_STATE, 0, ev.as_ptr());
        let r = if v.Value.is_null() || e.is_null() {
            Err(ESRCH)
        } else {
            let mb = &*(v.Value as *const Mailbox);
            mb.from[sig as usize].store(from, Ordering::SeqCst);
            mb.code[sig as usize].store(code, Ordering::SeqCst);
            mb.pending.fetch_or(signal::bit(sig), Ordering::SeqCst);
            SetEvent(e);
            Ok(())
        };
        if !v.Value.is_null() {
            UnmapViewOfFile(v);
        }
        if !e.is_null() {
            CloseHandle(e);
        }
        CloseHandle(h);
        r
    }
}
