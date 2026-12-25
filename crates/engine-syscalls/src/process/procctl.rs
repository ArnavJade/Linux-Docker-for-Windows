//! Per-process settings (prctl, personality, arch_prctl).
use crate::Process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Settings a process keeps (and, unless said otherwise, hands to its fork children
/// in the fork snapshot).
pub struct Attrs {
    /// PR_SET_DUMPABLE; execve sets it again.
    pub dumpable: AtomicBool,
    /// personality(2)
    pub persona: AtomicU32,
    /// PR_SET_TIMERSLACK: the value and the default. Only read back.
    pub slack: [AtomicU64; 2],
    /// PR_SET_THP_DISABLE: only read back. shortcut: not inherited
    pub no_thp: AtomicBool,
    /// Where execve put the auxiliary vector.
    pub auxv: AtomicU64,
}

impl Default for Attrs {
    fn default() -> Attrs {
        Attrs {
            dumpable: true.into(),
            persona: 0.into(),
            slack: [50_000.into(), 50_000.into()],
            no_thp: false.into(),
            auxv: 0.into(),
        }
    }
}

/// PR_SET_PDEATHSIG: a thread waits for the parent process to exit, then sends
/// the signal to ourselves through our own mailbox (same path as kill()).
/// shortcut: Linux fires when the parent *thread* that forked us exits; we
/// watch the whole parent process (they differ only for multi-threaded parents).
pub(crate) fn watch_parent_death(p: &Arc<Process>) {
    use engine_vfs::peer;
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    let Some(parent) = crate::proctab::get(crate::proctab::ppid(p)) else {
        return;
    };
    let Some(h) = peer::open(parent.winpid, peer::WAIT) else {
        return; // already gone: Linux does not signal retroactively
    };
    let weak = Arc::downgrade(p);
    std::thread::spawn(move || {
        let h = h; // all of it, not the bare handle
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(h.0, INFINITE) };
        if let Some(p) = weak.upgrade() {
            let sig = p.pdeathsig.load(Ordering::SeqCst);
            if sig != 0 {
                let _ = crate::sigbox::send(&p, p.pid, sig);
            }
        }
    });
}
