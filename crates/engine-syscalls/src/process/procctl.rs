//! Per-process settings (prctl, personality, arch_prctl).
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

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
