//! Per-process resource limits (getrlimit/setrlimit/prlimit64, /proc/self/limits).
//! One guest process per OS process, so the table is process-global; fork carries it
//! (fork.rs `save`/`load`) and execve keeps it, like Linux.
//! Defaults = what a container gets on a stock Docker host (containerd's unit:
//! LimitNOFILE/NPROC/CORE=infinity; kernel defaults for the rest).
//! Enforced: NOFILE (fd table), FSIZE (vfs write / truncate), AS + DATA (engine-cpu
//! mem.rs, fed through `apply`), NPROC (fork/clone), CPU (`start`'s watcher thread).
//! shortcut: STACK, RSS, MEMLOCK, ... are stored and reported only.
use crate::Process;
use crate::guest::{read_val, write_val};
use crate::sys::ok;
use crate::{Flow, R};
use engine_abi::Rlimit;
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub const NLIMITS: usize = 16;
pub const NOFILE: usize = 7;
const CPU: usize = 0;
const FSIZE: usize = 1;
const DATA: usize = 2;
const NPROC: usize = 6;
const AS: usize = 9;
const SIGXCPU: u32 = 24;
const SIGXFSZ: u32 = 25;
/// fs.nr_open: the highest RLIMIT_NOFILE anyone may set.
pub const NR_OPEN: u64 = 1 << 20;
const INF: u64 = u64::MAX;
const CAP_SYS_RESOURCE: u64 = 1 << 24;
const CAP_SYS_ADMIN: u64 = 1 << 21;

const fn l(cur: u64, max: u64) -> Rlimit {
    Rlimit {
        rlim_cur: cur,
        rlim_max: max,
    }
}

pub const DEFAULTS: [Rlimit; NLIMITS] = [
    l(INF, INF),         // CPU
    l(INF, INF),         // FSIZE
    l(INF, INF),         // DATA
    l(8 << 20, INF),     // STACK
    l(INF, INF),         // CORE
    l(INF, INF),         // RSS
    l(INF, INF),         // NPROC
    l(1024, 512 << 10),  // NOFILE: Docker's of today; older ones gave NR_OPEN
    l(8 << 20, 8 << 20), // MEMLOCK
    l(INF, INF),         // AS
    l(INF, INF),         // LOCKS
    l(63438, 63438),     // SIGPENDING
    l(819200, 819200),   // MSGQUEUE
    l(0, 0),             // NICE
    l(0, 0),             // RTPRIO
    l(INF, INF),         // RTTIME
];

static LIMITS: Mutex<[Rlimit; NLIMITS]> = Mutex::new(DEFAULTS);

pub fn get(res: u64) -> R<Rlimit> {
    LIMITS
        .lock()
        .unwrap()
        .get(res as usize)
        .copied()
        .ok_or(EINVAL)
}

/// setrlimit rules: soft <= hard, raising the hard limit needs CAP_SYS_RESOURCE,
/// NOFILE never above nr_open.
pub fn set(res: u64, new: Rlimit, cap_eff: u64) -> R<Rlimit> {
    let mut t = LIMITS.lock().unwrap();
    let old = t.get_mut(res as usize).ok_or(EINVAL)?;
    check(old, &new, cap_eff, res as usize)?;
    let was = std::mem::replace(old, new);
    drop(t);
    apply();
    Ok(was)
}

/// Limit `res` in the `save` of another process.
pub fn of(saved: &[u8], res: u64) -> R<Rlimit> {
    let mut t = DEFAULTS;
    parse(saved, &mut t);
    t.get(res as usize).copied().ok_or(EINVAL)
}

/// Publishes the AS/DATA soft limits to the memory manager.
pub fn apply() {
    let t = *LIMITS.lock().unwrap();
    engine_cpu::mem::AS_LIMIT.store(t[AS].rlim_cur, Ordering::Relaxed);
    engine_cpu::mem::DATA_LIMIT.store(t[DATA].rlim_cur, Ordering::Relaxed);
}

/// Run after every limit change or fork-child setup: memory limits + the CPU watcher.
pub fn start(p: &Arc<Process>) {
    apply();
    static WATCH: AtomicBool = AtomicBool::new(false);
    if get(CPU as u64).is_ok_and(|r| r.rlim_cur != INF) && !WATCH.swap(true, Ordering::SeqCst) {
        let weak = Arc::downgrade(p);
        std::thread::spawn(move || {
            let mut last = None;
            // shortcut: polls every 100 ms, so SIGXCPU/SIGKILL are up to 100 ms late.
            while let Some(p) = weak.upgrade() {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let r = get(CPU as u64).unwrap();
                if r.rlim_cur == INF {
                    WATCH.store(false, Ordering::SeqCst);
                    return;
                }
                let t = crate::rusage::cpu_secs();
                if t >= r.rlim_max {
                    p.raise(crate::signal::SigInfo::user(crate::signal::SIGKILL, 0));
                } else if t >= r.rlim_cur && last != Some(t) {
                    last = Some(t); // Linux: at the soft limit, then once per second
                    p.raise(crate::signal::SigInfo::user(SIGXCPU, 0));
                }
            }
        });
    }
}

/// RLIMIT_SIGPENDING soft limit.
pub fn sigpending() -> u64 {
    LIMITS.lock().unwrap()[11].rlim_cur
}

/// RLIMIT_FSIZE soft limit.
pub fn fsize() -> u64 {
    LIMITS.lock().unwrap()[FSIZE].rlim_cur
}

/// A regular file would grow to `end` bytes: Err(EFBIG) + SIGXFSZ to this thread past the limit.
pub fn check_fsize(end: u64) -> R<()> {
    if end > fsize() {
        crate::signal::raise_thread(SIGXFSZ);
        return Err(EFBIG);
    }
    Ok(())
}

/// fork/clone: EAGAIN when the caller's real uid already runs >= RLIMIT_NPROC tasks,
/// unless it is root or holds CAP_SYS_ADMIN or CAP_SYS_RESOURCE.
pub fn check_nproc(p: &Process) -> R<()> {
    let lim = LIMITS.lock().unwrap()[NPROC].rlim_cur;
    let (uid, caps) = {
        let c = p.cred.lock().unwrap();
        (c.uid[1], c.caps.eff)
    };
    if lim == INF || uid == 0 || caps & (CAP_SYS_ADMIN | CAP_SYS_RESOURCE) != 0 {
        return Ok(());
    }
    let n: u64 = crate::proctab::list()
        .iter()
        .filter(|i| i.uid == uid)
        .map(|i| i.threads.max(1) as u64)
        .sum();
    if n >= lim { Err(EAGAIN) } else { Ok(()) }
}

fn check(old: &Rlimit, new: &Rlimit, cap_eff: u64, res: usize) -> R<()> {
    if new.rlim_cur > new.rlim_max {
        return Err(EINVAL);
    }
    if new.rlim_max > old.rlim_max && cap_eff & CAP_SYS_RESOURCE == 0 {
        return Err(EPERM);
    }
    if res == NOFILE && new.rlim_max > NR_OPEN {
        return Err(EPERM);
    }
    Ok(())
}

/// Lowest fd number that is too high (RLIMIT_NOFILE soft limit).
pub fn nofile() -> usize {
    LIMITS.lock().unwrap()[NOFILE].rlim_cur.min(NR_OPEN) as usize
}

/// fork snapshot: 32 little-endian u64.
pub fn save() -> Vec<u8> {
    let t = LIMITS.lock().unwrap();
    t.iter()
        .flat_map(|r| [r.rlim_cur, r.rlim_max])
        .flat_map(u64::to_le_bytes)
        .collect()
}

pub fn load(b: &[u8]) {
    parse(b, &mut LIMITS.lock().unwrap());
}

fn parse(b: &[u8], t: &mut [Rlimit; NLIMITS]) {
    for (r, c) in t.iter_mut().zip(b.as_chunks::<16>().0) {
        let (lo, hi) = c.split_at(8);
        *r = l(
            u64::from_le_bytes(lo.try_into().unwrap()),
            u64::from_le_bytes(hi.try_into().unwrap()),
        );
    }
}

/// /proc/<pid>/limits in the kernel's layout.
pub fn proc_limits() -> String {
    format_limits(&save())
}

/// The same of another process, from its `save`.
pub fn format_limits(saved: &[u8]) -> String {
    const ROWS: [(&str, &str); NLIMITS] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let mut t = DEFAULTS;
    parse(saved, &mut t);
    let n = |v: u64| {
        if v == INF {
            "unlimited".to_string()
        } else {
            v.to_string()
        }
    };
    let mut s = format!(
        "{:<25} {:<20} {:<20} {:<10}\n",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    );
    for ((name, unit), r) in ROWS.iter().zip(t) {
        s += &format!("{name:<25} {:<20} {:<20} ", n(r.rlim_cur), n(r.rlim_max));
        s += &if unit.is_empty() {
            "\n".to_string()
        } else {
            format!("{unit:<10}\n")
        };
    }
    s
}

/// Sets one of this process's limits, for itself or for another that may.
pub(crate) fn set_limit(
    p: &Arc<Process>,
    res: u64,
    new: engine_abi::Rlimit,
    caps: u64,
) -> R<engine_abi::Rlimit> {
    let was = crate::rlimit::set(res, new, caps)?;
    crate::proctab::update(p);
    crate::rlimit::start(p);
    Ok(was)
}

/// prlimit64/getrlimit/setrlimit on this process; `pid` 0 = self.
pub(crate) fn prlimit(p: &Arc<Process>, pid: u32, res: u64, new: u64, old: u64) -> R<Flow> {
    let new = match new {
        0 => None,
        a => Some(read_val(&p.mem, a)?),
    };
    let mine = pid == 0 || pid == p.pid || p.gthreads.lock().unwrap().contains_key(&pid);
    let cur = if mine {
        let cur = crate::rlimit::get(res)?;
        if let Some(new) = new {
            let caps = p.cred.lock().unwrap().caps.eff;
            set_limit(p, res, new, caps)?;
        }
        cur
    } else {
        let i = crate::proctab::get(pid).ok_or(ESRCH)?;
        let caps = {
            let c = p.cred.lock().unwrap();
            let same = [i.uid, i.ruid, i.suid] == [c.uid[0]; 3] && i.gid == c.gid[0];
            if !same && !c.cap(24) {
                return Err(EPERM); // no CAP_SYS_RESOURCE over someone else's process
            }
            c.caps.eff
        };
        match new {
            Some(new) => crate::procask::set_limit(&p.hostname, pid, res, new, caps)?,
            None => {
                let saved = crate::proctab::files(pid).ok_or(ESRCH)?.limits;
                crate::rlimit::of(&saved, res)?
            }
        }
    };
    if old != 0 {
        write_val(&p.mem, old, &cur)?;
    }
    ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_rules() {
        let old = l(1024, 4096);
        assert_eq!(check(&old, &l(4096, 4096), 0, NOFILE), Ok(()));
        assert_eq!(check(&old, &l(10, 5), 0, NOFILE), Err(EINVAL));
        assert_eq!(check(&old, &l(10, 8192), 0, NOFILE), Err(EPERM));
        assert_eq!(check(&old, &l(10, 8192), CAP_SYS_RESOURCE, NOFILE), Ok(()));
        assert_eq!(
            check(&old, &l(10, NR_OPEN + 1), CAP_SYS_RESOURCE, NOFILE),
            Err(EPERM)
        );
        assert_eq!(check(&old, &l(10, 100), 0, 3), Ok(()));
    }

    #[test]
    fn limits_layout() {
        let s = proc_limits();
        let mut lines = s.lines();
        assert_eq!(
            lines.next().unwrap(),
            "Limit                     Soft Limit           Hard Limit           Units     "
        );
        assert_eq!(
            lines.nth(3).unwrap(),
            "Max stack size            8388608              unlimited            bytes     "
        );
        assert_eq!(s.lines().count(), 17);
    }
}
