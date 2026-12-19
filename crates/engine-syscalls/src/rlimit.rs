//! Per-process resource limits (getrlimit/setrlimit/prlimit64, /proc/self/limits).
//! One guest process per OS process, so the table is process-global; fork carries it
//! (fork.rs `save`/`load`) and execve keeps it, like Linux.
//! Defaults = what a container gets on a stock Docker host (containerd's unit:
//! LimitNOFILE/NPROC/CORE=infinity; kernel defaults for the rest).
//! shortcut: only RLIMIT_NOFILE is enforced (fd table); CPU/FSIZE/AS/NPROC are stored
//! and reported, until Stage 4 job objects.
use crate::R;
use engine_abi::Rlimit;
use engine_abi::errno::*;
use std::sync::Mutex;

pub const NLIMITS: usize = 16;
pub const NOFILE: usize = 7;
/// fs.nr_open: the highest RLIMIT_NOFILE anyone may set.
pub const NR_OPEN: u64 = 1 << 20;
const INF: u64 = u64::MAX;
const CAP_SYS_RESOURCE: u64 = 1 << 24;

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
    l(NR_OPEN, NR_OPEN), // NOFILE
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
pub fn set(res: u64, new: Rlimit, cap_eff: u64) -> R<()> {
    let mut t = LIMITS.lock().unwrap();
    let old = t.get_mut(res as usize).ok_or(EINVAL)?;
    check(old, &new, cap_eff, res as usize)?;
    *old = new;
    Ok(())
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
    let mut t = LIMITS.lock().unwrap();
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
    let t = *LIMITS.lock().unwrap();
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
