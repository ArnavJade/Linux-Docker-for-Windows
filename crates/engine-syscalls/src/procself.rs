//! /proc/<pid> files that need more than `vfs::ProcInfo`: fdinfo, auxv, io, ns, the files a
//! process can write, and the memory of a process (/proc/<pid>/mem, process_vm_readv).
use crate::proctab::{self, Info};
use crate::vfs::{FileKind, VNode};
use crate::{Flow, Process, R, guest};
use engine_abi::Iovec;
use engine_abi::errno::*;
use engine_abi::flags::{O_CLOEXEC, PROT_READ, PROT_WRITE};
use std::sync::atomic::Ordering::SeqCst;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Threading::*;

const PAGE: usize = 4096;
const CAP_SYS_PTRACE: u32 = 19;
const CAP_SYS_RESOURCE: u32 = 24;

/// Files of /proc/<pid> that every process has and that `node` makes.
pub const NAMES: [(&str, u8); 18] = [
    ("clear_refs", 8),
    ("coredump_filter", 8),
    ("cpuset", 8),
    ("gid_map", 8),
    ("io", 8),
    ("loginuid", 8),
    ("mem", 8),
    ("ns", 4),
    ("oom_adj", 8),
    ("oom_score", 8),
    ("oom_score_adj", 8),
    ("pagemap", 8),
    ("projid_map", 8),
    ("schedstat", 8),
    ("sessionid", 8),
    ("setgroups", 8),
    ("uid_map", 8),
    ("wchan", 8),
];

/// Namespaces and the inode numbers a Linux host gives its first ones.
const NS: [(&str, &str, u32); 10] = [
    ("cgroup", "cgroup", 4026531835),
    ("ipc", "ipc", 4026531839),
    ("mnt", "mnt", 4026531841),
    ("net", "net", 4026531840),
    ("pid", "pid", 4026531836),
    ("pid_for_children", "pid", 4026531836),
    ("time", "time", 4026531834),
    ("time_for_children", "time", 4026531834),
    ("user", "user", 4026531837),
    ("uts", "uts", 4026531838),
];

/// /proc/<pid>/`tail` of the process in row `i`. `host` names the container, which has
/// namespaces of its own (but the user and time ones).
pub fn node(tail: &[&[u8]], i: &Info, host: &[u8]) -> Option<VNode> {
    let s = match tail {
        [b"clear_refs" | b"mem" | b"pagemap"] => String::new(),
        [b"coredump_filter"] => format!("{:08x}\n", i.coredump),
        [b"cpuset"] => "/\n".into(),
        [b"uid_map" | b"gid_map" | b"projid_map"] => "         0          0 4294967295\n".into(),
        [b"setgroups"] => "allow\n".into(),
        [b"io"] => io(i.winpid),
        [b"loginuid" | b"sessionid"] => u32::MAX.to_string(),
        [b"oom_adj"] => format!("{}\n", i.oom * 17 / 1000),
        [b"oom_score_adj"] => format!("{}\n", i.oom),
        // shortcut: what a process with no memory of its own has
        [b"oom_score"] => format!("{}\n", (1000 + i.oom) * 2 / 3),
        [b"schedstat"] => "0 0 0\n".into(),
        [b"wchan"] => "0".into(),
        [b"children"] => proctab::list()
            .iter()
            .filter(|c| c.ppid == i.pid && c.pid != i.pid)
            .map(|c| format!("{} ", c.pid))
            .collect(),
        [b"ns"] => {
            let names = NS.iter().map(|n| (n.0.as_bytes().to_vec(), 10));
            return Some(VNode::Dir(names.collect()));
        }
        [b"ns", n] => {
            let (_, kind, first) = NS.iter().find(|x| x.0.as_bytes() == *n)?;
            let own = host
                .iter()
                .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(*b as u32));
            let ino = match *kind {
                "user" | "time" => *first,
                _ => 4026532000 + own % 20_000 * 8 + (first & 7),
            };
            return Some(VNode::Symlink(format!("{kind}:[{ino}]").into_bytes()));
        }
        _ => return None,
    };
    Some(VNode::File(s.into_bytes()))
}

/// Permission bits of the file /proc/<path>.
pub fn mode(path: &[u8]) -> u32 {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(&[]);
    if path.starts_with(b"/proc/sys/") {
        return 0o644;
    }
    if owner_of(path).is_none() {
        return 0o444;
    }
    match name {
        b"clear_refs" => 0o200,
        b"mem" => 0o600,
        b"auxv" | b"environ" | b"io" => 0o400,
        b"comm" | b"coredump_filter" | b"gid_map" | b"loginuid" | b"oom_adj" | b"oom_score_adj"
        | b"projid_map" | b"setgroups" | b"uid_map" => 0o644,
        _ => 0o444,
    }
}

/// The process whose /proc/<pid>/... `path` is.
pub fn owner_of(path: &[u8]) -> Option<u32> {
    let pid = path.strip_prefix(b"/proc/")?.split(|&b| b == b'/').next()?;
    std::str::from_utf8(pid).ok()?.parse().ok()
}

/// The process whose memory the file is.
pub fn mem_of(path: &[u8]) -> Option<u32> {
    path.ends_with(b"/mem").then(|| owner_of(path)).flatten()
}

/// A read of /proc/<pid>/pagemap: 8 bytes for each page, bit 63 = in memory. The page frame
/// numbers are 0, as for everyone without CAP_SYS_ADMIN.
/// shortcut: of the own process only.
pub fn pagemap(p: &Process, path: &[u8], at: u64, buf: &mut [u8]) -> R<usize> {
    if !at.is_multiple_of(8) || !buf.len().is_multiple_of(8) {
        return Err(EINVAL);
    }
    if owner_of(path) != Some(p.pid) {
        return Err(EPERM);
    }
    let end = (1 << 47) / PAGE as u64 * 8;
    let n = (buf.len() as u64).min(end.saturating_sub(at)) as usize;
    for (i, b) in buf[..n].chunks_mut(8).enumerate() {
        let page = (at / 8 + i as u64) * PAGE as u64;
        let there = p.mem.residency(page, page + PAGE as u64);
        let there = there.is_ok_and(|r| r[0] != 0);
        b.copy_from_slice(&((there as u64) << 63).to_le_bytes());
    }
    Ok(n)
}

fn io(winpid: u32) -> String {
    let mut c = IO_COUNTERS::default();
    // SAFETY: query-only handle closed before return; the out-pointer is a local.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, winpid);
        if !h.is_null() {
            GetProcessIoCounters(h, &mut c);
            CloseHandle(h);
        }
    }
    let (r, w) = (c.ReadTransferCount, c.WriteTransferCount);
    format!(
        "rchar: {r}\nwchar: {w}\nsyscr: {}\nsyscw: {}\nread_bytes: {r}\nwrite_bytes: {w}\n\
         cancelled_write_bytes: 0\n",
        c.ReadOperationCount, c.WriteOperationCount
    )
}

/// The auxiliary vector as the program got it.
pub fn auxv(p: &Process) -> Vec<u8> {
    let at = p.attrs.auxv.load(SeqCst);
    let mut out = Vec::new();
    while out.len() < 64 * 16 {
        let mut e = [0u8; 16];
        if guest::read(&p.mem, at + out.len() as u64, &mut e).is_err() {
            break;
        }
        out.extend_from_slice(&e);
        if e[..8] == [0; 8] {
            break;
        }
    }
    out
}

/// /proc/self/fdinfo/<fd>
pub fn fdinfo(p: &Process, fd: i32) -> Option<String> {
    let (f, cloexec) = {
        let t = p.fds.lock().unwrap();
        let e = t.fds.get(usize::try_from(fd).ok()?)?.as_ref()?;
        (e.file.clone(), e.cloexec)
    };
    // without O_CREAT, O_EXCL, O_NOCTTY and O_TRUNC, which only open looks at
    let flags = f.flags.load(SeqCst) & !0o1700 | if cloexec { O_CLOEXEC } else { 0 };
    let pos = if f.seekable() {
        *f.pos.lock().unwrap()
    } else {
        0
    };
    let ino = p.fstat_file(&f).st_ino;
    let mut s = format!("pos:\t{pos}\nflags:\t0{flags:o}\nmnt_id:\t1\nino:\t{ino}\n");
    s += &match &f.kind {
        FileKind::EventFd(e) => format!(
            "eventfd-count: {:16x}\neventfd-id: {ino}\neventfd-semaphore: {}\n",
            e.count(),
            e.semaphore as u8
        ),
        FileKind::SignalFd(m) => format!("sigmask:\t{:016x}\n", m.load(SeqCst)),
        FileKind::TimerFd(t) => {
            let ready = t.ready() as u8;
            let (value, every) = t.get();
            let ts = |d: std::time::Duration| format!("({}, {})", d.as_secs(), d.subsec_nanos());
            format!(
                "clockid: {}\nticks: {ready}\nsettime flags: 00\nit_value: {}\nit_interval: {}\n",
                t.clock,
                ts(value),
                ts(every)
            )
        }
        FileKind::PidFd(q) => {
            let pid = proctab::get(q.pid).map_or(-1, |_| q.pid as i32);
            format!("Pid:\t{pid}\nNSpid:\t{pid}\n")
        }
        FileKind::Epoll(e) => (e.interest.lock().unwrap().iter())
            .map(|(fd, i)| {
                format!(
                    "tfd: {fd:8} events: {:8x} data: {:16x}  pos:0 ino:0 sdev:0\n",
                    i.events, i.data
                )
            })
            .collect(),
        FileKind::Inotify(i) => i.fdinfo(),
        _ => String::new(),
    };
    Some(s)
}

/// ptrace_may_access: the target is ours in every id, or CAP_SYS_PTRACE; root's Docker
/// container has no such capability but all processes there have its ids.
pub(crate) fn may_access(p: &Process, i: &Info) -> bool {
    let c = p.cred.lock().unwrap();
    i.pid == p.pid
        || [i.uid, i.ruid, i.suid] == [c.uid[0]; 3] && i.gid == c.gid[0]
        || c.cap(CAP_SYS_PTRACE)
}

/// A write to the /proc file `path`.
pub fn write(path: &[u8], b: &[u8], at: u64) -> R<usize> {
    let (Some(pid), Some(p)) = (owner_of(path), crate::inotify::process()) else {
        return Err(EIO);
    };
    if mem_of(path).is_some() {
        return match write_mem(&p, pid, at, b)? {
            0 if !b.is_empty() => Err(EIO),
            n => Ok(n),
        };
    }
    let parts: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    let text = || -> R<i64> {
        let t = std::str::from_utf8(b).map_err(|_| EINVAL)?;
        t.trim_end_matches('\0').trim().parse().map_err(|_| EINVAL)
    };
    match *parts.last().unwrap() {
        b"comm" => {
            if pid != p.pid {
                return Err(EINVAL);
            }
            let tid = match parts[..] {
                [_, _, _, b"task", t, _] => {
                    std::str::from_utf8(t).ok().and_then(|t| t.parse().ok())
                }
                _ => None,
            };
            let name = b.split(|&c| c == 0).next().unwrap_or(&[]);
            p.set_comm(tid.unwrap_or(pid), &name[..name.len().min(15)]);
        }
        b"coredump_filter" => {
            let t = std::str::from_utf8(b).map_err(|_| EINVAL)?;
            let t = t.trim_end_matches('\0').trim();
            let v = match t.strip_prefix("0x") {
                Some(h) => u32::from_str_radix(h, 16),
                None => t.parse(),
            };
            proctab::set_coredump(pid, v.map_err(|_| EINVAL)? & 0x1ff);
        }
        n @ (b"oom_score_adj" | b"oom_adj") => {
            let v = match (n, text()?) {
                (b"oom_score_adj", v @ -1000..=1000) => v,
                (b"oom_adj", v @ -17..=15) => v * 1000 / 17,
                _ => return Err(EINVAL),
            };
            // shortcut: 0 is the floor; Linux remembers the lowest value ever set with
            // the capability
            if v < 0 && !p.cred.lock().unwrap().cap(CAP_SYS_RESOURCE) {
                return Err(EACCES);
            }
            proctab::set_oom(pid, v as i32);
        }
        b"clear_refs" => {}
        b"uid_map" | b"gid_map" | b"projid_map" | b"setgroups" | b"loginuid" => return Err(EPERM),
        _ => return Err(EINVAL),
    }
    Ok(b.len())
}

/// Copies `n` bytes with `one(done, len)`, page by page where the whole does not work, and
/// says how many there were.
fn pages(addr: u64, n: usize, mut one: impl FnMut(usize, usize) -> bool) -> usize {
    if one(0, n) {
        return n;
    }
    let mut done = 0;
    while done < n {
        let len = (PAGE - (addr as usize + done) % PAGE).min(n - done);
        if !one(done, len) {
            break;
        }
        done += len;
    }
    done
}

/// `f` with a handle of process `pid` of the container. ESRCH if it has ended, EPERM if
/// the caller may not touch it.
/// shortcut: the target's own table says which of its pages belong to the guest, and is not
/// asked; until it is, a wrong address reaches the engine's memory there as well.
pub(crate) fn with_process<T>(
    p: &Process,
    pid: u32,
    access: u32,
    f: impl FnOnce(HANDLE) -> T,
) -> R<T> {
    let i = proctab::get(pid).filter(|i| !i.zombie()).ok_or(ESRCH)?;
    if !may_access(p, &i) {
        return Err(EPERM);
    }
    // SAFETY: the handle is closed below, after its last use.
    let h = unsafe { OpenProcess(access, 0, i.winpid) };
    if h.is_null() {
        return Err(ESRCH);
    }
    let r = f(h);
    // SAFETY: opened above.
    unsafe { CloseHandle(h) };
    Ok(r)
}

/// Memory of process `pid` from `addr` on, up to its first hole.
pub fn read_mem(p: &Process, pid: u32, addr: u64, out: &mut [u8]) -> R<usize> {
    if pid == p.pid {
        let n = guest::usable(&p.mem, addr, out.len(), PROT_READ).unwrap_or(0);
        return Ok(guest::read(&p.mem, addr, &mut out[..n]).map_or(0, |_| n));
    }
    let n = out.len();
    with_process(p, pid, PROCESS_VM_READ, |h| {
        pages(addr, n, |at, len| {
            let to = out[at..at + len].as_mut_ptr();
            // SAFETY: `to` has room for `len` bytes; the source is checked by the OS.
            0 != unsafe {
                ReadProcessMemory(
                    h,
                    (addr + at as u64) as _,
                    to.cast(),
                    len,
                    std::ptr::null_mut(),
                )
            }
        })
    })
}

/// See `read_mem`.
pub fn write_mem(p: &Process, pid: u32, addr: u64, b: &[u8]) -> R<usize> {
    if pid == p.pid {
        let n = guest::usable(&p.mem, addr, b.len(), PROT_WRITE).unwrap_or(0);
        return Ok(guest::write(&p.mem, addr, &b[..n]).map_or(0, |_| n));
    }
    let access = PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
    with_process(p, pid, access, |h| {
        pages(addr, b.len(), |at, len| {
            let from = b[at..at + len].as_ptr();
            // SAFETY: `from` has `len` bytes; the destination is checked by the OS.
            0 != unsafe {
                WriteProcessMemory(
                    h,
                    (addr + at as u64) as _,
                    from.cast(),
                    len,
                    std::ptr::null_mut(),
                )
            }
        })
    })
}

/// process_vm_readv (310) and process_vm_writev (311).
pub fn vm_rw(p: &Process, a: [u64; 6], to_remote: bool) -> R<Flow> {
    let [pid, lv, ln, rv, rn, flags] = a;
    if flags != 0 {
        return Err(EINVAL);
    }
    let total = |v: &[Iovec]| v.iter().map(|i| i.iov_len).sum::<u64>();
    let local = crate::files::iovecs(&p.mem, lv, ln)?;
    if total(&local) == 0 {
        return Ok(Flow::Ret(0));
    }
    let remote = crate::files::iovecs(&p.mem, rv, rn)?;
    if total(&remote) == 0 {
        return Ok(Flow::Ret(0));
    }
    proctab::get(pid as u32)
        .filter(|i| !i.zombie())
        .ok_or(ESRCH)?;
    let mut done = 0u64;
    let (mut l, mut r) = (local.into_iter(), remote.into_iter());
    let (mut here, mut there) = (Iovec::default(), Iovec::default());
    loop {
        while here.iov_len == 0 {
            match l.next() {
                Some(v) => here = v,
                None => return Ok(Flow::Ret(done)),
            }
        }
        while there.iov_len == 0 {
            match r.next() {
                Some(v) => there = v,
                None => return Ok(Flow::Ret(done)),
            }
        }
        let want = here.iov_len.min(there.iov_len).min(1 << 20) as usize;
        let mut buf = vec![0u8; want];
        // up to the first hole of the source, then of the destination
        let n = if to_remote {
            let n = guest::usable(&p.mem, here.iov_base, want, PROT_READ).unwrap_or(0);
            let n = guest::read(&p.mem, here.iov_base, &mut buf[..n]).map_or(0, |_| n);
            write_mem(p, pid as u32, there.iov_base, &buf[..n])?
        } else {
            let n = read_mem(p, pid as u32, there.iov_base, &mut buf)?;
            let n = guest::usable(&p.mem, here.iov_base, n, PROT_WRITE).unwrap_or(0);
            guest::write(&p.mem, here.iov_base, &buf[..n]).map_or(0, |_| n)
        };
        done += n as u64;
        if n < want {
            return if done > 0 {
                Ok(Flow::Ret(done))
            } else {
                Err(EFAULT)
            };
        }
        for v in [&mut here, &mut there] {
            v.iov_base += n as u64;
            v.iov_len -= n as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn paths_and_modes() {
        assert_eq!(super::owner_of(b"/proc/12/task/13/comm"), Some(12));
        assert_eq!(super::owner_of(b"/proc/meminfo"), None);
        assert_eq!(super::mem_of(b"/proc/12/mem"), Some(12));
        assert_eq!(super::mode(b"/proc/12/task/13/comm"), 0o644);
        assert_eq!(super::mode(b"/proc/stat"), 0o444);
    }

    #[test]
    fn a_copy_stops_at_the_first_bad_page() {
        // from 0x1ff0 on, the page at 0x3000 is missing
        let n = super::pages(0x1ff0, 0x3000, |at, len| at + len <= 0x1010);
        assert_eq!(n, 0x1010);
    }
}
