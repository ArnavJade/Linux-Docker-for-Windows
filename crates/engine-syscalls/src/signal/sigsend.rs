//! kill(2), tkill, tgkill, rt_sig[tg]queueinfo and pidfd_send_signal: who may signal
//! whom, and how it reaches a process or thread of this or another process.
use crate::signal::{SIGCONT, SigInfo};
use crate::sys::ok;
use crate::vfs::FileKind;
use crate::vfs::OpenFile;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

const CAP_KILL: u32 = 5;
const SI_TKILL: i32 = -6;

/// The signal a sender of this process makes (SI_USER).
fn user(p: &Process, sig: u32) -> SigInfo {
    SigInfo {
        uid: p.cred.lock().unwrap().uid[0],
        ..SigInfo::user(sig, p.pid)
    }
}

/// kill(2): the sender's real or effective uid must be the target's real or saved uid;
/// SIGCONT may go anywhere in the session.
fn may_signal(p: &Process, t: &crate::proctab::Info, sig: u32) -> R<()> {
    let c = p.cred.lock().unwrap();
    let same = c.uid[..2].iter().any(|u| *u == t.ruid || *u == t.suid);
    if same || c.cap(CAP_KILL) || sig == SIGCONT && t.sid == crate::proctab::my_ids(p).1 {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// A process-directed signal for this process. Init only gets those it has a handler
/// for, or blocks (sigwait/signalfd): the Linux pid-namespace rule.
fn to_self(p: &Process, info: SigInfo) {
    let sig = info.signo as u32;
    let init_ignores = p.pid == 1
        && sig != 0
        && !p.leader_blocks(sig)
        && p.sig.lock().unwrap().actions[sig as usize].handler == 0;
    if sig != 0 && !init_ignores {
        p.raise(info);
    }
}

/// To process `pid` (signal 0 only checks).
fn to_process(p: &Process, pid: u32, info: SigInfo) -> R<()> {
    // the number of a thread stands for its process here
    // shortcut: only for our own threads, others' are not in the process table
    if pid == p.pid || p.gthreads.lock().unwrap().contains_key(&pid) {
        to_self(p, info);
        return Ok(());
    }
    let sig = info.signo as u32;
    if let Some(t) = crate::proctab::get(pid) {
        may_signal(p, &t, sig)?;
        if t.zombie() {
            return Ok(());
        }
    }
    // a child whose mailbox could not be made is ended the old way
    crate::sigbox::post_info(&p.hostname, pid, info)
        .or_else(|e| crate::fork::kill_child(p, pid, sig as u64).map_err(|_| e))
}

/// F_SETOWN and F_SETSIG of an open file.
#[derive(Default)]
pub struct Sigio {
    /// F_OWNER_TID 0, F_OWNER_PID 1, F_OWNER_PGRP 2; the id (0 = nobody).
    pub kind: AtomicU32,
    pub id: AtomicU32,
    /// 0 = SIGIO, without a siginfo.
    pub sig: AtomicU32,
    /// The descriptor O_ASYNC was set through, for si_fd.
    fd: AtomicU32,
    watched: AtomicBool,
}

impl Sigio {
    /// F_SETOWN[_EX]: id 0 = nobody.
    pub fn own(&self, p: &Process, kind: u32, id: u32) -> R<()> {
        let there = match kind {
            _ if id == 0 => true,
            2 => crate::proctab::list().iter().any(|i| i.pgid == id),
            _ => {
                id == p.pid
                    || p.gthreads.lock().unwrap().contains_key(&id)
                    || crate::proctab::get(id).is_some()
            }
        };
        if !there {
            return Err(ESRCH);
        }
        self.kind.store(kind, SeqCst);
        self.id.store(id, SeqCst);
        Ok(())
    }
}

pub const O_ASYNC: u32 = 0x2000;

/// Signals the owner of `f` when input comes up, for as long as O_ASYNC is set.
/// shortcut: a thread per such file; more data on top of unread data is announced for pipes
/// and eventfds only (elsewhere after a read, too often); nothing for output space.
pub fn watch_async(p: &Arc<Process>, f: &Arc<OpenFile>, fd: u32) {
    if f.flags.load(SeqCst) & O_ASYNC == 0 || f.sigio.watched.swap(true, SeqCst) {
        return;
    }
    f.sigio.fd.store(fd, SeqCst);
    // looked at before fcntl returns: input that comes right after it must count
    let writes = matches!(f.kind, FileKind::Pipe(_) | FileKind::EventFd(_));
    // of those that count their writes only the end is looked at
    let level = move |f: &OpenFile| crate::events::readiness(f, 1) & if writes { !1 } else { !0 };
    let mut was = level(f);
    let mut seen = crate::events::edges_of(f)[0];
    let (p, f) = (Arc::downgrade(p), Arc::downgrade(f));
    std::thread::spawn(move || {
        loop {
            let (p, f) = (p.upgrade()?, f.upgrade()?);
            if f.flags.load(SeqCst) & O_ASYNC == 0 {
                f.sigio.watched.store(false, SeqCst);
                return None::<()>;
            }
            // It can be read empty and written again between two looks.
            let now = crate::events::edges_of(&f)[0];
            let up = level(&f);
            let again = std::mem::replace(&mut seen, now) != now && (up != 0 || writes);
            let sig = f.sigio.sig.load(SeqCst);
            let info = match sig {
                0 => SigInfo {
                    code: crate::timer::SI_KERNEL,
                    ..SigInfo::user(29, 0)
                },
                // POLL_IN; si_band = POLLIN | POLLRDNORM lies where si_pid and si_uid do
                _ => SigInfo {
                    code: 1,
                    status: f.sigio.fd.load(SeqCst) as i32,
                    ..SigInfo::user(sig, 0x41)
                },
            };
            if up != 0 && was == 0 || again {
                tell_owner(&p, &f, info);
            }
            was = up;
            let next = Instant::now() + Duration::from_millis(100);
            if crate::events::readiness(&f, 1) != 0 {
                std::thread::sleep(Duration::from_millis(10));
            } else {
                crate::events::block_on(&f, 1, Some(next));
            }
        }
    });
}

/// `info` to whoever owns `f` (F_SETOWN), if anybody does.
pub(crate) fn tell_owner(p: &Process, f: &OpenFile, info: SigInfo) {
    let id = f.sigio.id.load(SeqCst);
    if id != 0 {
        let _ = match f.sigio.kind.load(SeqCst) {
            0 => to_thread(p, None, id as i32, info, true),
            1 => to_process(p, id, info),
            _ => (crate::proctab::list().iter())
                .filter(|i| i.pgid == id)
                .try_for_each(|i| to_process(p, i.pid, info)),
        };
    }
}

pub fn kill(p: &Process, pid: i32, sig: u64) -> R<u64> {
    if sig > 64 {
        return Err(EINVAL);
    }
    let info = user(p, sig as u32);
    if pid > 0 {
        return to_process(p, pid as u32, info).map(|_| 0);
    }
    if pid == i32::MIN {
        return Err(ESRCH);
    }
    // 0 = own group, -1 = every process but init and self, -N = group N.
    let my_pgid = crate::proctab::my_ids(p).0;
    let want = |i: &crate::proctab::Info| match pid {
        0 => i.pgid == my_pgid,
        -1 => i.pid != 1 && i.pid != p.pid,
        _ => i.pgid == pid.unsigned_abs(),
    };
    let targets: Vec<u32> = crate::proctab::list()
        .iter()
        .filter(|i| want(i))
        .map(|i| i.pid)
        .collect();
    if targets.is_empty() && pid != -1 {
        return Err(ESRCH);
    }
    let mut sent = targets.is_empty();
    for t in targets {
        sent |= to_process(p, t, info) != Err(EPERM);
    }
    if sent { Ok(0) } else { Err(EPERM) }
}

/// To thread `tid` (of thread group `tgid`, if given).
/// shortcut: a thread of another process is reached through its process.
fn to_thread(p: &Process, tgid: Option<i32>, tid: i32, info: SigInfo, queued: bool) -> R<()> {
    let tid = tid as u32;
    let sig = info.signo as u32;
    let ours = tid == p.pid || p.gthreads.lock().unwrap().contains_key(&tid);
    let tgid = tgid.map(|t| t as u32);
    if ours && tgid.is_none_or(|t| t == p.pid) {
        if sig != 0 {
            // real-time signals need a queue entry
            if sig >= 32 && crate::rlimit::sigpending() == 0 {
                return Err(EAGAIN);
            }
            let info = if queued {
                info
            } else {
                SigInfo {
                    code: SI_TKILL,
                    ..info
                }
            };
            return p.raise_tid_info(tid, sig, Some(info));
        }
        return Ok(());
    }
    match tgid {
        Some(t) if t == p.pid => Err(ESRCH),
        _ => to_process(p, tgid.unwrap_or(tid), info),
    }
}

pub fn tkill(p: &Process, tgid: Option<i32>, tid: i32, sig: u64) -> R<u64> {
    if tid <= 0 || tgid.is_some_and(|t| t <= 0) || sig > 64 {
        return Err(EINVAL);
    }
    let mut info = user(p, sig as u32);
    // the kernel's own SIGPIPE is SI_USER, tkill is SI_TKILL
    info.code = if sig == 13 { 0 } else { SI_TKILL };
    to_thread(p, tgid, tid, info, true).map(|_| 0)
}

/// The siginfo at `at` for `sig`, sent to thread group `tgid`: the kernel lets nobody
/// else fake its own codes (>= 0) or tkill's.
fn user_info(p: &Process, tgid: u32, sig: u32, at: u64) -> R<SigInfo> {
    let b: [u8; 128] = crate::guest::read_val(&p.mem, at)?;
    let word = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let code = word(8) as i32;
    if (code >= 0 || code == SI_TKILL) && tgid != p.pid {
        return Err(EPERM);
    }
    Ok(SigInfo {
        code,
        uid: word(20),
        value: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ..SigInfo::user(sig, word(16))
    })
}

/// rt_sigqueueinfo(tgid, sig, info) and rt_tgsigqueueinfo(tgid, tid, sig, info).
pub fn queue(p: &Process, tgid: i32, tid: Option<i32>, sig: u64, at: u64) -> R<u64> {
    if sig > 64 || tid.is_some_and(|t| t <= 0 || tgid <= 0) {
        return Err(EINVAL);
    }
    let info = user_info(p, tgid as u32, sig as u32, at)?;
    match tid {
        Some(tid) => to_thread(p, Some(tgid), tid, info, true),
        None => to_process(p, tgid as u32, info),
    }
    .map(|_| 0)
}

/// The process a pidfd names: from pidfd_open, or an open /proc/<pid> directory.
fn pidfd_target(p: &Process, fd: u64) -> R<u32> {
    match &p.fd(fd)?.kind {
        FileKind::PidFd(pf) => Ok(pf.pid),
        FileKind::Dir { comps, .. } => match comps.as_slice() {
            [proc, me] if proc == b"proc" && me == b"self" => Ok(p.pid),
            [proc, n] if proc == b"proc" => std::str::from_utf8(n)
                .ok()
                .and_then(|n| n.parse().ok())
                .ok_or(EBADF),
            _ => Err(EBADF),
        },
        _ => Err(EBADF),
    }
}

pub fn pidfd_send_signal(p: &Process, fd: u64, sig: u64, at: u64, flags: u64) -> R<u64> {
    if flags != 0 || sig > 64 {
        return Err(EINVAL);
    }
    let pid = pidfd_target(p, fd)?;
    let info = if at == 0 {
        user(p, sig as u32)
    } else {
        let info = user_info(p, pid, sig as u32, at)?;
        let b: i32 = crate::guest::read_val(&p.mem, at)?;
        if b != sig as i32 {
            return Err(EINVAL);
        }
        info
    };
    if pid != p.pid && crate::proctab::get(pid).is_none() {
        return Err(ESRCH); // reaped
    }
    to_process(p, pid, info).map(|_| 0)
}

pub(crate) fn sys_tgkill(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    ok(crate::sigsend::tkill(
        p,
        Some(a[0] as i32),
        a[1] as i32,
        a[2],
    )?)
}

pub(crate) fn sys_rt_tgsigqueueinfo(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    ok(crate::sigsend::queue(
        p,
        a[0] as i32,
        Some(a[1] as i32),
        a[2],
        a[3],
    )?)
}
