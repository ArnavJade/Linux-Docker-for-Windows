//! Syscall dispatcher (x86-64 numbers): what static/dynamic musl and glibc programs
//! need to start, do file I/O, fork/exec/wait and use pipes. Threads (CLONE_THREAD),
//! sockets, epoll and signal delivery are later tickets and return ENOSYS for now.
use crate::attr::{UTIME_OMIT, no_owner};
use crate::clock::{SETTABLE, interruptible_sleep, now, read_ts, ts, wake_alarm};
use crate::clone::{clone_thread, clone3};
use crate::futex_call::{futex, futex_waitv};
use crate::guest::{cstr, fill, read_val, slice_mut, write, write_val};
use crate::perm::{MAY_EXEC, MAY_WRITE};
use crate::poll::{leave_rest, wait_ready};
use crate::procctl::watch_parent_death;
use crate::rlimit::prlimit;
use crate::seccomp::{seccomp_filter, seccomp_strict};
use crate::timer::{read_itimerspec, write_itimerspec, write_itimerval};
use crate::vfs::{FileKind, OpenFile, Target, getrandom, join, stat_to_statx};
use crate::{
    CAP_LAST, CAP_SETPCAP, Flow, Process, R, SEC_KEEP_CAPS, SEC_NO_AMBIENT_RAISE, guest, memory,
};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{KSigaction, Sysinfo, Timespec, Timeval, Utsname};
use engine_cpu::ThreadCtx;
use engine_vfs::inode::{Data, Inode};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

// what other files call as crate::sys::NAME
pub(crate) use crate::clock::clock_time;
pub(crate) use crate::futex_call::{futex_wake, robust_exit};
pub(crate) use crate::rlimit::set_limit;
pub(crate) use crate::sigcalls::{restore_mask, swap_mask};
pub(crate) use crate::truncate::{resize, truncate};
pub(crate) use crate::tty::console_size;
pub(crate) use crate::xattr::xattr_node;

pub fn dispatch(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> Flow {
    let text = (p.strace && crate::strace::wanted()).then(|| crate::strace::call(p, nr, &a));
    if let Some(t) = &text
        && matches!(
            nr,
            0 | 7
                | 23
                | 35
                | 43
                | 45
                | 46
                | 47
                | 61
                | 202
                | 230
                | 232
                | 247
                | 270
                | 271
                | 281
                | 288
        )
    {
        // Calls that may block: also log the entry so a hang shows where each thread sits.
        crate::strace::line(p, &format!("{t} ..."));
    }
    let sig = p.strace.then(crate::signal::thread_sig);
    if let Some(s) = &sig {
        s.doing.store(nr + 1, SeqCst);
        s.calls.fetch_add(1, SeqCst);
    }
    let r = call(p, ctx, nr, a);
    if let Some(s) = &sig {
        s.doing.store(0, SeqCst);
    }
    edges(p, nr, &a, &r);
    if let Some(t) = &text {
        crate::strace::line(p, &format!("{t} = {}", crate::strace::result(&r)));
    }
    match r {
        Ok(f) => f,
        // Writing to a broken pipe/socket raises SIGPIPE (not with MSG_NOSIGNAL).
        Err(EPIPE)
            if matches!(nr, 1 | 18 | 20 | 296 | 328 | 40 | 275 | 276 | 278)
                || (nr == 44 || nr == 307) && a[3] & 0x4000 == 0
                || nr == 46 && a[2] & 0x4000 == 0 =>
        {
            crate::signal::raise_thread(13);
            Flow::Ret((-(EPIPE as i64)) as u64)
        }
        Err(e) => Flow::Ret((-(e as i64)) as u64),
    }
}

pub(crate) fn ok(v: impl TryInto<u64>) -> R<Flow> {
    Ok(Flow::Ret(v.try_into().unwrap_or(0)))
}

/// Arms edge-triggered epoll interests again (events.rs): after any read, because programs
/// take a short read for an empty file and wait at once; after a write only if the file was
/// full, else every write would wake the event loop.
fn edges(p: &Process, nr: u64, a: &[u64; 6], r: &R<Flow>) {
    let edge = |fd: u64, side: usize| {
        if let Ok(f) = p.fd(fd) {
            f.edge(side);
        }
    };
    let n = match r {
        Ok(Flow::Ret(n)) => Some(*n),
        Err(EAGAIN | EINPROGRESS) => None,
        _ => return,
    };
    let short = |all: R<usize>| all.is_ok_and(|all| n.is_none_or(|n| n < all as u64));
    match nr {
        // read readv preadv2 accept accept4 recvfrom recvmsg recvmmsg
        0 | 19 | 327 | 43 | 45 | 47 | 288 | 299 => edge(a[0], 0),
        // write sendto
        1 | 44 if short(Ok(a[2] as usize)) => edge(a[0], 1),
        // writev pwritev2
        20 | 328 if short(crate::net::iov_total(p, a[1], a[2])) => edge(a[0], 1),
        46 => {
            let iov = read_val::<[u64; 4]>(&p.mem, a[1]); // msghdr: iov, iovlen at 16, 24
            if short(iov.and_then(|h| crate::net::iov_total(p, h[2], h[3]))) {
                edge(a[0], 1) // sendmsg
            }
        }
        40 if short(Ok(a[3] as usize)) => edge(a[0], 1), // sendfile
        307 if short(Ok(a[2] as usize)) => edge(a[0], 1), // sendmmsg
        275 => {
            edge(a[0], 0);
            if short(Ok(a[4] as usize)) {
                edge(a[2], 1); // splice
            }
        }
        // connect bind listen: other things can be ready from now on
        42 | 49 | 50 => {
            edge(a[0], 0);
            edge(a[0], 1);
        }
        _ => {}
    }
}

fn call(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match nr {
        0 | 1 | 17 | 18 => crate::files::rw(p, nr, a),
        2 => p.openat(AT_FDCWD as u64, a[0], a[1] as u32, a[2] as u32, 0),
        // creat(path, mode) = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
        85 => p.openat(
            AT_FDCWD as u64,
            a[0],
            O_CREAT | O_WRONLY | O_TRUNC,
            a[1] as u32,
            0,
        ),
        3 => ok(p.fds.lock().unwrap().close(a[0] as i32).map(|_| 0)?),
        4 | 6 => {
            let s = p.stat_at(
                AT_FDCWD as u64,
                a[0],
                if nr == 6 { AT_SYMLINK_NOFOLLOW } else { 0 },
            )?;
            write_val(m, a[1], &s)?;
            ok(0)
        }
        5 => {
            let s = p.fstat_file(&*p.fd(a[0])?);
            write_val(m, a[1], &s)?;
            ok(0)
        }
        7 | 271 => {
            let since = std::time::Instant::now();
            let old = if nr == 271 {
                swap_mask(p, a[3], a[4])?
            } else {
                None
            };
            let r = (|| -> R<Flow> {
                let timeout = if nr == 7 {
                    (a[2] as i32 >= 0).then(|| Duration::from_millis(a[2] as i32 as u64))
                } else if a[2] != 0 {
                    Some(read_ts(p, a[2])?)
                } else {
                    None
                };
                if a[1] as u32 as u64 > crate::rlimit::get(7)?.rlim_cur {
                    return Err(EINVAL);
                }
                let nfds = a[1] as u32 as u64;
                let (mut fds, mut asked) = (Vec::new(), Vec::new());
                for i in 0..nfds {
                    let pfd: [i16; 4] = read_val(m, a[0] + i * 8)?;
                    // POLLRDNORM and POLLWRNORM mean the same as POLLIN and POLLOUT
                    let ev = pfd[2] as u16 as u32;
                    asked.push(ev | 0x38);
                    fds.push((
                        (pfd[0] as u16 as u32 | (pfd[1] as u16 as u32) << 16) as i32,
                        ev | (ev >> 6 & 5),
                    ));
                }
                let n = wait_ready(p, timeout, |set| {
                    let mut n = 0;
                    for (i, r) in p.poll_fds(&fds, set).into_iter().enumerate() {
                        let rev = ((r | (r & 5) << 6) & asked[i]) as i16;
                        write_val(m, a[0] + i as u64 * 8 + 6, &rev)?;
                        n += (rev != 0) as u64;
                    }
                    Ok(n)
                })?;
                ok(n)
            })();
            if nr == 271 && !matches!(r, Err(EINVAL)) {
                leave_rest(p, since, a[2], false);
            }
            restore_mask(old, &r);
            r
        }
        8 => p.lseek(a[0], a[1] as i64, a[2] as u32),
        9 => memory::mmap(p, a),
        10 => memory::mprotect(p, a[0], a[1], a[2] as u32),
        // memory protection keys, as on a CPU without them (redis asks): there is only key -1
        329 if a[3] as i32 == -1 => memory::mprotect(p, a[0], a[1], a[2] as u32),
        330 if a[0] == 0 && a[1] & !3 == 0 => Err(ENOSPC),
        329..=331 => Err(EINVAL),
        29 => ok(crate::sysvshm::shmget(p, a[0] as i32, a[1], a[2])?),
        30 => ok(crate::sysvshm::shmat(p, a[0] as i32, a[1], a[2])?),
        31 => ok(crate::sysvshm::shmctl(p, a[0] as i32, a[1], a[2])?),
        67 => ok(crate::sysvshm::shmdt(p, a[0])?),
        64 => ok(crate::sysvipc::semget(p, a[0] as i32, a[1] as i32, a[2])?),
        65 | 220 => {
            let t = nr == 220 && a[3] != 0;
            let t = t.then(|| read_ts(p, a[3])).transpose()?;
            ok(crate::sysvipc::semop(
                p,
                a[0] as i32,
                a[1],
                a[2] & 0xffff_ffff,
                t,
            )?)
        }
        66 => ok(crate::sysvipc::semctl(
            p,
            a[0] as i32,
            a[1] as i32,
            a[2],
            a[3],
        )?),
        68 => ok(crate::sysvipc::msgget(p, a[0] as i32, a[1])?),
        69 => ok(crate::sysvipc::msgsnd(p, a[0] as i32, a[1], a[2], a[3])?),
        70 => ok(crate::sysvipc::msgrcv(
            p,
            a[0] as i32,
            a[1],
            a[2],
            a[3] as i64,
            a[4],
        )?),
        71 => ok(crate::sysvipc::msgctl(p, a[0] as i32, a[1], a[2])?),
        206..=210 | 333 => crate::aio::call(p, nr, a),
        240..=245 => ok(crate::mqueue::call(p, nr, a)?),
        11 => memory::munmap(p, a[0], a[1]),
        12 => ok(p.mem.brk(a[0])),
        13 => {
            let sig = a[0] as usize;
            if a[3] != 8 || !(1..=64).contains(&sig) || (a[1] != 0 && (sig == 9 || sig == 19)) {
                return Err(EINVAL);
            }
            let new = if a[1] != 0 {
                Some(read_val::<KSigaction>(m, a[1])?)
            } else {
                None
            };
            let old = {
                let mut s = p.sig.lock().unwrap();
                let old = s.actions[sig];
                if let Some(n) = new {
                    s.actions[sig] = n;
                }
                old
            };
            if a[2] != 0 {
                write_val(m, a[2], &old)?;
            }
            if new.is_some_and(|n| crate::signal::wants_watch(sig, &n)) {
                crate::watch_faults();
            }
            ok(0)
        }
        // rt_sigprocmask / rt_sigsuspend with a sigset of another size
        14 if a[3] != 8 => Err(EINVAL),
        130 if a[1] != 8 => Err(EINVAL),
        14 => {
            let old = crate::signal::mask();
            if a[1] != 0 {
                let set: u64 = read_val(m, a[1])?;
                crate::signal::set_mask(match a[0] as u32 {
                    SIG_BLOCK => old | set,
                    SIG_UNBLOCK => old & !set,
                    SIG_SETMASK => set,
                    _ => return Err(EINVAL),
                });
            }
            if a[2] != 0 {
                write_val(m, a[2], &old)?;
            }
            ok(0)
        }
        15 => Ok(match p.sigreturn(ctx)? {
            Some(nr) => Flow::Restart(nr),
            None => Flow::Resume,
        }),
        127 => {
            if a[1] > 8 {
                return Err(EINVAL);
            }
            let set = (p.pending_set() & crate::signal::mask()).to_le_bytes();
            write(m, a[0], &set[..a[1] as usize])?;
            ok(0)
        }
        128 => {
            // rt_sigtimedwait(set, info, timeout, size)
            let set: u64 = read_val(m, a[0])?;
            let timeout = if a[2] != 0 {
                Some(read_ts(p, a[2])?)
            } else {
                None
            };
            let deadline = crate::signal::deadline(timeout);
            loop {
                if let Some(si) = p.take_pending(set) {
                    if a[1] != 0 {
                        write(m, a[1], &si.bytes())?;
                    }
                    return ok(si.signo as u64);
                }
                if p.signal_pending() {
                    return Err(EINTR);
                }
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    return Err(EAGAIN);
                }
                crate::waiter::sleep(&[], deadline);
            }
        }
        130 => {
            // rt_sigsuspend(mask): wait for a signal with a temporary mask
            let tmp: u64 = read_val(m, a[0])?;
            let old = crate::signal::mask();
            crate::signal::set_mask(tmp);
            while !p.signal_pending() {
                crate::waiter::sleep(&[], None);
            }
            crate::signal::set_suspend_restore(Some(old));
            Err(EINTR)
        }
        16 => {
            let r = p.ioctl(a[0], a[1] as u32, a[2])?;
            if a[1] as u32 == 0x5452 {
                crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
            }
            Ok(r)
        }
        19 | 20 | 295 | 296 | 327 | 328 => crate::files::vectored(p, nr, a),
        21 | 269 | 439 => {
            let (dirfd, pathp, mode, flags) = if nr == 21 {
                (AT_FDCWD as u64, a[0], a[1], 0)
            } else {
                (a[0], a[1], a[2], if nr == 439 { a[3] as u32 } else { 0 })
            };
            if mode & !7 != 0 || flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_EACCESS) != 0 {
                return Err(EINVAL);
            }
            let s = p.stat_at(dirfd, pathp, flags & (AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))?;
            let i = Inode {
                mode: s.st_mode,
                uid: s.st_uid,
                gid: s.st_gid,
                ..Default::default()
            };
            let c = p.cred.lock().unwrap();
            // real ids unless faccessat2(AT_EACCESS)
            let c = if flags & AT_EACCESS != 0 {
                c.clone()
            } else {
                c.for_access()
            };
            c.may(&i, mode as u32)?;
            ok(0)
        }
        23 | 270 => {
            let since = std::time::Instant::now();
            let [set, size] = if nr == 270 && a[5] != 0 {
                read_val(m, a[5])?
            } else {
                [0; 2]
            };
            let old = swap_mask(p, set, size)?;
            let r = (|| -> R<Flow> {
                if (a[0] as i32) < 0 {
                    return Err(EINVAL);
                }
                let nfds = (a[0] as u32 as usize).min(1024);
                let words = nfds.div_ceil(64);
                let timeout = match (a[4], nr) {
                    (0, _) => None,
                    (t, 23) => {
                        let tv: Timeval = read_val(m, t)?;
                        Some(Duration::from_micros(
                            (tv.tv_sec.max(0) as u64) * 1_000_000 + tv.tv_usec.max(0) as u64,
                        ))
                    }
                    (t, _) => Some(read_ts(p, t)?),
                };
                let load = |set: u64| -> R<Vec<u64>> {
                    if set == 0 {
                        Ok(vec![])
                    } else {
                        (0..words)
                            .map(|w| read_val::<u64>(m, set + w as u64 * 8))
                            .collect()
                    }
                };
                let (rin, win, ein) = (load(a[1])?, load(a[2])?, load(a[3])?);
                for fd in 0..nfds {
                    for set in [&rin, &win, &ein] {
                        if set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0) {
                            p.fd(fd as u64)?;
                        }
                    }
                }
                let has = |set: &[u64], fd: usize| {
                    set.get(fd / 64).is_some_and(|w| w >> (fd % 64) & 1 != 0)
                };
                let fds: Vec<_> = (0..nfds)
                    .map(|fd| {
                        let ev = has(&rin, fd) as u32
                            | (has(&ein, fd) as u32) << 1
                            | (has(&win, fd) as u32) << 2;
                        (fd as i32, ev)
                    })
                    .filter(|(_, ev)| *ev != 0)
                    .collect();
                let n = wait_ready(p, timeout, |set| {
                    let mut n = 0;
                    let mut outs = Vec::new();
                    let ready = p.poll_fds(&fds, set);
                    // HUP makes a file readable, ERR both
                    for (set, ev, bits) in [(a[1], 1, 0x19), (a[2], 4, 0xc), (a[3], 2, 2)] {
                        if set == 0 {
                            continue;
                        }
                        let mut out = vec![0u64; words];
                        for ((fd, want), r) in fds.iter().zip(&ready) {
                            if want & ev != 0 && r & bits != 0 {
                                out[*fd as usize / 64] |= 1 << (fd % 64);
                                n += 1;
                            }
                        }
                        outs.push((set, out));
                    }
                    // every set is rewritten once anything is ready (an empty read
                    // set must come back empty, not as the caller passed it)
                    if n > 0 {
                        for (set, out) in outs {
                            for (w, v) in out.iter().enumerate() {
                                write_val(m, set + w as u64 * 8, v)?;
                            }
                        }
                    }
                    Ok(n)
                })?;
                if n == 0 {
                    for set in [a[1], a[2], a[3]] {
                        if set != 0 {
                            for w in 0..words {
                                write_val(m, set + w as u64 * 8, &0u64)?;
                            }
                        }
                    }
                }
                ok(n)
            })();
            if !matches!(r, Err(EINVAL)) {
                leave_rest(p, since, a[4], nr == 23);
            }
            restore_mask(old, &r);
            r
        }
        24 => {
            std::thread::yield_now();
            ok(0)
        }
        25 => memory::mremap(p, a),
        216 => memory::remap_file_pages(p, a),
        26 => memory::msync(p, a[0], a[1], a[2]),
        27 => memory::mincore(p, a[0], a[1], a[2]),
        149 | 150 | 325 => memory::mlock(p, nr, a[0], a[1], a[2]),
        151 => memory::mlockall(p, a[0]),
        152 => {
            p.mem.unlock_all();
            ok(0)
        }
        28 => memory::madvise(p, a[0], a[1], a[2] as i32),
        312 => ok(crate::procask::kcmp(p, a)?),
        324 => memory::membarrier(a[0], a[1]),
        462 => memory::mseal(p, a[0], a[1], a[2]),
        32 | 33 | 292 => crate::files::dup(p, nr, a),
        34 => {
            while !p.signal_pending() {
                crate::waiter::sleep(&[], None);
            }
            Err(EINTR)
        }
        35 => {
            let d = read_ts(p, a[0])?;
            interruptible_sleep(p, d, a[1])
        }
        36 => {
            let s = p.timers.get(-(a[0] as i32) - 1)?;
            write_itimerval(p, a[1], s)
        }
        37 => {
            let (left, _) = p.timers.set_itimer(
                p,
                0,
                Duration::from_secs(a[0] as u32 as u64),
                Duration::ZERO,
            )?;
            // Linux rounds the old value to the nearest second, but never to 0 if armed.
            let secs = (left + Duration::from_millis(500)).as_secs();
            ok(if secs == 0 && !left.is_zero() {
                1
            } else {
                secs
            })
        }
        38 => {
            let tv: [Timeval; 2] = read_val(m, a[1])?;
            let d = |t: Timeval| -> R<Duration> {
                if t.tv_sec < 0 || !(0..1_000_000).contains(&t.tv_usec) {
                    return Err(EINVAL);
                }
                Ok(Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000))
            };
            let old = p.timers.set_itimer(p, a[0] as u32, d(tv[1])?, d(tv[0])?)?;
            if a[2] != 0 {
                write_itimerval(p, a[2], old)?;
            }
            ok(0)
        }
        222 => {
            // timer_create(clock, sigevent*, *id): SIGEV_SIGNAL 0, NONE 1, THREAD 2 (what
            // is behind it is the C library's), THREAD_ID 4
            match a[0] as u32 {
                4..=6 => return Err(EOPNOTSUPP),
                c => {
                    _ = clock_time(p, c)?;
                    wake_alarm(p, c)?;
                }
            }
            let (sig, value, tid) = if a[1] == 0 {
                (14, None, None)
            } else {
                let ev: [u64; 2] = read_val(m, a[1])?;
                let (signo, notify) = (ev[1] as u32, (ev[1] >> 32) as u32);
                let good = (1..=64).contains(&signo);
                match notify {
                    1 => (0, Some(ev[0]), None),
                    0 | 2 if good => (signo, Some(ev[0]), None),
                    4 if good => {
                        let tid: u32 = read_val(m, a[1] + 16)?;
                        if !p.gthreads.lock().unwrap().contains_key(&tid) {
                            return Err(EINVAL);
                        }
                        (signo, Some(ev[0]), Some(tid))
                    }
                    _ => return Err(EINVAL),
                }
            };
            let id = p.timers.create(a[0] as u32, sig, value, tid)?;
            if let Err(e) = write_val(m, a[2], &id) {
                _ = p.timers.delete(id);
                return Err(e);
            }
            ok(0)
        }
        // the interval timers have negative numbers in `Timers`
        223..=226 if (a[0] as i32) < 0 => Err(EINVAL),
        223 => {
            let (v, iv) = read_itimerspec(p, a[2])?;
            let old = p.timers.settime(p, a[0] as i32, a[1] & 1 != 0, v, iv)?;
            if a[3] != 0 {
                write_itimerspec(p, a[3], old)?;
            }
            ok(0)
        }
        224 => {
            let s = p.timers.get(a[0] as i32)?;
            write_itimerspec(p, a[1], s)
        }
        225 => ok(p.timers.overrun(a[0] as i32)?),
        226 => {
            p.timers.delete(a[0] as i32)?;
            ok(0)
        }
        283 => {
            // timerfd_create(clock, flags): TFD_NONBLOCK/TFD_CLOEXEC = O_ flags
            if !matches!(a[0] as u32, 0 | 1 | 7 | 8 | 9)
                || a[1] as u32 & !(O_CLOEXEC | O_NONBLOCK) != 0
            {
                return Err(EINVAL);
            }
            wake_alarm(p, a[0] as u32)?;
            let t = crate::timer::TimerFd::new(a[0] as u32);
            let f = OpenFile::new(FileKind::TimerFd(t), O_RDWR | (a[1] as u32 & O_NONBLOCK));
            ok(p.fds
                .lock()
                .unwrap()
                .insert(f, a[1] as u32 & O_CLOEXEC != 0)?)
        }
        286 | 287 => {
            let f = p.fd(a[0])?;
            let FileKind::TimerFd(t) = &f.kind else {
                return Err(EINVAL);
            };
            if nr == 287 {
                return write_itimerspec(p, a[1], t.get());
            }
            if a[1] & !3 != 0 {
                return Err(EINVAL);
            }
            let (v, iv) = read_itimerspec(p, a[2])?;
            let old = t.set(a[1] & 1 != 0, v, iv);
            f.edge(0); // threads that wait for it must take the new time
            if a[3] != 0 {
                write_itimerspec(p, a[3], old)?;
            }
            ok(0)
        }
        282 | 289 => {
            // signalfd(fd, *mask, sizemask[, flags]); fd -1 creates, else updates
            let flags = if nr == 289 { a[3] as u32 } else { 0 };
            if a[2] != 8 || flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
                return Err(EINVAL);
            }
            let mask =
                read_val::<u64>(m, a[1])? & !(crate::signal::bit(9) | crate::signal::bit(19));
            if a[0] as i32 != -1 {
                let f = p.fd(a[0])?;
                let FileKind::SignalFd(cur) = &f.kind else {
                    return Err(EINVAL);
                };
                cur.store(mask, Ordering::Relaxed);
                return ok(a[0] as i32 as u64);
            }
            let f = OpenFile::new(
                FileKind::SignalFd(mask.into()),
                O_RDWR | (flags & O_NONBLOCK),
            );
            ok(p.fds.lock().unwrap().insert(f, flags & O_CLOEXEC != 0)?)
        }
        39 => ok(p.pid),
        186 => ok(crate::current_tid()),
        40 => crate::files::sendfile(p, a),
        48 => {
            let f = p.fd(a[0])?;
            let r = crate::net::call(p, nr, a)?;
            if a[1] != 1 && matches!(f.kind, FileKind::Unix(_)) {
                // SHUT_RD, SHUT_RDWR: readable (end of file) and EPOLLRDHUP from now on
                f.rd_shut.store(true, Ordering::SeqCst);
                f.edge(0);
            }
            Ok(r)
        }
        41..=55 | 288 | 299 | 307 => crate::net::call(p, nr, a),
        275 | 276 | 326 => crate::splice::call(p, nr, a),
        278 => crate::files::vmsplice(p, a),
        56 => {
            use crate::fork::CLONE_PIDFD;
            if a[0] & crate::fork::CLONE_THREAD != 0 {
                if a[0] & CLONE_PIDFD != 0 {
                    return Err(EINVAL);
                }
                return ok(clone_thread(p, ctx, a)?);
            }
            crate::fork::check_flags(p, a[0], a[4])?;
            // CLONE_PIDFD: the pidfd goes to *parent_tid, which CLONE_PARENT_SETTID excludes.
            let (ptid, pidfd) = if a[0] & CLONE_PIDFD != 0 {
                if a[0] & crate::fork::CLONE_PARENT_SETTID != 0 {
                    return Err(EINVAL);
                }
                (0, a[2])
            } else {
                (a[2], 0)
            };
            ok(crate::fork::fork(
                p, ctx, a[0], a[1], ptid, a[3], a[4], pidfd,
            )?)
        }
        57 => ok(crate::fork::fork(p, ctx, 17, 0, 0, 0, 0, 0)?),
        58 => ok(crate::fork::fork(
            p,
            ctx,
            crate::fork::CLONE_VFORK | 17,
            0,
            0,
            0,
            0,
            0,
        )?),
        435 => clone3(p, ctx, a),
        434 => {
            // pidfd_open(pid, flags): PIDFD_NONBLOCK == O_NONBLOCK
            if a[1] & !(O_NONBLOCK as u64) != 0 || a[0] as i32 <= 0 {
                return Err(EINVAL);
            }
            let pf = crate::pidfd::PidFd::open(p, a[0] as u32)?;
            let f = OpenFile::new(FileKind::PidFd(pf), O_RDWR | (a[1] as u32 & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, true)? as u64)
        }
        424 => ok(crate::sigsend::pidfd_send_signal(
            p, a[0], a[1], a[2], a[3],
        )?),
        // pidfd_getfd: the same open file description, as SCM_RIGHTS passes it
        438 => {
            let f = p.fd(a[0])?;
            let FileKind::PidFd(q) = &f.kind else {
                return Err(EBADF);
            };
            if a[2] != 0 {
                return Err(EINVAL);
            }
            if q.exited() {
                return Err(ESRCH);
            }
            let other = if q.pid == p.pid { 0 } else { q.pid };
            let file = p.link_file((other, a[1] as i32)).map_err(|e| match e {
                EACCES => EPERM,
                e => e,
            })?;
            ok(p.fds.lock().unwrap().insert(file, true)?)
        }
        22 | 293 => {
            let flags = if nr == 293 { a[1] as u32 } else { 0 };
            if flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT) != 0 {
                return Err(EINVAL);
            }
            slice_mut(m, a[0], 8)?; // EFAULT before there are fds
            let [r, w] = crate::ring::pipe();
            let fl = flags & O_NONBLOCK;
            let cloexec = flags & O_CLOEXEC != 0;
            let (fr, fw) = {
                let mut t = p.fds.lock().unwrap();
                let fr = t.insert(OpenFile::new(FileKind::Pipe(r), O_RDONLY | fl), cloexec)?;
                let fw = t
                    .insert(OpenFile::new(FileKind::Pipe(w), O_WRONLY | fl), cloexec)
                    .inspect_err(|_| _ = t.close(fr))?;
                (fr, fw)
            };
            write_val(m, a[0], &[fr, fw])?;
            ok(0)
        }
        59 | 322 => {
            let (dirfd, pathp, argv, envp, flags) = if nr == 59 {
                (AT_FDCWD, a[0], a[1], a[2], 0)
            } else {
                (a[0] as i32, a[1], a[2], a[3], a[4] as u32)
            };
            if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
                return Err(EINVAL);
            }
            let path = p.path_arg(pathp)?;
            let argv = guest::str_array(m, argv)?;
            let envp = guest::str_array(m, envp)?;
            Ok(Flow::Exec(p.execveat(dirfd, &path, argv, envp, flags)?))
        }
        60 => Ok(Flow::ThreadExit((a[0] & 0xff) as i32)),
        231 => Ok(Flow::Exit((a[0] & 0xff) as i32)),
        101 => crate::ptrace::call(p, a),
        61 => {
            // WNOHANG|WUNTRACED|WCONTINUED|__WNOTHREAD|__WALL|__WCLONE
            if a[2] as u32 & !0xe000_000b != 0 {
                return Err(EINVAL);
            }
            use crate::fork::Sel;
            let sel = match a[0] as i32 {
                i32::MIN => return Err(ESRCH),
                -1 => Sel::Any,
                0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
                n if n < 0 => Sel::Pgrp(n.unsigned_abs()),
                n => Sel::Pid(n as u32),
            };
            // the __W* options are the sign bit and its neighbours of an int
            let opts = a[2] as u32 as u64 & !1;
            let (pid, status) = crate::fork::wait(p, sel, a[2] & 1 != 0, false, true, opts)?;
            if a[1] != 0 && pid != 0 {
                write_val(m, a[1], &status)?;
            }
            if a[3] != 0 {
                let ru = if pid != 0 {
                    crate::rusage::last_reaped()
                } else {
                    [0; 18]
                };
                write_val(m, a[3], &ru)?;
            }
            ok(pid)
        }
        247 => {
            // waitid(idtype, id, infop, options); options: WNOHANG|WSTOPPED|WEXITED|
            // WCONTINUED|WNOWAIT|__W*; at least one of WEXITED|WSTOPPED|WCONTINUED.
            let o = a[3] as u32 as u64;
            if o & !0xe100_000f != 0 || o & 0xe == 0 {
                return Err(EINVAL);
            }
            use crate::fork::Sel;
            let id = a[1] as i32;
            let sel = match a[0] {
                0 => Sel::Any,
                1 if id > 0 => Sel::Pid(id as u32),
                2 if id == 0 => Sel::Pgrp(crate::proctab::my_ids(p).0),
                2 if id > 0 => Sel::Pgrp(id as u32),
                3 => match &p.fd(a[1])?.kind {
                    FileKind::PidFd(pf) => Sel::Pid(pf.pid),
                    _ => return Err(EBADF),
                },
                _ => return Err(EINVAL),
            };
            // A nonblocking pidfd never blocks: EAGAIN (Linux 5.4+) unless WNOHANG was given.
            let pidfd_nb = a[0] == 3 && p.fd(a[1])?.nonblock();
            let (cpid, status) = crate::fork::wait(
                p,
                sel,
                o & 1 != 0 || pidfd_nb,
                o & 0x100_0000 != 0,
                o & 4 != 0,
                o & 0xe000_000a,
            )?;
            if cpid == 0 && pidfd_nb && o & 1 == 0 {
                return Err(EAGAIN);
            }
            if a[2] != 0 {
                let mut si = [0u8; 128];
                if cpid != 0 {
                    let (code, st) = if status == 0xffff {
                        (6i32, 18) // CLD_CONTINUED by SIGCONT
                    } else if status & 0xff == 0x7f && crate::ptrace::is_tracee(cpid) {
                        (4, status >> 8) // CLD_TRAPPED
                    } else if status & 0xff == 0x7f {
                        (5, (status >> 8) & 0xff) // CLD_STOPPED
                    } else {
                        crate::fork::chld_code(status)
                    };
                    si[0..4].copy_from_slice(&17i32.to_le_bytes());
                    si[8..12].copy_from_slice(&code.to_le_bytes());
                    si[16..20].copy_from_slice(&cpid.to_le_bytes());
                    si[24..28].copy_from_slice(&st.to_le_bytes());
                }
                write(m, a[2], &si)?;
            }
            if a[4] != 0 && cpid != 0 {
                write_val(m, a[4], &crate::rusage::last_reaped())?;
            }
            ok(0)
        }
        62 => ok(crate::sigsend::kill(p, a[0] as i32, a[1])?),
        200 => ok(crate::sigsend::tkill(p, None, a[0] as i32, a[1])?),
        234 => ok(crate::sigsend::tkill(
            p,
            Some(a[0] as i32),
            a[1] as i32,
            a[2],
        )?),
        129 => ok(crate::sigsend::queue(p, a[0] as i32, None, a[1], a[2])?),
        297 => ok(crate::sigsend::queue(
            p,
            a[0] as i32,
            Some(a[1] as i32),
            a[2],
            a[3],
        )?),
        63 => {
            let mut u = Utsname {
                sysname: [0; 65],
                nodename: [0; 65],
                release: [0; 65],
                version: [0; 65],
                machine: [0; 65],
                domainname: [0; 65],
            };
            let node = crate::procfs::uts_name(&p.hostname);
            for (dst, src) in [
                (&mut u.sysname, &b"Linux"[..]),
                (&mut u.nodename, &node[..node.len().min(64)]),
                (&mut u.release, b"6.6.0-winlinux"),
                (&mut u.version, b"#1 SMP PREEMPT_DYNAMIC winlinux"),
                (&mut u.machine, crate::arm64::machine()),
                (&mut u.domainname, b"(none)"),
            ] {
                dst[..src.len()].copy_from_slice(src);
            }
            write_val(m, a[0], &u)?;
            ok(0)
        }
        72 => {
            let r = p.fcntl(a[0], a[1] as u32, a[2])?;
            if a[1] as u32 == 4 {
                crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
            }
            Ok(r)
        }
        73 => {
            // flock(fd, LOCK_SH 1 | LOCK_EX 2 | LOCK_UN 8, LOCK_NB 4)
            let f = p.fd(a[0])?;
            if f.is_path() {
                return Err(EBADF);
            }
            let wr = match a[1] & !4 {
                1 => Some(false),
                2 => Some(true),
                8 => None,
                _ => return Err(EINVAL),
            };
            crate::locks::set(&f, true, false, wr, 0, crate::locks::EOF, a[1] & 4 == 0)?;
            ok(0)
        }
        74 | 75 | 306 => crate::files::sync(p, nr, a),
        277 | 221 | 187 => crate::files::advise(p, nr, a),
        162 => ok(0), // shortcut: sync flushes nothing (would need every open upper file)
        76 => {
            if (a[1] as i64) < 0 {
                return Err(EINVAL);
            }
            let (comps, node) = p.ov_node(AT_FDCWD as u64, a[0], true, false)?;
            p.may(&node.inode, MAY_WRITE)?;
            if !node.inode.is_reg() && !node.inode.is_dir() {
                return Err(EINVAL);
            }
            // not an open: inotify hears of the change alone, not of an open and a close
            let f = p.vfs.open_node_raw(comps, node, O_WRONLY)?;
            let r = truncate(p, &f, a[1]);
            f.flags.fetch_or(O_PATH, Ordering::SeqCst);
            r
        }
        77 => truncate(p, &*p.fd(a[0])?, a[1]),
        79 => {
            crate::moves::catch_up(p);
            let cwd = p.cwd.lock().unwrap().clone();
            let root = p.root.lock().unwrap();
            let mut cwd = match cwd.strip_prefix(root.as_slice()) {
                Some(rest) => join(rest),
                None => [b"(unreachable)", &join(&cwd)[..]].concat(), // cwd outside the chroot
            };
            cwd.push(0);
            if cwd.len() as u64 > a[1] {
                return Err(ERANGE);
            }
            write(m, a[0], &cwd)?;
            ok(cwd.len())
        }
        80 => {
            let path = p.path_arg(a[0])?;
            p.set_cwd(&path)?;
            ok(0)
        }
        161 => {
            let path = p.path_arg(a[0])?;
            p.set_root(&path)?;
            ok(0)
        }
        81 => {
            crate::moves::catch_up(p);
            let f = p.fd(a[0])?;
            let comps = match &f.kind {
                FileKind::Dir { node, .. } => {
                    if node.is_some() {
                        p.may(&p.fd_node(a[0])?.1.inode, MAY_EXEC)?;
                    }
                    f.comps().unwrap_or_default()
                }
                _ => return Err(ENOTDIR),
            };
            *p.cwd.lock().unwrap() = comps;
            crate::proctab::update(p);
            ok(0)
        }
        82 | 264 | 316 => {
            let (od, op, nd, np, fl) = if nr == 82 {
                (AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)
            } else {
                (a[0], a[1], a[2], a[3], if nr == 316 { a[4] } else { 0 })
            };
            // RENAME_NOREPLACE 1 or RENAME_EXCHANGE 2
            if fl & !3 != 0 || fl == 3 {
                return Err(EINVAL);
            }
            if p.dot_end(od, op)? != 0 {
                return Err(EBUSY);
            }
            if p.dot_end(nd, np)? != 0 {
                return Err(if fl == 1 { EEXIST } else { EBUSY });
            }
            // both walks before either name is missed, as in Linux
            let (sp, sn, sexists) = p.parent_of(od, op)?;
            let (dp, dn, dexists) = p.parent_of(nd, np)?;
            if !sexists || !dexists && fl == 2 {
                return Err(ENOENT);
            }
            if dexists && fl == 1 {
                return Err(EEXIST);
            }
            // one name under the other is said before any permission is looked at
            let under = |a: &[Vec<u8>], n: &Vec<u8>, b: &[Vec<u8>]| {
                b.starts_with(a) && b.get(a.len()) == Some(n)
            };
            if under(&sp, &sn, &dp) {
                return Err(EINVAL);
            }
            if under(&dp, &dn, &sp) {
                return Err(if fl == 2 { EINVAL } else { ENOTEMPTY });
            }
            p.may_delete(&sp, &sn)?;
            if dexists {
                p.may_delete(&dp, &dn)?;
            } else {
                p.may_dir(&dp)?;
            }
            let (src, dst) = (
                crate::inotify::probe(&sp, &sn),
                crate::inotify::probe(&dp, &dn),
            );
            let at = |dir: &[Vec<u8>], name: &Vec<u8>| [dir, std::slice::from_ref(name)].concat();
            let (from, to) = (at(&sp, &sn), at(&dp, &dn));
            let is_dir = |c: &[Vec<u8>]| p.vfs.ov.walk(c).is_ok_and(|n| n.inode.is_dir());
            let moves = is_dir(&from) || fl == 2 && is_dir(&to);
            if fl == 2 {
                p.vfs.ov.exchange(&sp, &sn, &dp, &dn)?;
                crate::inotify::renamed(&sp, &sn, &dp, &dn, src, None);
                crate::inotify::renamed(&dp, &dn, &sp, &sn, dst, None);
            } else {
                p.vfs.ov.rename(&sp, &sn, &dp, &dn, fl & 1 != 0)?;
                crate::inotify::renamed(&sp, &sn, &dp, &dn, src, dst);
            }
            if moves && from != to {
                crate::moves::note(p, &from, &to, fl == 2);
            }
            ok(0)
        }
        83 | 258 => {
            let (d, pp, mode) = if nr == 83 {
                (AT_FDCWD as u64, a[0], a[1])
            } else {
                (a[0], a[1], a[2])
            };
            // "/" and virtual dirs (/proc, /dev) exist: EEXIST, which `mkdir -p` accepts
            let (parent, name, exists) = p
                .new_parent_of(d, pp)
                .map_err(|e| if e == EBUSY { EEXIST } else { e })?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let mut i = Inode::dir(mode as u32);
            i.umask = p.umask.load(Ordering::Relaxed);
            i.mtime = crate::vfs::now_secs();
            p.create(&parent, &name, i)?;
            ok(0)
        }
        133 | 259 => {
            // mknod / mknodat: FIFOs (ring.rs), regular files, sockets.
            let (d, pp, mode) = if nr == 133 {
                (AT_FDCWD as u64, a[0], a[1] as u32)
            } else {
                (a[0], a[1], a[2] as u32)
            };
            let (parent, name, exists) = p.new_name_of(d, pp)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let kind = match mode & S_IFMT {
                0 => S_IFREG,
                k @ (S_IFREG | S_IFIFO | S_IFSOCK) => k,
                k @ (S_IFCHR | S_IFBLK) => {
                    if !p.cred.lock().unwrap().cap(crate::perm::CAP_MKNOD) {
                        return Err(EPERM);
                    }
                    k
                }
                S_IFDIR => return Err(EPERM),
                _ => return Err(EINVAL),
            };
            let dev = if nr == 133 { a[2] } else { a[3] };
            p.create(
                &parent,
                &name,
                Inode {
                    mode: kind | (mode & 0o7777),
                    umask: p.umask.load(Ordering::Relaxed),
                    nlink: 1,
                    mtime: crate::vfs::now_secs(),
                    rdev: if kind == S_IFCHR || kind == S_IFBLK {
                        dev as u32 as u64
                    } else {
                        0
                    },
                    ..Default::default()
                },
            )?;
            ok(0)
        }
        // Docker's overlay cannot name files by handle, and grants no CAP_DAC_READ_SEARCH
        303 => {
            p.stat_at(a[0], a[1], AT_SYMLINK_NOFOLLOW)?;
            Err(EOPNOTSUPP)
        }
        304 => Err(EPERM),
        319 => crate::memfd::create(p, a),
        84 | 87 | 263 => {
            let (d, pp, dir) = match nr {
                84 => (AT_FDCWD as u64, a[0], true),
                87 => (AT_FDCWD as u64, a[0], false),
                _ => (a[0], a[1], a[2] as u32 & AT_REMOVEDIR != 0),
            };
            if nr == 263 && a[2] as u32 & !AT_REMOVEDIR != 0 {
                return Err(EINVAL);
            }
            match p.dot_end(d, pp)? {
                0 => {}
                // unlink: it is a directory; rmdir ".": nothing to take out; "..": not empty
                _ if !dir => return Err(EISDIR),
                1 => return Err(EINVAL),
                _ => return Err(ENOTEMPTY),
            }
            let (parent, name, exists) = p.parent_of(d, pp)?;
            if !exists {
                return Err(ENOENT);
            }
            p.may_delete(&parent, &name)?;
            let pre = crate::inotify::probe(&parent, &name);
            p.vfs.ov.remove(&parent, &name, dir)?;
            crate::inotify::removed(&parent, &name, pre);
            ok(0)
        }
        86 | 265 => {
            let (od, op, nd, np, fl) = if nr == 86 {
                (AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], 0)
            } else {
                (a[0], a[1], a[2], a[3], a[4] as u32)
            };
            if fl & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
                return Err(EINVAL);
            }
            // a source in /proc or /dev is on another filesystem
            let (src, node) = p
                .ov_node(od, op, fl & AT_SYMLINK_FOLLOW != 0, fl & AT_EMPTY_PATH != 0)
                .map_err(|e| if e == EPERM { EXDEV } else { e })?;
            let (dp, dn, exists) = p.new_name_of(nd, np)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&dp)?;
            p.may_link(&node.inode)?;
            p.vfs.ov.link_open(&node, &src, &dp, &dn)?;
            // Linux: the link count of the file, then the new name
            crate::inotify::changed_self(crate::inotify::IN_ATTRIB, &src);
            crate::inotify::created(&dp, &dn, false);
            ok(0)
        }
        88 | 266 => {
            let (target, d, np) = if nr == 88 {
                (a[0], AT_FDCWD as u64, a[1])
            } else {
                (a[0], a[1], a[2])
            };
            let target = p.path_arg(target)?;
            if target.is_empty() {
                return Err(ENOENT);
            }
            let (parent, name, exists) = p.new_name_of(d, np)?;
            if exists {
                return Err(EEXIST);
            }
            p.may_dir(&parent)?;
            let i = Inode {
                mode: S_IFLNK | 0o777,
                nlink: 1,
                size: target.len() as u64,
                mtime: crate::vfs::now_secs(),
                data: Data::Inline(target),
                ..Default::default()
            };
            p.create(&parent, &name, i)?;
            ok(0)
        }
        89 => p.readlinkat(AT_FDCWD as u64, a[0], a[1], a[2]),
        267 => p.readlinkat(a[0], a[1], a[2], a[3]),
        // shortcut: what has no owner here forgets a new one, and a new mode
        90 | 92 | 260 | 268 | 452 if p.ownerless(nr, &a) => p
            .may_change_any(matches!(nr, 92 | 260))
            .map(|_| Flow::Ret(0)),
        91 if !p.fd(a[0])?.is_path() && no_owner(&*p.fd(a[0])?) => ok(0),
        90 | 91 | 268 | 452 => {
            let fl = if nr == 452 { a[3] as u32 } else { 0 };
            if fl & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
                return Err(EINVAL);
            }
            let ((comps, node), mode) = match nr {
                90 => (p.ov_node(AT_FDCWD as u64, a[0], true, false)?, a[1]),
                91 if p.fd(a[0])?.is_path() => return Err(EBADF),
                91 if matches!(p.fd(a[0])?.kind, FileKind::Unix(_)) => {
                    if let FileKind::Unix(u) = &p.fd(a[0])?.kind {
                        u.mode.store(a[1] as u32 & 0o7777, Ordering::Relaxed);
                    }
                    return ok(0);
                }
                91 => (p.fd_node(a[0])?, a[1]),
                _ => {
                    let follow = fl & AT_SYMLINK_NOFOLLOW == 0;
                    let empty = fl & AT_EMPTY_PATH != 0;
                    if !follow && p.stat_at(a[0], a[1], fl)?.st_mode & S_IFMT == S_IFLNK {
                        return Err(EOPNOTSUPP); // symlinks have no mode of their own
                    }
                    (p.ov_node(a[0], a[1], follow, empty)?, a[2])
                }
            };
            let bits = p.chmod_bits(&node.inode, mode as u32)?;
            if nr == 91
                && (p.fd(a[0])?.seals.as_ref())
                    .is_some_and(|s| s.get() & crate::memfd::SEAL_EXEC != 0)
                && (bits ^ node.inode.mode) & 0o111 != 0
            {
                return Err(EPERM);
            }
            p.vfs.ov.set_meta_node(&comps, &node, |i| {
                i.mode = (i.mode & S_IFMT) | bits;
                engine_vfs::acl::follow_mode(i);
            })?;
            crate::inotify::attrib(&comps);
            ok(0)
        }
        92 | 93 | 94 | 260 => {
            let ((comps, node), uid, gid) = match nr {
                92 | 94 => (
                    p.ov_node(AT_FDCWD as u64, a[0], nr == 92, false)?,
                    a[1] as u32,
                    a[2] as u32,
                ),
                93 if p.fd(a[0])?.is_path() => return Err(EBADF),
                // shortcut: a pipe, socket or stdio stream stores no owner
                93 if matches!(p.fd(a[0])?.kind, FileKind::Socket(_) | FileKind::Unix(_))
                    || no_owner(&*p.fd(a[0])?) =>
                {
                    return ok(0);
                }
                93 => (p.fd_node(a[0])?, a[1] as u32, a[2] as u32),
                _ => {
                    let fl = a[4] as u32;
                    (
                        p.ov_node(
                            a[0],
                            a[1],
                            fl & AT_SYMLINK_NOFOLLOW == 0,
                            fl & AT_EMPTY_PATH != 0,
                        )?,
                        a[2] as u32,
                        a[3] as u32,
                    )
                }
            };
            let kill = p.chown_check(&node.inode, uid, gid)?;
            p.vfs.ov.set_meta_node(&comps, &node, |i| {
                if let Some(m) = kill {
                    i.mode = m;
                }
                if uid != u32::MAX {
                    i.uid = uid;
                }
                if gid != u32::MAX {
                    i.gid = gid;
                }
                if !i.is_dir() {
                    i.xattrs.retain(|(k, _)| k != crate::files::CAPABILITY);
                }
            })?;
            crate::inotify::attrib(&comps);
            ok(0)
        }
        95 => ok(p.umask.swap(a[0] as u32 & 0o777, Ordering::Relaxed)),
        96 => {
            if a[0] != 0 {
                let n = now();
                write_val(
                    m,
                    a[0],
                    &Timeval {
                        tv_sec: n.as_secs() as i64,
                        tv_usec: n.subsec_micros() as i64,
                    },
                )?;
            }
            if a[1] != 0 {
                write_val(m, a[1], &[0u32; 2])?; // struct timezone: UTC
            }
            ok(0)
        }
        // settimeofday: Docker grants no CAP_SYS_TIME
        164 => {
            if a[0] != 0 {
                let tv: Timeval = read_val(m, a[0])?;
                if !(0..1_000_000).contains(&tv.tv_usec) || !SETTABLE.contains(&tv.tv_sec) {
                    return Err(EINVAL);
                }
            }
            if a[1] != 0 {
                read_val::<[u32; 2]>(m, a[1])?;
            }
            Err(EPERM)
        }
        // adjtimex, clock_adjtime(CLOCK_REALTIME): only looking is allowed
        159 | 305 => {
            let at = if nr == 159 { a[0] } else { a[1] };
            let modes: u32 = read_val(m, at)?;
            if nr == 305 && a[0] != 0 {
                return Err(if (a[0] as i32) < 0 || a[0] > 11 {
                    EINVAL
                } else {
                    EOPNOTSUPP
                });
            }
            const ADJTIME: u32 = 0x8000;
            const READONLY: u32 = 0x2000;
            if modes & ADJTIME != 0 && modes & 1 == 0 {
                return Err(EINVAL);
            }
            if modes != 0 && modes & (ADJTIME | READONLY) != ADJTIME | READONLY {
                return Err(EPERM);
            }
            let n = now();
            // struct timex: status STA_UNSYNC, no offset, an unknown error, USER_HZ ticks
            let mut t = [0u64; 26];
            (t[0], t[3], t[4]) = (modes as u64, 16_000_000, 16_000_000);
            (t[5], t[6], t[7], t[8]) = (0x40, 2, 1, 32_768_000);
            (t[9], t[10], t[11]) = (n.as_secs(), n.subsec_micros() as u64, 10_000);
            write_val(m, at, &t)?;
            ok(5) // TIME_ERROR: not synchronised
        }
        97 => prlimit(p, 0, a[0], 0, a[1]),
        160 => prlimit(p, 0, a[0], a[1], 0),
        98 => {
            let r = crate::rusage::rusage(a[0] as i32).ok_or(EINVAL)?;
            write_val(m, a[1], &r)?;
            ok(0)
        }
        99 => {
            // same source as /proc/meminfo and /proc/uptime
            let (total, _, free, swap, swap_free) = crate::vfs::host_mem();
            let si = Sysinfo {
                // a started second counts, as in the kernel
                uptime: crate::timer::mono().as_secs_f64().ceil() as i64,
                totalram: total,
                freeram: free,
                totalswap: swap,
                freeswap: swap_free,
                procs: crate::proctab::list()
                    .iter()
                    .map(|i| i.threads.max(1))
                    .sum::<u32>()
                    .max(1) as u16,
                mem_unit: 1,
                ..Default::default()
            };
            write_val(m, a[0], &si)?;
            ok(0)
        }
        100 => {
            let (tms, ticks) = crate::rusage::times();
            if a[0] != 0 {
                write_val(m, a[0], &tms)?;
            }
            ok(ticks)
        }
        110 => ok(crate::proctab::ppid(p)),
        102 => ok(p.cred.lock().unwrap().uid[0]),
        107 => ok(p.cred.lock().unwrap().uid[1]),
        104 => ok(p.cred.lock().unwrap().gid[0]),
        108 => ok(p.cred.lock().unwrap().gid[1]),
        105 | 106 => {
            // setuid/setgid: privileged sets all three, otherwise only the effective id
            let mut c = p.cred.lock().unwrap();
            let v = a[0] as u32;
            if v == u32::MAX {
                return Err(EINVAL);
            }
            let new = if c.may_set(nr == 106) {
                [v; 3]
            } else {
                [u32::MAX, v, u32::MAX]
            };
            c.set(nr == 106, new)?;
            drop(c);
            crate::proctab::update(p);
            ok(0)
        }
        113 | 114 => {
            // setreuid/setregid: saved id follows the new effective id when real changes
            let mut c = p.cred.lock().unwrap();
            c.set_re(nr == 114, a[0] as u32, a[1] as u32)?;
            drop(c);
            crate::proctab::update(p);
            ok(0)
        }
        117 | 119 => {
            let new = [a[0] as u32, a[1] as u32, a[2] as u32];
            p.cred.lock().unwrap().set(nr == 119, new)?;
            crate::proctab::update(p);
            ok(0)
        }
        116 => {
            let mut c = p.cred.lock().unwrap();
            if !c.may_set(true) {
                return Err(EPERM);
            }
            if a[0] > 65536 {
                return Err(EINVAL);
            }
            c.groups = (0..a[0])
                .map(|i| read_val::<u32>(m, a[1] + i * 4))
                .collect::<R<_>>()?;
            ok(0)
        }
        115 => {
            if (a[0] as i32) < 0 {
                return Err(EINVAL);
            }
            let c = p.cred.lock().unwrap();
            let n = c.groups.len() as u64;
            if a[0] != 0 {
                if a[0] < n {
                    return Err(EINVAL);
                }
                for (i, g) in c.groups.iter().enumerate() {
                    write_val(m, a[1] + i as u64 * 4, g)?;
                }
            }
            ok(n)
        }
        122 | 123 => ok(p.cred.lock().unwrap().set_fs(nr == 123, a[0] as u32)),
        109 => {
            // setpgid(pid, pgid): self or a child, not a session leader.
            let pid = if a[0] == 0 { p.pid } else { a[0] as u32 };
            let pgid = if a[1] == 0 { pid } else { a[1] as u32 };
            if (a[1] as i32) < 0 {
                return Err(EINVAL);
            }
            let t = crate::proctab::get(pid).ok_or(ESRCH)?;
            let (_, my_sid) = crate::proctab::my_ids(p);
            if pid != p.pid && t.ppid != p.pid {
                return Err(ESRCH);
            }
            if pid != p.pid && t.state & crate::proctab::EXECED != 0 {
                return Err(EACCES);
            }
            if t.sid == pid || t.sid != my_sid {
                return Err(EPERM);
            }
            if pgid != pid
                && !crate::proctab::list()
                    .iter()
                    .any(|i| i.pgid == pgid && i.sid == my_sid)
            {
                return Err(EPERM);
            }
            crate::proctab::set_pgid(pid, pgid);
            ok(0)
        }
        111 => ok(crate::proctab::my_ids(p).0), // getpgrp
        112 => {
            // setsid: EPERM for a group leader
            if crate::proctab::my_ids(p).0 == p.pid {
                return Err(EPERM);
            }
            crate::proctab::set_sid(p);
            ok(p.pid)
        }
        121 | 124 => {
            // getpgid / getsid
            let i = if a[0] == 0 || a[0] as u32 == p.pid {
                crate::proctab::my_ids(p)
            } else {
                crate::proctab::get(a[0] as u32)
                    .map(|i| (i.pgid, i.sid))
                    .ok_or(ESRCH)?
            };
            ok(if nr == 121 { i.0 } else { i.1 })
        }
        118 | 120 => {
            let c = p.cred.lock().unwrap();
            let ids = if nr == 118 { c.uid } else { c.gid };
            for (&at, v) in a[..3].iter().zip(ids) {
                write_val(m, at, &v)?;
            }
            ok(0)
        }
        131 => {
            crate::signal::sigaltstack(p, a[0], a[1], ctx.regs.rsp)?;
            ok(0)
        }
        // personality: kept and handed on. shortcut: only STICKY_TIMEOUTS changes anything
        135 => {
            let new = a[0] as u32;
            let old = &p.attrs.persona;
            ok(if new == !0 {
                old.load(SeqCst)
            } else {
                old.swap(new, SeqCst)
            })
        }
        137 | 138 => {
            const TMPFS: i64 = 0x0102_1994;
            let of_path = |path: &[u8]| match path {
                _ if path.starts_with(b"/proc") => 0x9fa0,
                _ if path.starts_with(b"/sys/fs/cgroup") => 0x6367_7270,
                _ if path.starts_with(b"/sys") => 0x6265_6572,
                _ => TMPFS, // in /dev
            };
            let of_node = |n: &engine_vfs::Node, at: &[Vec<u8>]| {
                let (tmpfs, size, free) = p.vfs.ov.space(n);
                let dev = at.first().is_some_and(|c| c == b"dev");
                (if tmpfs || dev { TMPFS } else { 0x794c_7630 }, size, free)
            };
            let virt = |path: &[u8]| (of_path(path), 0, 0);
            let (ty, size, free) = if nr == 137 {
                match p.lookup(AT_FDCWD, &p.path_arg(a[0])?, true)? {
                    Target::Ov { node, comps } => of_node(&node, &comps),
                    Target::OvMissing { .. } => return Err(ENOENT),
                    Target::Virt { path, .. } => virt(&path),
                }
            } else {
                let f = p.fd(a[0])?;
                match &f.kind {
                    FileKind::Host { node, comps, .. }
                    | FileKind::Empty { node, comps }
                    | FileKind::Dir {
                        node: Some(node),
                        comps,
                        ..
                    } => of_node(node, comps),
                    // SOCKFS_MAGIC
                    FileKind::Unix(_) | FileKind::Socket(_) | FileKind::Netlink(_) => {
                        (0x534F_434B, 0, 0)
                    }
                    _ => virt(&p.file_path(&f)),
                }
            };
            let blocks = |b: u64| (b / 4096) as i64;
            let mut s = [0i64; 15];
            (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[8], s[9]) = (
                ty,
                4096,
                blocks(size),
                blocks(free),
                blocks(free),
                1 << 20,
                1 << 19,
                255,
                4096,
            );
            write_val(m, a[1], &s)?;
            ok(0)
        }
        140..=148 | 203 | 204 | 251 | 252 | 314 | 315 => ok(crate::sched::call(p, nr, a)?),
        272 => {
            use crate::fork::*;
            const ALONE: u64 = CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
            const APART: u64 = CLONE_FS | 0x400 | 0x40000; // FILES, SYSVSEM
            if a[0] & !(ALONE | APART | NAMESPACES) != 0 {
                return Err(EINVAL);
            }
            let threads = p.threads.load(SeqCst) > 1;
            if a[0] & ALONE != 0 && threads {
                return Err(EINVAL);
            }
            // shortcut: a thread cannot leave the file table or directory of the others
            if a[0] & NAMESPACES != 0 || a[0] & APART != 0 && threads {
                return Err(EPERM);
            }
            ok(0)
        }
        157 => match a[0] {
            // PR_SET_NAME names the calling thread; the process comm (ps, pidof,
            // /proc/<pid>/comm) is the main thread's (B-G18).
            15 => {
                let name: Vec<u8> = cstr(m, a[1], 16)?.into_iter().take(15).collect();
                p.set_comm(crate::current_tid(), &name);
                ok(0)
            }
            16 => {
                let mut c = p.comm_of(crate::current_tid());
                c.resize(16, 0);
                write(m, a[1], &c)?;
                ok(0)
            }
            1 => {
                if a[1] > 64 {
                    return Err(EINVAL);
                }
                let old = p.pdeathsig.swap(a[1] as u32, Ordering::SeqCst);
                if old == 0 && a[1] != 0 {
                    watch_parent_death(p);
                }
                ok(0)
            }
            2 => {
                write_val(m, a[1], &(p.pdeathsig.load(Ordering::SeqCst) as i32))?;
                ok(0)
            }
            4 if a[1] <= 1 => {
                p.attrs.dumpable.store(a[1] == 1, Ordering::SeqCst);
                ok(0)
            }
            35 if a[3..5] == [0; 2] => Err(EPERM), // SET_MM takes CAP_SYS_RESOURCE
            36 => {
                crate::proctab::set_state(crate::proctab::SUBREAPER, a[1] != 0);
                ok(0)
            }
            37 => {
                let on = crate::proctab::get(p.pid)
                    .is_some_and(|i| i.state & crate::proctab::SUBREAPER != 0);
                write_val(m, a[1], &(on as i32))?;
                ok(0)
            }
            3 => ok(p.attrs.dumpable.load(Ordering::SeqCst)),
            7 => ok((p.cred.lock().unwrap().caps.sec & SEC_KEEP_CAPS != 0) as u64),
            8 if a[1] <= 1 => {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.sec & SEC_KEEP_CAPS << 1 != 0 {
                    return Err(EPERM); // locked
                }
                k.sec = k.sec & !SEC_KEEP_CAPS | (a[1] as u32 * SEC_KEEP_CAPS);
                ok(0)
            }
            23 if a[1] <= CAP_LAST => ok((p.cred.lock().unwrap().caps.bnd >> a[1]) & 1),
            24 if a[1] <= CAP_LAST => {
                let k = &mut p.cred.lock().unwrap().caps;
                if k.eff & CAP_SETPCAP == 0 {
                    return Err(EPERM);
                }
                k.bnd &= !(1 << a[1]);
                ok(0)
            }
            38 if a[1] == 1 && a[2..5] == [0; 3] => {
                p.cred.lock().unwrap().caps.nnp = true; // one-way, kept over fork/exec
                crate::proctab::update(p);
                ok(0)
            }
            39 if a[1..5] == [0; 4] => ok(p.cred.lock().unwrap().caps.nnp as u64),
            21 => ok(crate::seccomp::mode() as u64),
            22 => match a[1] {
                1 => seccomp_strict(p),
                2 => seccomp_filter(p, 0, a[2]),
                _ => Err(EINVAL),
            },
            // GET/SET_SECUREBITS: bits are followed by their locks, which stay
            27 => ok(p.cred.lock().unwrap().caps.sec as u64),
            28 => {
                const LOCKS: u32 = 0xaa;
                let k = &mut p.cred.lock().unwrap().caps;
                let new = a[1] as u32;
                if k.eff & CAP_SETPCAP == 0
                    || a[1] > 0xff
                    || (k.sec & LOCKS) >> 1 & (k.sec ^ new) != 0
                    || k.sec & LOCKS & !new != 0
                {
                    return Err(EPERM);
                }
                k.sec = new;
                ok(0)
            }
            // SET, GET_TIMERSLACK (ns; 0 = the default). shortcut: kept, not used, and per
            // process
            29 => {
                let [now, default] = &p.attrs.slack;
                let v = if a[1] == 0 {
                    default.load(SeqCst)
                } else {
                    a[1]
                };
                now.store(v, SeqCst);
                ok(0)
            }
            30 => ok(p.attrs.slack[0].load(SeqCst)),
            // GET, SET_TSC: rdtsc always works (only the kernel can forbid it: CR4.TSD)
            25 => {
                write_val(m, a[1], &1u32)?;
                ok(0)
            }
            26 if a[1] == 1 => ok(0),
            // MCE_KILL to the default, MCE_KILL_GET, SET and GET_THP_DISABLE
            33 if a[1..5] == [0; 4] => ok(0),
            34 if a[1..5] == [0; 4] => ok(2),
            41 if a[2..5] == [0; 3] => {
                p.attrs.no_thp.store(a[1] != 0, SeqCst);
                ok(0)
            }
            42 if a[1..5] == [0; 4] => ok(p.attrs.no_thp.load(SeqCst) as u64),
            // PR_CAP_AMBIENT: IS_SET, RAISE, LOWER, CLEAR_ALL
            47 => {
                let k = &mut p.cred.lock().unwrap().caps;
                let one = 1u64.checked_shl(a[2] as u32).unwrap_or(0);
                match a[1] {
                    1..=3 if a[2] > CAP_LAST || a[3] != 0 || a[4] != 0 => return Err(EINVAL),
                    4 if a[2..5] != [0; 3] => return Err(EINVAL),
                    1 => return ok((k.amb & one != 0) as u64),
                    2 if k.perm & k.inh & one == 0 || k.sec & SEC_NO_AMBIENT_RAISE != 0 => {
                        return Err(EPERM);
                    }
                    2 => k.amb |= one,
                    3 => k.amb &= !one,
                    4 => k.amb = 0,
                    _ => return Err(EINVAL),
                }
                ok(0)
            }
            _ => Err(EINVAL),
        },
        158 => match a[0] {
            // not in the lower half: no address of a program
            ARCH_SET_FS | ARCH_SET_GS if a[1] >= (1 << 47) - 4096 => Err(EPERM),
            ARCH_SET_FS => {
                ctx.regs.fs_base = a[1];
                ok(0)
            }
            ARCH_SET_GS => {
                ctx.regs.gs_base = a[1];
                ok(0)
            }
            ARCH_GET_FS => {
                write_val(m, a[1], &ctx.regs.fs_base)?;
                ok(0)
            }
            ARCH_GET_GS => {
                write_val(m, a[1], &ctx.regs.gs_base)?;
                ok(0)
            }
            0x1011 => ok(1),       // ARCH_GET_CPUID: cpuid works
            0x1012 => Err(ENODEV), // ARCH_SET_CPUID: and cannot be made to fault
            _ => Err(EINVAL),
        },
        191..=193 => {
            let name = crate::xattr::name(m, a[1])?;
            let node = xattr_node(p, nr - 191, a[0])?.1;
            crate::xattr::known(&name)?;
            if name.starts_with(b"system.") && node.inode.is_symlink() {
                return Err(EOPNOTSUPP);
            }
            if name.starts_with(b"user.") {
                p.may(&node.inode, crate::perm::MAY_READ)?;
            }
            let v = node
                .inode
                .xattrs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
                .ok_or(ENODATA)?;
            if a[3] != 0 {
                if (v.len() as u64) > a[3] {
                    return Err(ERANGE);
                }
                write(m, a[2], &v)?;
            }
            ok(v.len())
        }
        194..=196 => {
            let node = xattr_node(p, nr - 194, a[0])?.1;
            let list: Vec<u8> = node
                .inode
                .xattrs
                .iter()
                .flat_map(|(k, _)| k.iter().copied().chain([0]))
                .collect();
            if a[2] != 0 {
                if (list.len() as u64) > a[2] {
                    return Err(ERANGE);
                }
                write(m, a[1], &list)?;
            }
            ok(list.len())
        }
        // mbind(addr, len, mode, nodes, max, flags), set_mempolicy(mode, nodes, max),
        // get_mempolicy(*mode, nodes, max, addr, flags)
        237..=239 => memory::mempolicy(p, nr, a),
        310 | 311 => crate::procself::vm_rw(p, a, nr == 311),
        188..=190 | 197..=199 => crate::xattr::change(p, nr, a),
        201 => {
            let t = now().as_secs();
            if a[0] != 0 {
                write_val(m, a[0], &t)?;
            }
            ok(t)
        }
        202 => futex(p, a),
        449 => futex_waitv(p, a),
        78 | 217 => p.getdents(a[0], a[1], a[2], nr == 78),
        218 => {
            crate::set_clear_tid(a[0]);
            ok(crate::current_tid())
        }
        228 => {
            write_val(m, a[1], &ts(clock_time(p, a[0] as u32)?))?;
            ok(0)
        }
        229 => {
            clock_time(p, a[0] as u32)?;
            if a[1] != 0 {
                write_val(
                    m,
                    a[1],
                    &Timespec {
                        tv_sec: 0,
                        tv_nsec: 1,
                    },
                )?;
            }
            ok(0)
        }
        230 => {
            match a[0] as i32 {
                // no sleeping on _RAW, _COARSE and the thread's CPU time
                3..=6 => return Err(EOPNOTSUPP),
                c if c > 11 || c == 10 => return Err(EINVAL),
                _ => {}
            }
            let d = read_ts(p, a[2])?;
            wake_alarm(p, a[0] as u32)?;
            let d = if a[1] & 1 != 0 {
                // TIMER_ABSTIME
                let base = if a[0] as u32 == CLOCK_REALTIME {
                    now()
                } else {
                    crate::timer::mono()
                };
                d.saturating_sub(base)
            } else {
                d
            };
            interruptible_sleep(p, d, if a[1] & 1 != 0 { 0 } else { a[3] })
        }
        257 => p.openat(a[0], a[1], a[2] as u32, a[3] as u32, 0),
        437 => p.openat2(a[0], a[1], a[2], a[3]),
        262 => {
            // NOFOLLOW, NO_AUTOMOUNT, EMPTY_PATH, the statx sync types
            if a[3] as u32 & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0 {
                return Err(EINVAL);
            }
            let s = p.stat_at(a[0], a[1], a[3] as u32)?;
            write_val(m, a[2], &s)?;
            ok(0)
        }
        332 => {
            // also the two sync types (not both); mask bit 31 is reserved
            let fl = a[2] as u32;
            if fl & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0
                || fl & 0x6000 == 0x6000
                || a[3] as u32 & 0x8000_0000 != 0
            {
                return Err(EINVAL);
            }
            let s = p.stat_at(a[0], a[1], fl)?;
            write_val(m, a[4], &stat_to_statx(&s))?;
            ok(0)
        }
        132 | 235 | 261 | 280 => {
            // utime (seconds), utimes / futimesat (timeval) or utimensat (timespec)
            let (d, pp, tv, fl) = match nr {
                132 | 235 => (AT_FDCWD as u64, a[0], a[1], 0),
                261 => (a[0], a[1], a[2], 0),
                _ => (a[0], a[1], a[2], a[3] as u32),
            };
            let times: Option<[Timespec; 2]> = match tv {
                0 => None,
                _ if nr == 280 => Some(read_val(m, tv)?),
                _ if nr == 132 => Some(read_val::<[i64; 2]>(m, tv)?.map(|s| Timespec {
                    tv_sec: s,
                    tv_nsec: 0,
                })),
                _ => {
                    let t: [Timeval; 2] = read_val(m, tv)?;
                    if t.iter().any(|t| !(0..1_000_000).contains(&t.tv_usec)) {
                        return Err(EINVAL);
                    }
                    Some(t.map(|t| Timespec {
                        tv_sec: t.tv_sec,
                        tv_nsec: t.tv_usec * 1000,
                    }))
                }
            };
            // both omitted: nothing is looked at, not even the name
            if nr == 280 && times.is_some_and(|t| t.iter().all(|t| t.tv_nsec == UTIME_OMIT)) {
                return ok(0);
            }
            // a null path means the file behind `d`
            if pp == 0 {
                if d as i32 == AT_FDCWD {
                    return Err(EFAULT);
                }
                if p.fd(d)?.is_path() {
                    return Err(EBADF);
                }
            }
            let t = p.ov_node(d, pp, fl & AT_SYMLINK_NOFOLLOW == 0, true)?;
            p.set_times(t, times)
        }
        273 if a[1] != 24 => Err(EINVAL),
        273 => {
            crate::signal::thread_sig().robust.store(a[0], SeqCst);
            ok(0)
        }
        // get_robust_list
        274 => {
            let sig = match a[0] as u32 {
                0 => crate::signal::thread_sig(),
                t => {
                    let own = p.gthreads.lock().unwrap().get(&t).map(|t| t.sig.clone());
                    // shortcut: of another process only whether we may ask
                    own.ok_or_else(|| match crate::proctab::get(t) {
                        Some(i) if !crate::procself::may_access(p, &i) => EPERM,
                        _ => ESRCH,
                    })?
                }
            };
            write_val(m, a[2], &24u64)?;
            write_val(m, a[1], &sig.robust.load(SeqCst))?;
            ok(0)
        }
        213 | 291 => {
            if nr == 291 && a[0] as u32 & !O_CLOEXEC != 0 || nr == 213 && a[0] as i32 <= 0 {
                return Err(EINVAL);
            }
            let f = OpenFile::new(FileKind::Epoll(Default::default()), O_RDWR);
            ok(p.fds
                .lock()
                .unwrap()
                .insert(f, nr == 291 && a[0] as u32 & O_CLOEXEC != 0)?)
        }
        233 => crate::events::ctl(p, a),
        232 | 281 | 441 => {
            let old = if nr == 232 {
                None
            } else {
                swap_mask(p, a[4], a[5])?
            };
            let r = (|| -> R<Flow> {
                let (evs, max) = (a[1], a[2] as i32);
                // the timeout and the count are checked before the fd, as Linux
                let timeout = if nr == 441 {
                    if a[3] == 0 {
                        None
                    } else {
                        Some(read_ts(p, a[3])?)
                    }
                } else {
                    (a[3] as i32 >= 0).then(|| Duration::from_millis(a[3] as i32 as u64))
                };
                if max <= 0 || max > i32::MAX / crate::events::event_size() as i32 {
                    return Err(EINVAL);
                }
                let ep = p.fd(a[0])?;
                let FileKind::Epoll(e) = &ep.kind else {
                    return Err(EINVAL);
                };
                let mut ready = Vec::new();
                wait_ready(p, timeout, |set| {
                    ready = e.collect(max as usize, set);
                    Ok(ready.len() as u64)
                })?;
                if !ready.is_empty() {
                    e.wake.set(); // the other threads that wait in it look for themselves
                }
                for (i, (ev, data)) in ready.iter().enumerate() {
                    let (lo, hi) = (*data as u32, (*data >> 32) as u32);
                    let at = evs + i as u64 * crate::events::event_size();
                    if engine_cpu::a64::active() {
                        write_val(m, at, &[*ev, 0, lo, hi])?;
                    } else {
                        write_val(m, at, &[*ev, lo, hi])?;
                    }
                }
                ok(ready.len())
            })();
            restore_mask(old, &r);
            r
        }
        284 | 290 => {
            let fl = if nr == 290 { a[1] as u32 } else { 0 };
            const EFD_SEMAPHORE: u32 = 1;
            if fl & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            let e = crate::eventfd::EventFd::new(a[0] as u32 as u64, fl & EFD_SEMAPHORE != 0)?;
            let f = OpenFile::new(FileKind::EventFd(e), O_RDWR | (fl & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
        }
        253 | 294 => {
            let fl = if nr == 294 { a[0] as u32 } else { 0 };
            if fl & !(O_NONBLOCK | O_CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            let k = FileKind::Inotify(crate::inotify::Inotify::new());
            let f = OpenFile::new(k, O_RDONLY | (fl & O_NONBLOCK));
            ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
        }
        254 => {
            use crate::inotify::*;
            let f = p.fd(a[0])?;
            let FileKind::Inotify(i) = &f.kind else {
                return Err(EINVAL);
            };
            let mask = a[2] as u32;
            let path = p.path_arg(a[1])?;
            if mask & 0xfff == 0 || mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
                return Err(EINVAL);
            }
            let key = match p.lookup(AT_FDCWD, &path, mask & IN_DONT_FOLLOW == 0)? {
                Target::Ov { node, .. } => {
                    if mask & IN_ONLYDIR != 0 && !node.inode.is_dir() {
                        return Err(ENOTDIR);
                    }
                    p.may(&node.inode, crate::perm::MAY_READ)?;
                    node.st_ino()
                }
                Target::OvMissing { .. } => return Err(ENOENT),
                // shortcut: /proc and /sys accept watches that never fire
                Target::Virt { .. } => u64::MAX,
            };
            ok(i.add(key, mask)? as usize)
        }
        255 => {
            let f = p.fd(a[0])?;
            let FileKind::Inotify(i) = &f.kind else {
                return Err(EINVAL);
            };
            i.rm(a[1] as i32)?;
            ok(0)
        }
        125 | 126 => {
            // capget/capset(hdr {version, pid}, data[n] {eff, perm, inh}).
            let n = match read_val::<u32>(m, a[0])? {
                0x1998_0330 => 1,
                0x2007_1026 | 0x2008_0522 => 2,
                _ => {
                    write_val(m, a[0], &0x2008_0522u32)?; // preferred version
                    // libcap probes with data == NULL: success after the write-back.
                    return if nr == 125 && a[1] == 0 {
                        ok(0)
                    } else {
                        Err(EINVAL)
                    };
                }
            };
            let pid = read_val::<i32>(m, a[0] + 4)?;
            if pid < 0 {
                return Err(EINVAL);
            }
            let me = pid == 0 || pid as u32 == p.pid;
            if !me && (nr == 126 || crate::proctab::get(pid as u32).is_none()) {
                return Err(if nr == 126 { EPERM } else { ESRCH });
            }
            if a[1] == 0 {
                return ok(0);
            }
            let mut c = p.cred.lock().unwrap();
            if nr == 125 {
                // shortcut: another pid reports our own sets, until caps live in the proctab.
                let k = c.caps;
                for i in 0..n {
                    let w = |v: u64| (v >> (32 * i)) as u32;
                    write_val(m, a[1] + 12 * i, &[w(k.eff), w(k.perm), w(k.inh)])?;
                }
                return ok(0);
            }
            let mut new = [0u64; 3];
            for i in 0..n {
                let d = read_val::<[u32; 3]>(m, a[1] + 12 * i)?;
                for (v, x) in new.iter_mut().zip(d) {
                    *v |= (x as u64) << (32 * i);
                }
            }
            let [eff, perm, inh] = new;
            let k = &mut c.caps;
            let setpcap = k.eff & CAP_SETPCAP != 0;
            if perm & !k.perm != 0
                || eff & !perm != 0
                || (!setpcap && inh & !(k.inh | k.perm) != 0)
                || inh & !(k.inh | k.bnd) != 0
            {
                return Err(EPERM);
            }
            (k.eff, k.perm, k.inh) = (eff, perm, inh);
            k.amb &= perm & inh;
            ok(0)
        }
        285 => crate::files::fallocate(p, a),
        451 => crate::files::cachestat(p, a),
        139 => crate::files::sysfs(p, a),
        136 => crate::files::ustat(p, a),
        153 => Err(EPERM), // vhangup: Docker grants no CAP_SYS_TTY_CONFIG
        302 => prlimit(p, a[0] as u32, a[1], a[2], a[3]),
        309 => {
            for (at, v) in [(a[0], crate::sched::cpu(p)), (a[1], 0)] {
                if at != 0 {
                    write_val(m, at, &v)?;
                }
            }
            ok(0)
        }
        // seccomp(op, flags, args): strict, filter, GET_ACTION_AVAIL, GET_NOTIF_SIZES
        317 => match a[0] {
            0 if a[1] != 0 || a[2] != 0 => Err(EINVAL),
            0 => seccomp_strict(p),
            1 => seccomp_filter(p, a[1], a[2]),
            2 if a[1] != 0 => Err(EINVAL),
            2 => crate::seccomp::action_avail(read_val::<u32>(m, a[2])?).map(|_| Flow::Ret(0)),
            3 if a[1] != 0 => Err(EINVAL),
            3 => {
                write(m, a[2], &[80, 0, 24, 0, 64, 0])?; // seccomp_notif / _resp / data sizes
                ok(0)
            }
            _ => Err(EINVAL),
        },
        // GRND_NONBLOCK 1, GRND_RANDOM 2, GRND_INSECURE 4
        318 if a[2] & !7 != 0 || a[2] & 6 == 6 => Err(EINVAL),
        318 => {
            let n = a[1].min(1 << 25) as usize;
            ok(fill(m, a[0], n, false, |b| {
                getrandom(b);
                Ok(b.len())
            })?)
        }
        436 => crate::files::close_range(p, a),
        // setns: only a namespace of the kind named can be refused for its rights
        308 => {
            let types = [
                (&b"time"[..], 0x80),
                (b"mnt", 0x2_0000),
                (b"cgroup", 0x200_0000),
                (b"uts", 0x400_0000),
                (b"ipc", 0x800_0000),
                (b"user", 0x1000_0000),
                (b"pid", 0x2000_0000),
                (b"net", 0x4000_0000),
            ];
            let want = a[1] as u32;
            let fits = match &p.fd(a[0])?.kind {
                FileKind::PidFd(_) => want != 0 && want & !0x7e02_0080 == 0,
                // an opened /proc/PID/ns/NAME has the path "NAME:[inode]"; nobody may enter
                // the user namespace that they are in
                FileKind::Mem { path, .. } => types.iter().any(|(n, ty)| {
                    let rest = path.strip_prefix(*n);
                    rest.is_some_and(|r| r.starts_with(b":["))
                        && *n != b"user"
                        && [0, *ty].contains(&want)
                }),
                _ => false,
            };
            Err(if fits { EPERM } else { EINVAL })
        }
        // clock_settime: the clock and the time before the right to set it
        227 => {
            let id = a[0] as i32;
            if id > 0 {
                return Err(EINVAL);
            }
            let t: Timespec = read_val(m, a[1])?;
            let fits = (0..1_000_000_000).contains(&t.tv_nsec) && SETTABLE.contains(&t.tv_sec);
            Err(if fits || id < 0 { EPERM } else { EINVAL })
        }
        // What takes a capability that Docker does not grant: syslog, acct, swapon/off, reboot,
        // set{host,domain}name, iopl, ioperm, modules, quotactl, kexec, perf,
        // fanotify, bpf, userfaultfd, mounts, pivot_root (callers such as unshare(1)
        // expect EPERM). Keys and io_uring: see `seccomp::profile`.
        103
        | 155
        | 163
        | 165..=173
        | 175
        | 176
        | 179
        | 246
        | 298
        | 300
        | 301
        | 313
        | 320
        | 321
        | 323
        | 428..=433
        | 442
        | 443 => Err(EPERM),
        _ => {
            // libc does without rseq
            if p.strace || nr != 334 && std::env::var_os("WINLINUX_WARN").is_some() {
                eprintln!(
                    "winlinux: unimplemented syscall {} ({nr})",
                    engine_abi::sysno::name(nr).unwrap_or("?")
                );
            }
            Err(ENOSYS)
        }
    }
}
