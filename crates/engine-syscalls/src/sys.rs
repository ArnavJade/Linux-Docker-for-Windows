//! Syscall dispatcher (x86-64 numbers): one `match` for all calls. What takes more than a few
//! lines is a function `sys_NAME` in the file of its area.
use crate::attr::no_owner;
use crate::clock::read_ts;
use crate::clone::clone3;
use crate::futex_call::{futex, futex_waitv};
use crate::guest::{read_val, write_val};
use crate::poll::{leave_rest, wait_ready};
use crate::rlimit::prlimit;
use crate::vfs::{FileKind, OpenFile, Target};
use crate::{Flow, Process, R, memory};
use engine_abi::Timeval;
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::ThreadCtx;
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
        85 => crate::open::sys_creat(p, a),
        3 => ok(p.fds.lock().unwrap().close(a[0] as i32).map(|_| 0)?),
        4 | 6 => crate::stat::sys_stat(p, nr, a),
        5 => crate::stat::sys_fstat(p, a),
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
        65 | 220 => crate::sysvipc::sys_semop(p, nr, a),
        66 => crate::sysvipc::sys_semctl(p, a),
        68 => ok(crate::sysvipc::msgget(p, a[0] as i32, a[1])?),
        69 => ok(crate::sysvipc::msgsnd(p, a[0] as i32, a[1], a[2], a[3])?),
        70 => crate::sysvipc::sys_msgrcv(p, a),
        71 => ok(crate::sysvipc::msgctl(p, a[0] as i32, a[1], a[2])?),
        206..=210 | 333 => crate::aio::call(p, nr, a),
        240..=245 => ok(crate::mqueue::call(p, nr, a)?),
        11 => memory::munmap(p, a[0], a[1]),
        12 => ok(p.mem.brk(a[0])),
        13 => crate::sigcalls::sys_rt_sigaction(p, a),
        // rt_sigprocmask / rt_sigsuspend with a sigset of another size
        14 if a[3] != 8 => Err(EINVAL),
        130 if a[1] != 8 => Err(EINVAL),
        14 => crate::sigcalls::sys_rt_sigprocmask(p, a),
        15 => crate::sigcalls::sys_rt_sigreturn(p, ctx),
        127 => crate::sigcalls::sys_rt_sigpending(p, a),
        128 => crate::sigcalls::sys_rt_sigtimedwait(p, a),
        130 => crate::sigcalls::sys_rt_sigsuspend(p, a),
        16 => crate::ioctl::sys_ioctl(p, a),
        19 | 20 | 295 | 296 | 327 | 328 => crate::files::vectored(p, nr, a),
        21 | 269 | 439 => crate::stat::sys_access(p, nr, a),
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
        24 => crate::sched::sys_sched_yield(),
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
        34 => crate::sigcalls::sys_pause(p),
        35 => crate::clock::sys_nanosleep(p, a),
        36 => crate::timer::sys_getitimer(p, a),
        37 => crate::timer::sys_alarm(p, a),
        38 => crate::timer::sys_setitimer(p, a),
        222 => crate::timer::sys_timer_create(p, a),
        // the interval timers have negative numbers in `Timers`
        223..=226 if (a[0] as i32) < 0 => Err(EINVAL),
        223 => crate::timer::sys_timer_settime(p, a),
        224 => crate::timer::sys_timer_gettime(p, a),
        225 => ok(p.timers.overrun(a[0] as i32)?),
        226 => crate::timer::sys_timer_delete(p, a),
        283 => crate::timer::sys_timerfd_create(p, a),
        286 | 287 => crate::timer::sys_timerfd(p, nr, a),
        282 | 289 => crate::sigcalls::sys_signalfd(p, nr, a),
        39 => ok(p.pid),
        186 => ok(crate::current_tid()),
        40 => crate::files::sendfile(p, a),
        48 => crate::shutdown::sys_shutdown(p, nr, a),
        41..=55 | 288 | 299 | 307 => crate::net::call(p, nr, a),
        275 | 276 | 326 => crate::splice::call(p, nr, a),
        278 => crate::files::vmsplice(p, a),
        56 => crate::clone::sys_clone(p, ctx, a),
        57 => ok(crate::fork::fork(p, ctx, 17, 0, 0, 0, 0, 0)?),
        58 => crate::clone::sys_vfork(p, ctx),
        435 => clone3(p, ctx, a),
        434 => crate::pidfd::sys_pidfd_open(p, a),
        424 => ok(crate::sigsend::pidfd_send_signal(
            p, a[0], a[1], a[2], a[3],
        )?),
        438 => crate::pidfd::sys_pidfd_getfd(p, a),
        22 | 293 => crate::ring::sys_pipe(p, nr, a),
        59 | 322 => crate::clone::sys_execve(p, nr, a),
        60 => Ok(Flow::ThreadExit((a[0] & 0xff) as i32)),
        231 => Ok(Flow::Exit((a[0] & 0xff) as i32)),
        101 => crate::ptrace::call(p, a),
        61 => crate::wait::sys_wait4(p, a),
        247 => crate::wait::sys_waitid(p, a),
        62 => ok(crate::sigsend::kill(p, a[0] as i32, a[1])?),
        200 => ok(crate::sigsend::tkill(p, None, a[0] as i32, a[1])?),
        234 => crate::sigsend::sys_tgkill(p, a),
        129 => ok(crate::sigsend::queue(p, a[0] as i32, None, a[1], a[2])?),
        297 => crate::sigsend::sys_rt_tgsigqueueinfo(p, a),
        63 => crate::sysinfo::sys_uname(p, a),
        72 => crate::fcntl::sys_fcntl(p, a),
        73 => crate::fcntl::sys_flock(p, a),
        74 | 75 | 306 => crate::files::sync(p, nr, a),
        277 | 221 | 187 => crate::files::advise(p, nr, a),
        162 => ok(0), // shortcut: sync flushes nothing (would need every open upper file)
        76 => crate::truncate::sys_truncate(p, a),
        77 => truncate(p, &*p.fd(a[0])?, a[1]),
        79 => crate::dirs::sys_getcwd(p, a),
        80 => crate::dirs::sys_chdir(p, a),
        161 => crate::dirs::sys_chroot(p, a),
        81 => crate::dirs::sys_fchdir(p, a),
        82 | 264 | 316 => crate::names::sys_rename(p, nr, a),
        83 | 258 => crate::names::sys_mkdir(p, nr, a),
        133 | 259 => crate::names::sys_mknod(p, nr, a),
        // Docker's overlay cannot name files by handle, and grants no CAP_DAC_READ_SEARCH
        303 => crate::names::sys_name_to_handle_at(p, a),
        304 => Err(EPERM),
        319 => crate::memfd::create(p, a),
        84 | 87 | 263 => crate::names::sys_unlink(p, nr, a),
        86 | 265 => crate::names::sys_link(p, nr, a),
        88 | 266 => crate::names::sys_symlink(p, nr, a),
        89 => p.readlinkat(AT_FDCWD as u64, a[0], a[1], a[2]),
        267 => p.readlinkat(a[0], a[1], a[2], a[3]),
        // shortcut: what has no owner here forgets a new one, and a new mode
        90 | 92 | 260 | 268 | 452 if p.ownerless(nr, &a) => p
            .may_change_any(matches!(nr, 92 | 260))
            .map(|_| Flow::Ret(0)),
        91 if !p.fd(a[0])?.is_path() && no_owner(&*p.fd(a[0])?) => ok(0),
        90 | 91 | 268 | 452 => crate::attr::sys_chmod(p, nr, a),
        92 | 93 | 94 | 260 => crate::attr::sys_chown(p, nr, a),
        95 => ok(p.umask.swap(a[0] as u32 & 0o777, Ordering::Relaxed)),
        96 => crate::clock::sys_gettimeofday(p, a),
        164 => crate::clock::sys_settimeofday(p, a),
        159 | 305 => crate::clock::sys_adjtimex(p, nr, a),
        97 => prlimit(p, 0, a[0], 0, a[1]),
        160 => prlimit(p, 0, a[0], a[1], 0),
        98 => crate::rusage::sys_getrusage(p, a),
        99 => crate::sysinfo::sys_sysinfo(p, a),
        100 => crate::rusage::sys_times(p, a),
        110 => ok(crate::proctab::ppid(p)),
        102 => ok(p.cred.lock().unwrap().uid[0]),
        107 => ok(p.cred.lock().unwrap().uid[1]),
        104 => ok(p.cred.lock().unwrap().gid[0]),
        108 => ok(p.cred.lock().unwrap().gid[1]),
        105 | 106 => crate::cred::sys_setuid(p, nr, a),
        113 | 114 => crate::cred::sys_setreuid(p, nr, a),
        117 | 119 => crate::cred::sys_setresuid(p, nr, a),
        116 => crate::cred::sys_setgroups(p, a),
        115 => crate::cred::sys_getgroups(p, a),
        122 | 123 => ok(p.cred.lock().unwrap().set_fs(nr == 123, a[0] as u32)),
        109 => crate::session::sys_setpgid(p, a),
        111 => ok(crate::proctab::my_ids(p).0), // getpgrp
        112 => crate::session::sys_setsid(p),
        121 | 124 => crate::session::sys_getpgid(p, nr, a),
        118 | 120 => crate::cred::sys_getresuid(p, nr, a),
        131 => crate::sigcalls::sys_sigaltstack(p, ctx, a),
        135 => crate::procctl::sys_personality(p, a),
        137 | 138 => crate::stat::sys_statfs(p, nr, a),
        140..=148 | 203 | 204 | 251 | 252 | 314 | 315 => ok(crate::sched::call(p, nr, a)?),
        272 => crate::clone::sys_unshare(p, a),
        157 => crate::procctl::sys_prctl(p, a),
        158 => crate::procctl::sys_arch_prctl(p, ctx, a),
        191..=193 => crate::xattr::sys_getxattr(p, nr, a),
        194..=196 => crate::xattr::sys_listxattr(p, nr, a),
        // mbind(addr, len, mode, nodes, max, flags), set_mempolicy(mode, nodes, max),
        // get_mempolicy(*mode, nodes, max, addr, flags)
        237..=239 => memory::mempolicy(p, nr, a),
        310 | 311 => crate::procself::vm_rw(p, a, nr == 311),
        188..=190 | 197..=199 => crate::xattr::change(p, nr, a),
        201 => crate::clock::sys_time(p, a),
        202 => futex(p, a),
        449 => futex_waitv(p, a),
        78 | 217 => p.getdents(a[0], a[1], a[2], nr == 78),
        218 => crate::clone::sys_set_tid_address(a),
        228 => crate::clock::sys_clock_gettime(p, a),
        229 => crate::clock::sys_clock_getres(p, a),
        230 => crate::clock::sys_clock_nanosleep(p, a),
        257 => p.openat(a[0], a[1], a[2] as u32, a[3] as u32, 0),
        437 => p.openat2(a[0], a[1], a[2], a[3]),
        262 => crate::stat::sys_newfstatat(p, a),
        332 => crate::stat::sys_statx(p, a),
        132 | 235 | 261 | 280 => crate::attr::sys_utime(p, nr, a),
        273 if a[1] != 24 => Err(EINVAL),
        273 => crate::futex_call::sys_set_robust_list(a),
        274 => crate::futex_call::sys_get_robust_list(p, a),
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
        125 | 126 => crate::cred::sys_capget(p, nr, a),
        285 => crate::files::fallocate(p, a),
        451 => crate::files::cachestat(p, a),
        139 => crate::files::sysfs(p, a),
        136 => crate::files::ustat(p, a),
        153 => Err(EPERM), // vhangup: Docker grants no CAP_SYS_TTY_CONFIG
        302 => prlimit(p, a[0] as u32, a[1], a[2], a[3]),
        309 => crate::sched::sys_getcpu(p, a),
        317 => crate::seccomp::sys_seccomp(p, a),
        // GRND_NONBLOCK 1, GRND_RANDOM 2, GRND_INSECURE 4
        318 if a[2] & !7 != 0 || a[2] & 6 == 6 => Err(EINVAL),
        318 => crate::sysinfo::sys_getrandom(p, a),
        436 => crate::files::close_range(p, a),
        308 => crate::clone::sys_setns(p, a),
        227 => crate::clock::sys_clock_settime(p, a),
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
        _ => unimplemented(p, nr),
    }
}

fn unimplemented(p: &Arc<Process>, nr: u64) -> R<Flow> {
    // libc does without rseq
    if p.strace || nr != 334 && std::env::var_os("WINLINUX_WARN").is_some() {
        eprintln!(
            "winlinux: unimplemented syscall {} ({nr})",
            engine_abi::sysno::name(nr).unwrap_or("?")
        );
    }
    Err(ENOSYS)
}
