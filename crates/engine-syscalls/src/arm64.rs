//! The border of linux/arm64: `SVC #0` has the asm-generic numbers and a few other flag
//! values and layouts. What differs is translated here; the rest is `sys::dispatch`.
use crate::guest::write_val;
use crate::{Flow, Process, R, sys};
use engine_abi::errno::*;
use engine_abi::{Stat, sysno};
use engine_cpu::ThreadCtx;
use std::sync::{Arc, OnceLock};

// include/uapi/asm-generic/unistd.h: 0..=243, 260..=294 and 424 up (as x86-64)
const LOW: &str = "io_setup io_destroy io_submit io_cancel io_getevents setxattr lsetxattr \
fsetxattr getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr removexattr lremovexattr \
fremovexattr getcwd lookup_dcookie eventfd2 epoll_create1 epoll_ctl epoll_pwait dup dup3 fcntl \
inotify_init1 inotify_add_watch inotify_rm_watch ioctl ioprio_set ioprio_get flock mknodat mkdirat \
unlinkat symlinkat linkat renameat umount2 mount pivot_root nfsservctl statfs fstatfs truncate \
ftruncate fallocate faccessat chdir fchdir chroot fchmod fchmodat fchownat fchown openat close \
vhangup pipe2 quotactl getdents64 lseek read write readv writev pread64 pwrite64 preadv pwritev \
sendfile pselect6 ppoll signalfd4 vmsplice splice tee readlinkat newfstatat fstat sync fsync \
fdatasync sync_file_range timerfd_create timerfd_settime timerfd_gettime utimensat acct capget \
capset personality exit exit_group waitid set_tid_address unshare futex set_robust_list \
get_robust_list nanosleep getitimer setitimer kexec_load init_module delete_module timer_create \
timer_gettime timer_getoverrun timer_settime timer_delete clock_settime clock_gettime clock_getres \
clock_nanosleep syslog ptrace sched_setparam sched_setscheduler sched_getscheduler sched_getparam \
sched_setaffinity sched_getaffinity sched_yield sched_get_priority_max sched_get_priority_min \
sched_rr_get_interval restart_syscall kill tkill tgkill sigaltstack rt_sigsuspend rt_sigaction \
rt_sigprocmask rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigreturn setpriority getpriority \
reboot setregid setgid setreuid setuid setresuid getresuid setresgid getresgid setfsuid setfsgid \
times setpgid getpgid getsid setsid getgroups setgroups uname sethostname setdomainname getrlimit \
setrlimit getrusage umask prctl getcpu gettimeofday settimeofday adjtimex getpid getppid getuid \
geteuid getgid getegid gettid sysinfo mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify \
mq_getsetattr msgget msgctl msgrcv msgsnd semget semctl semtimedop semop shmget shmctl shmat shmdt \
socket socketpair bind listen accept connect getsockname getpeername sendto recvfrom setsockopt \
getsockopt shutdown sendmsg recvmsg readahead brk munmap mremap add_key request_key keyctl clone \
execve mmap fadvise64 swapon swapoff mprotect msync mlock munlock mlockall munlockall mincore \
madvise remap_file_pages mbind get_mempolicy set_mempolicy migrate_pages move_pages \
rt_tgsigqueueinfo perf_event_open accept4 recvmmsg";
const MID: &str = "wait4 prlimit64 fanotify_init fanotify_mark name_to_handle_at \
open_by_handle_at clock_adjtime syncfs setns sendmmsg process_vm_readv process_vm_writev kcmp \
finit_module sched_setattr sched_getattr renameat2 seccomp getrandom memfd_create bpf execveat \
userfaultfd membarrier mlock2 copy_file_range preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free \
statx io_pgetevents rseq kexec_file_load";

const NONE: u64 = u64::MAX;

fn table() -> &'static [u64] {
    static T: OnceLock<Vec<u64>> = OnceLock::new();
    T.get_or_init(|| {
        let x86: std::collections::HashMap<&str, u64> = (0..=462)
            .filter_map(|n| Some((sysno::name(n)?, n)))
            .collect();
        let mut t = vec![NONE; 295];
        for (from, names) in [(0, LOW), (260, MID)] {
            for (k, n) in names.split_ascii_whitespace().enumerate() {
                t[from + k] = x86.get(n).copied().unwrap_or(NONE);
            }
        }
        t
    })
}

/// The x86-64 number of the same call; `u64::MAX` for none.
pub fn x86_nr(nr: u64) -> u64 {
    match nr {
        424.. => nr,
        _ => table().get(nr as usize).copied().unwrap_or(NONE),
    }
}

/// uname's machine.
pub(crate) fn machine() -> &'static [u8] {
    if engine_cpu::a64::active() {
        b"aarch64"
    } else {
        b"x86_64"
    }
}

/// O_DIRECT, O_LARGEFILE, O_DIRECTORY and O_NOFOLLOW: (arm64, x86-64).
const OPEN_BITS: [(u64, u64); 4] = [
    (0o200000, 0o40000),
    (0o400000, 0o100000),
    (0o40000, 0o200000),
    (0o100000, 0o400000),
];

fn open_flags(f: u64, to_x86: bool) -> u64 {
    let pick = |(a, x): (u64, u64)| if to_x86 { (a, x) } else { (x, a) };
    let all = OPEN_BITS.iter().fold(0, |m, &(a, _)| m | a);
    OPEN_BITS
        .iter()
        .map(|&b| pick(b))
        .filter(|(from, _)| f & from != 0)
        .fold(f & !all, |v, (_, to)| v | to)
}

/// asm-generic `struct stat`, 128 bytes.
fn stat(s: &Stat) -> [u64; 16] {
    let pair = |lo: u32, hi: u32| lo as u64 | (hi as u64) << 32;
    [
        s.st_dev,
        s.st_ino,
        pair(s.st_mode, s.st_nlink as u32),
        pair(s.st_uid, s.st_gid),
        s.st_rdev,
        0,
        s.st_size as u64,
        pair(s.st_blksize as u32, 0),
        s.st_blocks as u64,
        s.st_atime as u64,
        s.st_atime_nsec as u64,
        s.st_mtime as u64,
        s.st_mtime_nsec as u64,
        s.st_ctime as u64,
        s.st_ctime_nsec as u64,
        0,
    ]
}

/// The result of a call answered here.
fn answer(p: &Process, x: u64, a: &[u64; 6], r: R<u64>) -> Flow {
    let v = r.unwrap_or_else(|e| -(e as i64) as u64);
    if p.strace {
        eprintln!(
            "[strace {}] {}({:#x}, {:#x}, {:#x}, {:#x}) = {v:#x} (arm64)",
            crate::current_tid(),
            sysno::name(x).unwrap_or("?"),
            a[0],
            a[1],
            a[2],
            a[3]
        );
    }
    Flow::Ret(v)
}

/// System call `nr` of an arm64 thread.
pub fn dispatch(p: &Arc<Process>, ctx: &mut ThreadCtx, nr: u64, mut a: [u64; 6]) -> Flow {
    let x = x86_nr(nr);
    match nr {
        // newfstatat, fstat
        79 => {
            return answer(
                p,
                x,
                &a,
                p.stat_at(a[0], a[1], a[3] as u32).and_then(|s| {
                    write_val(&p.mem, a[2], &stat(&s))?;
                    Ok(0)
                }),
            );
        }
        80 => {
            return answer(
                p,
                x,
                &a,
                p.fd(a[0]).and_then(|f| {
                    write_val(&p.mem, a[1], &stat(&p.fstat_file(&f)))?;
                    Ok(0)
                }),
            );
        }
        139 => {
            return match crate::signal::a64::sigreturn(p, ctx) {
                Ok(()) => Flow::Resume,
                Err(_) => Flow::Killed(11),
            };
        }
        // ptrace, rseq (absent is fine), openat2 (flags in memory)
        117 | 293 | 437 => return answer(p, x, &a, Err(ENOSYS)),
        // openat, open_by_handle_at
        56 | 265 => a[2] = open_flags(a[2], true),
        // pipe2 (O_DIRECT)
        59 => a[1] = open_flags(a[1], true),
        // fcntl F_SETFL
        25 if a[1] == 4 => a[2] = open_flags(a[2], true),
        // clone: tls comes before ctid
        220 => a.swap(3, 4),
        // mmap, mprotect: PROT_BTI and PROT_MTE mean nothing here
        222 | 226 => a[2] &= !0x30,
        _ => {}
    }
    if x == NONE {
        return answer(p, x, &a, Err(ENOSYS));
    }
    match sys::dispatch(p, ctx, x, a) {
        // fcntl F_GETFL
        Flow::Ret(v) if nr == 25 && a[1] == 3 && (v as i64) >= 0 => Flow::Ret(open_flags(v, false)),
        f => f,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(LOW.split_ascii_whitespace().count(), 244);
        assert_eq!(MID.split_ascii_whitespace().count(), 35);
        for (arm, name) in [
            (56, "openat"),
            (64, "write"),
            (79, "newfstatat"),
            (93, "exit"),
            (139, "rt_sigreturn"),
            (172, "getpid"),
            (192, "semtimedop"),
            (220, "clone"),
            (243, "recvmmsg"),
            (260, "wait4"),
            (278, "getrandom"),
            (291, "statx"),
            (435, "clone3"),
        ] {
            assert_eq!(sysno::name(x86_nr(arm)), Some(name), "{arm}");
        }
        assert_eq!(open_flags(0o40000 | 0o100, true), 0o200000 | 0o100);
        assert_eq!(open_flags(open_flags(0o740000, true), false), 0o740000);
    }
}
