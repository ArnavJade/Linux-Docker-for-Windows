// Process-table fixture: zombies and sleepers in /proc, subreaper and orphans (also of a
// killed parent and of CLONE_PARENT), who may signal whom, setpgid after exec, id checks
// of the wait and kill calls. Runs as pid 1. Prints "procs OK".
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn getpid() -> i32;
    fn getppid() -> i32;
    fn pause() -> i32;
    fn usleep(us: u32) -> i32;
    fn pipe(fd: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn clone(f: extern "C" fn(*mut c_void) -> i32, stack: *mut u8, flags: i32, arg: *mut c_void, ...) -> i32;
    fn prctl(op: i32, ...) -> i32;
    fn syscall(n: i64, ...) -> i64;
}

const ESRCH: i32 = 3;
const EPERM: i32 = 1;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const SIGKILL: i32 = 9;
const SIGUSR1: i32 = 10;
const SIGCHLD: i32 = 17;
const PR_SET_SUB: i32 = 36;
const PR_GET_SUB: i32 = 37;

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

/// Forks a child that runs `f` and exits with its result.
fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit of the child.
        unsafe { _exit(c) }
    }
    pid
}

fn wait(pid: i32) -> (i32, i32) {
    let mut st = 0;
    // SAFETY: st is a valid out-pointer.
    let r = unsafe { waitpid(pid, &mut st, 0) };
    (r, st)
}

fn state(pid: i32) -> Option<char> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    s.rsplit_once(") ")?.1.chars().next()
}

fn until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "timed out: {what}");
        // SAFETY: plain sleep.
        unsafe { usleep(2000) };
    }
}

fn pipes() -> [i32; 2] {
    let mut p = [0; 2];
    // SAFETY: two ints.
    assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
    p
}

fn send(fd: i32, v: i32) {
    // SAFETY: four bytes of v.
    assert_eq!(unsafe { write(fd, v.to_le_bytes().as_ptr(), 4) }, 4);
}

fn recv(fd: i32) -> i32 {
    let mut b = [0u8; 4];
    // SAFETY: four bytes.
    assert_eq!(unsafe { read(fd, b.as_mut_ptr(), 4) }, 4);
    i32::from_le_bytes(b)
}

static CHLD: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_chld(_: i32) {
    CHLD.fetch_add(1, SeqCst);
}

fn zombies_and_sleepers() {
    let c = spawn(|| 5);
    until("zombie", || state(c) == Some('Z'));
    // SAFETY: plain syscalls.
    unsafe {
        assert_eq!(kill(c, 0), 0, "a zombie still exists");
        assert_eq!(kill(c, SIGKILL), 0);
    }
    assert_eq!(wait(c), (c, 5 << 8));
    assert_eq!(state(c), None, "reaped: the row is gone");
    // SAFETY: plain syscall.
    assert_eq!((unsafe { kill(c, 0) }, errno()), (-1, ESRCH));

    let c = spawn(|| {
        // SAFETY: plain syscall.
        unsafe { pause() };
        0
    });
    until("sleeping child", || state(c) == Some('S'));
    // SAFETY: plain syscall.
    unsafe { kill(c, SIGKILL) };
    assert_eq!(wait(c), (c, SIGKILL));
}

/// A forks B and ends without waiting: B's parent is `reaper`, which can wait for it.
fn orphan(reaper: i32, kill_parent: bool) {
    let (up, down) = (pipes(), pipes());
    let a = spawn(move || {
        let mut sub = -1;
        // SAFETY: valid out-pointer; a subreaper flag is not inherited.
        assert_eq!(unsafe { prctl(PR_GET_SUB, &mut sub) }, 0);
        assert_eq!(sub, 0);
        spawn(move || {
            // SAFETY: plain syscalls.
            send(up[1], unsafe { getpid() });
            recv(down[0]);
            // SAFETY: as above.
            send(up[1], unsafe { getppid() });
            7
        });
        if kill_parent {
            // SAFETY: plain syscall.
            unsafe { pause() };
        }
        0
    });
    let b = recv(up[0]);
    if kill_parent {
        // SAFETY: plain syscall.
        unsafe { kill(a, SIGKILL) };
    }
    assert_eq!(wait(a).0, a);
    send(down[1], 0);
    assert_eq!(recv(up[0]), reaper, "getppid of the orphan");
    assert_eq!(wait(b), (b, 7 << 8), "the new parent reaps the orphan");
    for fd in up.into_iter().chain(down) {
        // SAFETY: our own pipe ends.
        unsafe { close(fd) };
    }
}

/// An orphan that had already ended is reaped by the new parent too.
fn orphan_zombie() {
    let up = pipes();
    let a = spawn(move || {
        let b = spawn(|| 9);
        until("grandchild zombie", || state(b) == Some('Z'));
        send(up[1], b);
        0
    });
    let b = recv(up[0]);
    assert_eq!(wait(a), (a, 0));
    assert_eq!(wait(b), (b, 9 << 8));
}

fn clone_parent() {
    let up = pipes();
    // SAFETY: plain syscall.
    let me = unsafe { getpid() };
    let a = spawn(move || {
        // SAFETY: clone without CLONE_VM and no new stack is a fork.
        let c = unsafe { syscall(56, 0x8000 | SIGCHLD as i64, 0, 0, 0, 0) };
        if c == 0 {
            // SAFETY: plain syscalls.
            unsafe { _exit((getppid() != me) as i32) }
        }
        send(up[1], c as i32);
        3
    });
    let c = recv(up[0]);
    assert_eq!(wait(a), (a, 3 << 8));
    assert_eq!(wait(c), (c, 0), "CLONE_PARENT: the child is our child");
}

/// CLONE_VM shares the memory: the child finds its id where CLONE_PARENT_SETTID put it.
fn parent_settid() {
    extern "C" fn child(tid: *mut c_void) -> i32 {
        // SAFETY: the parent's AtomicI32; getpid has no arguments.
        unsafe { ((*(tid as *const AtomicI32)).load(SeqCst) != getpid()) as i32 }
    }
    let tid = AtomicI32::new(0);
    let mut stack = vec![0u128; 4096];
    let at = tid.as_ptr();
    // SAFETY: the child gets its own stack; CLONE_VFORK keeps both alive until it ends.
    let c = unsafe {
        let top = stack.as_mut_ptr().add(stack.len()).cast();
        // CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID
        let flags = 0x100 | 0x4000 | 0x10_0000 | SIGCHLD;
        clone(child, top, flags, at.cast(), at)
    };
    assert!(c > 0, "clone: {}", errno());
    assert_eq!(tid.load(SeqCst), c);
    assert_eq!(wait(c), (c, 0), "the child did not see its id");
}

/// A child of CLONE_VM | CLONE_VFORK leaves what it wrote on the heap and in the frame of the
/// caller, as posix_spawn of glibc needs to tell of a failed execve. With a second thread that
/// writes beside it, nothing of that thread is lost.
fn vfork_memory() {
    struct Told {
        heap: *mut i32,
        err: i32,
    }
    extern "C" fn child(t: *mut c_void) -> i32 {
        // SAFETY: `Told` of the caller, who waits; the paths are C strings.
        unsafe {
            let t = &mut *(t as *mut Told);
            *t.heap = 7;
            let none: *const u8 = std::ptr::null();
            syscall(59, c"/no/such/program".as_ptr(), &none, &none);
            t.err = errno();
            _exit(3)
        }
    }
    let run = || {
        let mut stack = vec![0u128; 4096];
        let mut heap = Box::new(0);
        let mut t = Told { heap: &mut *heap, err: 0 };
        // SAFETY: as in `parent_settid`.
        let c = unsafe {
            let top = stack.as_mut_ptr().add(stack.len()).cast();
            clone(child, top, 0x100 | 0x4000 | SIGCHLD, (&raw mut t).cast())
        };
        assert_eq!(wait(c), (c, 3 << 8));
        // SAFETY: both are alive; volatile, as the compiler knows nothing of the child.
        unsafe { ((&raw const t.err).read_volatile(), (&raw const *heap).read_volatile()) }
    };
    assert_eq!(run(), (2, 7));
    let count = AtomicU32::new(0);
    let stop = AtomicU32::new(0);
    std::thread::scope(|s| {
        let t = s.spawn(|| {
            let mut n = 0;
            while stop.load(SeqCst) == 0 {
                assert_eq!(count.fetch_add(1, SeqCst), n, "the child undid a write");
                n += 1;
            }
        });
        for _ in 0..5 {
            assert_eq!(run().0, 2);
        }
        stop.store(1, SeqCst);
        t.join().unwrap();
    });
}

/// While a process ends, its other threads do not go on and see its files closed.
fn exit_with_threads() {
    for i in 0..30 {
        let c = spawn(|| {
            for _ in 0..3 {
                std::thread::spawn(|| loop {
                    // SAFETY: F_GETFD (72, 1) and exit_group with scalar arguments.
                    unsafe {
                        if syscall(72, 1, 1) < 0 {
                            syscall(231, 2);
                        }
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(3));
            0
        });
        assert_eq!(wait(c), (c, 0), "round {i}");
    }
}

fn who_may_signal() {
    let target = spawn(|| {
        // SAFETY: plain syscall.
        unsafe { pause() };
        0
    });
    let c = spawn(move || {
        // SAFETY: plain syscalls; setresuid(nobody) drops CAP_KILL.
        unsafe {
            assert_eq!(syscall(117, 65534, 65534, 65534), 0);
            assert_eq!((kill(target, SIGKILL), errno()), (-1, EPERM));
            assert_eq!((kill(1, SIGUSR1), errno()), (-1, EPERM));
            assert_eq!((kill(target, 0), errno()), (-1, EPERM));
        }
        0
    });
    assert_eq!(wait(c), (c, 0));
    // SAFETY: plain syscall.
    unsafe { kill(target, SIGKILL) };
    assert_eq!(wait(target), (target, SIGKILL));
}

fn id_checks() {
    assert_eq!((wait(i32::MIN).0, errno()), (-1, ESRCH));
    // SAFETY: plain syscalls with scalar arguments.
    unsafe {
        let me = getpid() as i64;
        let tid = syscall(186);
        // tkill, then tgkill: bad ids, bad signal, a group that is not ours
        assert_eq!((syscall(200, -1i64, 0), errno()), (-1, EINVAL));
        assert_eq!((syscall(234, -1i64, tid, 0), errno()), (-1, EINVAL));
        assert_eq!((syscall(234, me, -1i64, 0), errno()), (-1, EINVAL));
        assert_eq!((syscall(234, me, tid, -1i64), errno()), (-1, EINVAL));
        assert_eq!((syscall(234, 999_999i64, tid, 0), errno()), (-1, ESRCH));
        assert_eq!((syscall(234, me, 999_999i64, 0), errno()), (-1, ESRCH));
        assert_eq!(syscall(234, me, tid, 0), 0);
    }
}

fn setpgid_after_exec() {
    let up = pipes();
    let c = spawn(move || {
        let fd = up[1].to_string();
        let e = std::os::unix::process::CommandExt::exec(
            std::process::Command::new("/proc/self/exe").args(["sleep", &fd]),
        );
        panic!("exec: {e}");
    });
    recv(up[0]);
    // SAFETY: plain syscalls.
    unsafe {
        assert_eq!((setpgid(c, c), errno()), (-1, EACCES));
        kill(c, SIGKILL);
    }
    wait(c);
}

/// /proc/<pid> of another process: its paths, environment and limits, and who may read them.
fn other_processes() {
    let read = |p: &str| std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let link = |p: &str| std::fs::read_link(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let fails = |r: std::io::Result<()>| r.err().and_then(|e| e.raw_os_error());
    let (ready, go) = (pipes(), pipes());
    let child = spawn(|| {
        std::env::set_current_dir("/tmp").unwrap();
        // RLIMIT_NOFILE: a soft limit of 77
        let lim = [77u64, 1024];
        // SAFETY: prlimit64 of ourselves with a valid rlimit.
        assert_eq!(unsafe { syscall(302, 0, 7, &lim, 0usize) }, 0);
        send(ready[1], 0);
        recv(go[0]);
        let mut now = [0u64; 2];
        // SAFETY: prlimit64 of ourselves with room for an rlimit.
        assert_eq!(unsafe { syscall(302, 0, 7, 0usize, &mut now) }, 0);
        assert_eq!(now, [76, 1000], "set by our parent");
        0
    });
    recv(ready[0]);
    // prlimit64 reads and sets the limits of another process of ours
    let (new, mut old) = ([76u64, 1000], [0u64; 2]);
    // SAFETY: prlimit64 with valid rlimits.
    unsafe {
        assert_eq!(syscall(302, child, 7, &new, &mut old), 0, "{}", errno());
        assert_eq!(old, [77, 1024]);
        assert_eq!(syscall(302, child, 7, 0usize, &mut old), 0);
        assert_eq!(old, new);
    }
    let at = format!("/proc/{child}");
    assert_eq!(link(&format!("{at}/exe")), link("/proc/self/exe"), "exe");
    assert_eq!(link(&format!("{at}/cwd")).to_str(), Some("/tmp"), "cwd");
    assert_eq!(link(&format!("{at}/root")).to_str(), Some("/"), "root");
    assert_eq!(read(&format!("{at}/environ")), read("/proc/self/environ"), "environ");
    let limits = String::from_utf8(read(&format!("{at}/limits"))).unwrap();
    let files = limits.lines().find(|l| l.starts_with("Max open files")).unwrap();
    assert!(files.split_whitespace().nth(3) == Some("76"), "{files}");
    for f in ["mounts", "mountinfo", "cmdline", "stat", "status"] {
        assert!(!read(&format!("{at}/{f}")).is_empty(), "{f}");
    }
    let tasks: Vec<_> = std::fs::read_dir(format!("{at}/task")).unwrap().collect();
    assert_eq!(tasks.len(), 1);
    assert_eq!(pid_field(&format!("{at}/task/{child}/stat")), child, "task stat");

    // our own threads are all listed
    let (up, down) = (pipes(), pipes());
    let other = std::thread::spawn(move || {
        // SAFETY: gettid.
        send(up[1], unsafe { syscall(186) } as i32);
        recv(down[0]);
    });
    let tid = recv(up[0]);
    assert_eq!(pid_field(&format!("/proc/self/task/{tid}/stat")), tid);
    let mut tids: Vec<i32> = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .collect();
    tids.sort();
    // SAFETY: plain syscall.
    assert_eq!(tids, [unsafe { getpid() }, tid]);
    send(down[1], 0);
    other.join().unwrap();

    // another user may not look
    let me = unsafe { getpid() };
    let stranger = spawn(move || {
        // SAFETY: setresuid to an unprivileged id.
        assert_eq!(unsafe { syscall(117, 1000, 1000, 1000) }, 0);
        let mut lim = [0u64; 2];
        // SAFETY: prlimit64 with room for an rlimit.
        let got = unsafe { syscall(302, me, 7, 0usize, &mut lim) };
        assert_eq!((got, errno()), (-1, 1), "prlimit of another user");
        for f in ["exe", "cwd", "root"] {
            let r = std::fs::read_link(format!("/proc/{me}/{f}")).map(drop);
            assert_eq!(fails(r), Some(EACCES), "{f} of another user");
        }
        for f in ["environ", "fd"] {
            let p = format!("/proc/{me}/{f}");
            let r = if f == "fd" { std::fs::read_dir(p).map(drop) } else { std::fs::read(p).map(drop) };
            assert_eq!(fails(r), Some(EACCES), "{f} of another user");
        }
        0
    });
    assert_eq!(wait(stranger), (stranger, 0));

    send(go[1], 0);
    until("a zombie", || state(child) == Some('Z'));
    let r = std::fs::read_link(format!("{at}/exe")).map(drop);
    assert_eq!(fails(r), Some(2), "exe of a zombie");
    assert_eq!(wait(child), (child, 0));
}

/// The files behind another process's /proc/<pid>/fd: opened anew, or taken with pidfd_getfd.
fn others_fds() {
    use std::io::{Read, Seek};
    use std::os::fd::AsRawFd;
    std::fs::write("/tmp/theirs", "0123456789").unwrap();
    let (ready, go, through) = (pipes(), pipes(), pipes());
    let child = spawn(|| {
        let mut f = std::fs::File::open("/tmp/theirs").unwrap();
        std::fs::remove_file("/tmp/theirs").unwrap();
        f.read_exact(&mut [0; 4]).unwrap();
        send(ready[1], f.as_raw_fd());
        recv(go[0]);
        // pidfd_getfd shared our description: the position moved
        assert_eq!(f.stream_position().unwrap(), 6);
        0
    });
    let fd = recv(ready[0]);
    // anew: from the start, though the file has no name any more
    let at = format!("/proc/{child}/fd/{fd}");
    assert_eq!(std::fs::read(&at).unwrap_or_else(|e| panic!("{at}: {e}")), b"0123456789");
    let at = format!("/proc/{child}/fd/{}", through[1]);
    std::fs::write(&at, 7i32.to_le_bytes()).unwrap_or_else(|e| panic!("{at}: {e}"));
    assert_eq!(recv(through[0]), 7, "written into the child's pipe");
    // SAFETY: pidfd_open, pidfd_getfd and a read of two bytes.
    unsafe {
        let pidfd = syscall(434, child, 0);
        let got = syscall(438, pidfd, fd, 0);
        assert!(got >= 0, "pidfd_getfd: {}", errno());
        let mut b = [0u8; 2];
        assert_eq!(read(got as i32, b.as_mut_ptr(), 2), 2);
        assert_eq!(&b, b"45");
        assert_eq!((syscall(438, pidfd, 999, 0), errno()), (-1, 9), "EBADF");
        close(got as i32);
        close(pidfd as i32);
    }
    send(go[1], 0);
    assert_eq!(wait(child), (child, 0));

    // another user's: not for root without CAP_SYS_PTRACE either
    let child = spawn(|| {
        // SAFETY: setresuid to an unprivileged id, then waits to be killed.
        unsafe {
            assert_eq!(syscall(117, 1000, 1000, 1000), 0);
            send(ready[1], 0);
            pause();
        }
        0
    });
    recv(ready[0]);
    let r = std::fs::File::open(format!("/proc/{child}/fd/0")).map(drop);
    assert_eq!(r.err().and_then(|e| e.raw_os_error()), Some(EACCES));
    // SAFETY: plain syscalls.
    unsafe {
        let pidfd = syscall(434, child, 0);
        assert_eq!((syscall(438, pidfd, 0, 0), errno()), (-1, EPERM));
        close(pidfd as i32);
        kill(child, SIGKILL);
    }
    wait(child);
}

/// The pid field of a stat file.
fn pid_field(path: &str) -> i32 {
    let s = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    s.split(' ').next().unwrap().parse().unwrap()
}

/// Errors and read-back of the id, scheduling, priority and prctl calls, and vfork.
fn ids_and_scheduling() {
    let mut buf = [0u64; 32];
    let b = buf.as_mut_ptr() as i64;
    let chk = |name: &str, r: i64, want: i64| {
        let got = if r == -1 { -(errno() as i64) } else { r };
        assert_eq!(got, want, "{name}");
    };
    let child = spawn(|| {
        // SAFETY: waits to be killed.
        unsafe { pause() };
        0
    });
    let c = child as i64;
    // SAFETY: raw calls with valid buffers; the vfork child only sleeps and exits.
    unsafe {
        chk("getgroups(-1)", syscall(115, -1i64, 0i64), -22);
        chk("setuid(-1)", syscall(105, -1i64), -22);
        chk("setgid(-1)", syscall(106, -1i64), -22);
        chk("setresuid(-1,-1,-1)", syscall(117, -1i64, -1i64, -1i64), 0);
        chk("setreuid(-1,-1)", syscall(113, -1i64, -1i64), 0);
        chk("setfsuid(-1) returns current", syscall(122, -1i64), 0);
        chk("sched_getscheduler(99999)", syscall(145, 99999i64), -3);
        chk("sched_getscheduler(-1)", syscall(145, -1i64), -22);
        chk("sched_getparam(0,NULL)", syscall(143, 0i64, 0i64), -22);
        chk("sched_getparam(-1)", syscall(143, -1i64, b), -22);
        chk("sched_getparam(99999)", syscall(143, 99999i64, b), -3);
        chk("sched_get_priority_max(1)", syscall(146, 1i64), 99);
        chk("sched_get_priority_min(0)", syscall(147, 0i64), 0);
        chk("sched_get_priority_max(99)", syscall(146, 99i64), -22);
        chk("sched_getattr(child)", syscall(315, c, b, 56i64, 0i64), 0);
        buf = [0; 32];
        buf[0] = 56;
        let b = buf.as_mut_ptr() as i64;
        chk("sched_setattr(-1)", syscall(314, -1i64, b, 0i64), -22);
        chk("sched_setattr(99999)", syscall(314, 99999i64, b, 0i64), -3);
        chk("sched_setattr(child)", syscall(314, c, b, 0i64), 0);
        chk("ioprio_get(process,0)", syscall(252, 1i64, 0i64).min(0), 0);
        chk("ioprio_set(child)", syscall(251, 1i64, c, 2i64 << 13 | 4), 0);
        chk("ioprio_set bad class", syscall(251, 1i64, 0i64, 7i64 << 13), -22);
        chk("getpriority(3,0)", syscall(140, 3i64, 0i64), -22);
        chk("getpriority(0,99999)", syscall(140, 0i64, 99999i64), -3);
        chk("setpriority(child,5)", syscall(141, 0i64, c, 5i64), 0);
        chk("getpriority(child)=20-5", syscall(140, 0i64, c), 15);
        chk("prctl(GET_CHILD_SUBREAPER)", syscall(157, 37i64, b), 0);
        chk("prctl(GET_DUMPABLE)", syscall(157, 3i64), 1);
        chk("prctl(SET_DUMPABLE,2)", syscall(157, 4i64, 2i64), -22);
        chk("prctl(GET_NO_NEW_PRIVS)", syscall(157, 39i64, 0i64, 0i64, 0i64, 0i64), 0);
        chk("prctl(SET_PDEATHSIG,99)", syscall(157, 1i64, 99i64), -22);
        chk("prctl(bad)", syscall(157, 9999i64), -22);
        chk("prctl(CAPBSET_READ,99)", syscall(157, 23i64, 99i64), -22);
        chk("prctl(SET_KEEPCAPS,2)", syscall(157, 8i64, 2i64), -22);
        chk("sched_setaffinity(99999)", syscall(203, 99999i64, 8i64, b), -3);
        chk("sched_rr_get_interval(-1)", syscall(148, -1i64, b), -22);
        let mut hdr = [0x1111_1111u32, 0];
        chk("capget bad version", syscall(125, hdr.as_mut_ptr(), 0i64), 0);
        hdr = [0x1111_1111, 0];
        chk("capget bad version+data", syscall(125, hdr.as_mut_ptr(), b), -22);
        chk("capget wrote version", hdr[0] as i64, 0x2008_0522);
        hdr = [0x2008_0522, u32::MAX];
        chk("capget pid -1", syscall(125, hdr.as_mut_ptr(), b), -22);
        hdr = [0x2008_0522, 99999];
        chk("capget pid 99999", syscall(125, hdr.as_mut_ptr(), b), -3);
        hdr = [0x2008_0522, child as u32];
        chk("capget child", syscall(125, hdr.as_mut_ptr(), b), 0);
        kill(child, 9);
        let mut st = 0;
        waitpid(child, &mut st, 0);
        // vfork: the parent waits for the child to exit
        let t = std::time::Instant::now();
        let v = syscall(56, 0x4011i64, 0i64, 0i64, 0i64, 0i64);
        if v == 0 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            syscall(60, 0i64);
        }
        chk("vfork waited ms>=100", (t.elapsed().as_millis() >= 100) as i64, 1);
        assert_eq!(wait(v as i32).0, v as i32);
    }
}

/// sched_setattr without CAP_SYS_NICE: what it refuses is EPERM (stress-ng takes no other), and
/// SCHED_IDLE has no nice value. In a child: without the capability there is no way back.
fn sched_setattr_refusals() {
    // struct sched_attr of 48 bytes: size, policy, flags, nice, priority, runtime, deadline, period
    let attr = |policy: u32, nice: i32| {
        let mut a = [48, policy, 0, 0, nice as u32, 0, 0, 0, 0, 0, 0, 0u32];
        if policy == 6 {
            (a[6], a[8], a[10]) = (1_000_000, 2_000_000, 3_000_000);
        }
        // SAFETY: a valid sched_attr.
        let r = unsafe { syscall(314, 0i64, a.as_ptr(), 0i64) };
        if r == -1 { -errno() } else { r as i32 }
    };
    // (policy, 20 - nice)
    // SAFETY: plain calls.
    let now = || unsafe { (syscall(145, 0i64), syscall(140, 0i64, 0i64)) };
    let child = spawn(|| {
        assert_eq!(now(), (0, 20));
        assert_eq!(attr(3, 5), 0);
        assert_eq!(attr(3, -5), -1, "nice lowered by sched_setattr: EPERM");
        // SAFETY: plain calls; the parameter is a valid int.
        unsafe {
            assert_eq!(syscall(141, 0i64, 0i64, -5i64), -1);
            assert_eq!(errno(), 13, "nice lowered by setpriority: EACCES");
            assert_eq!(syscall(144, 0i64, 6i64, &0i32), -1);
            assert_eq!(errno(), 22, "SCHED_DEADLINE by sched_setscheduler");
        }
        assert_eq!(attr(6, 0), -1, "SCHED_DEADLINE by sched_setattr: EPERM");
        assert_eq!(now(), (3, 15));
        assert_eq!(attr(5, -14), 0);
        assert_eq!(now(), (5, 15));
        // a process of somebody else
        // SAFETY: plain calls; a valid sched_attr.
        unsafe {
            let parent = getppid() as i64;
            assert_eq!(syscall(117, 1000, 1000, 1000), 0);
            let a = [48u32, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(syscall(314, parent, a.as_ptr(), 0i64), -1);
            assert_eq!(errno(), 1, "sched_setattr of another user's process");
        }
        0
    });
    assert_eq!(wait(child), (child, 0));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "sleep") {
        send(args[2].parse().unwrap(), 0);
        // SAFETY: plain syscall.
        unsafe { pause() };
        return;
    }
    // SAFETY: plain syscall.
    assert_eq!(unsafe { getpid() }, 1, "run as the container's init");
    zombies_and_sleepers();
    orphan(1, false);
    orphan_zombie();
    orphan(1, true);

    // a subreaper below init: it gets the orphans of its descendants, and SIGCHLD
    let sub = spawn(|| {
        // SAFETY: plain syscalls; a valid sigaction (musl fills in the restorer).
        unsafe {
            let h = on_chld as *const () as usize;
            let a = SigAction { handler: h, mask: [0; 16], flags: 0x1000_0000, restorer: 0 };
            assert_eq!(sigaction(SIGCHLD, &a, std::ptr::null_mut()), 0);
            assert_eq!(prctl(PR_SET_SUB, 1u64), 0);
            let mut on = 0;
            assert_eq!(prctl(PR_GET_SUB, &mut on), 0);
            assert_eq!(on, 1);
        }
        // SAFETY: plain syscall.
        let me = unsafe { getpid() };
        orphan(me, false);
        until("two SIGCHLD", || CHLD.load(SeqCst) >= 2);
        orphan_zombie();
        orphan(me, true);
        0
    });
    assert_eq!(wait(sub), (sub, 0));
    clone_parent();
    parent_settid();
    vfork_memory();
    exit_with_threads();
    who_may_signal();
    // nobody was killed for lack of memory
    let ev = std::fs::read_to_string("/sys/fs/cgroup/memory.events").unwrap();
    assert!(ev.contains("\noom_kill 0\n"), "{ev}");
    id_checks();
    other_processes();
    others_fds();
    ids_and_scheduling();
    sched_setattr_refusals();
    setpgid_after_exec();
    println!("procs OK");
}
