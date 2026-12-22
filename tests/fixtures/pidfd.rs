// pidfd (B7) and clone3 (B8): pidfd_open of a child, poll not-ready then ready at exit,
// pidfd_send_signal, waitid(P_PIDFD) for exit and kill, nonblocking pidfd EAGAIN, ESRCH/
// EINVAL, a pidfd inherited through fork and close-on-exec; clone3 thread (raw asm,
// CLONE_CHILD_CLEARTID futex), clone3 fork + CLONE_PIDFD, E2BIG / EINVAL on bad structs.
// Prints "pidfd OK".
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

unsafe extern "C" {
    fn syscall(nr: i64, ...) -> i64;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn poll(fds: *mut [i32; 2], n: u64, timeout: i32) -> i32;
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn __errno_location() -> *mut i32;
    fn _exit(c: i32) -> !;
}

const SYS_PIDFD_SEND_SIGNAL: i64 = 424;
const SYS_PIDFD_OPEN: i64 = 434;
const SYS_CLONE3: i64 = 435;
const SYS_WAITID: i64 = 247;
const SYS_FUTEX: i64 = 202;
const P_PIDFD: i64 = 3;
const WNOHANG: i64 = 1;
const WEXITED: i64 = 4;
const PIDFD_NONBLOCK: i64 = 0o4000;
const SIGTERM: i64 = 15;
const SIGCHLD: u64 = 17;
const CLONE_PIDFD: u64 = 0x1000;
const THREAD_FLAGS: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000;
const EAGAIN: i32 = 11;
const ESRCH: i32 = 3;
const EINVAL: i32 = 22;
const E2BIG: i32 = 7;

fn errno() -> i32 {
    // SAFETY: musl's per-thread errno.
    unsafe { *__errno_location() }
}

/// A raw syscall that must fail with `want`.
fn fails(r: i64, want: i32) {
    assert_eq!(r, -1, "expected errno {want}");
    assert_eq!(errno(), want);
}

fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit.
        unsafe { _exit(c) }
    }
    pid
}

/// A child that exits with `code` once its pipe's write end closes; (pid, write end).
fn child_on_pipe(code: i32) -> (i32, i32) {
    let mut p = [0i32; 2];
    // SAFETY: valid out array.
    assert_eq!(unsafe { pipe(p.as_mut_ptr()) }, 0);
    let pid = spawn(|| {
        let mut b = [0u8; 1];
        // SAFETY: both fds are ours; the write end is closed so EOF ends the read.
        unsafe {
            close(p[1]);
            read(p[0], b.as_mut_ptr(), 1);
        }
        code
    });
    // SAFETY: our copy of the read end.
    unsafe { close(p[0]) };
    (pid, p[1])
}

fn pfd_open(pid: i32, flags: i64) -> i32 {
    // SAFETY: plain syscall.
    unsafe { syscall(SYS_PIDFD_OPEN, pid as i64, flags) as i32 }
}

fn ready(fd: i32, ms: i32) -> bool {
    let mut p = [fd, 1]; // events = POLLIN in the low half of the second word
    // SAFETY: one valid pollfd (fd, events, revents as two i32 words).
    let n = unsafe { poll(&mut p, 1, ms) };
    assert!(n >= 0);
    n == 1 && (p[1] >> 16) & 1 == 1
}

/// waitid(P_PIDFD, fd, WEXITED | opt) -> (ret, si_code, si_status, si_pid)
fn waitid_fd(fd: i32, opt: i64) -> (i64, i32, i32, i32) {
    let mut si = [0i32; 32];
    // SAFETY: si is a 128-byte siginfo.
    let r = unsafe { syscall(SYS_WAITID, P_PIDFD, fd as i64, si.as_mut_ptr(), WEXITED | opt, 0i64) };
    (r, si[2], si[6], si[4])
}

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}

std::arch::global_asm!(
    ".globl do_clone3_thread",
    "do_clone3_thread:", // rdi = args, rsi = size, rdx = fn, rcx = arg
    "mov r8, rdx",
    "mov r9, rcx",
    "mov eax, 435",
    "syscall",
    "test rax, rax",
    "jnz 2f",
    "mov rdi, r9",
    "call r8",
    "mov edi, 0",
    "mov eax, 60", // exit (this thread only)
    "syscall",
    "2: ret",
);
unsafe extern "C" {
    fn do_clone3_thread(
        args: *const CloneArgs,
        size: usize,
        f: extern "C" fn(*mut u64),
        arg: *mut u64,
    ) -> i64;
}

static TID: AtomicU32 = AtomicU32::new(0);

extern "C" fn thread_body(arg: *mut u64) {
    // SAFETY: arg points at a live static the parent waits on.
    unsafe { *arg = 0x5eed };
}

fn main() {
    // pidfd_open: poll not ready, then ready once the child exits; waitid reports it.
    let (pid, w) = child_on_pipe(3);
    let fd = pfd_open(pid, 0);
    assert!(fd >= 0, "pidfd_open: {}", errno());
    // SAFETY: fd is ours.
    assert_eq!(unsafe { fcntl(fd, 1) } & 1, 1, "pidfd is close-on-exec");
    assert!(!ready(fd, 0));
    // a pidfd inherited through fork sees the same process
    // SAFETY: plain close of our write end: the child sees EOF and exits 3.
    unsafe { close(w) };
    assert!(ready(fd, 10000), "pidfd readable at exit");
    let spy = spawn(|| if ready(fd, 0) { 0 } else { 1 });
    let mut st = 0;
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { waitpid(spy, &mut st, 0) }, spy);
    assert_eq!(st, 0, "inherited pidfd");
    let (r, code, status, spid) = waitid_fd(fd, 0);
    assert_eq!((r, code, status, spid), (0, 1, 3, pid)); // CLD_EXITED
    // SAFETY: our fd.
    unsafe { close(fd) };

    // pidfd_send_signal SIGTERM kills it: CLD_KILLED
    let (pid, w) = child_on_pipe(0);
    let fd = pfd_open(pid, 0);
    // SAFETY: NULL info, flags 0.
    assert_eq!(unsafe { syscall(SYS_PIDFD_SEND_SIGNAL, fd as i64, SIGTERM, 0i64, 0i64) }, 0);
    assert!(ready(fd, 10000));
    let (r, code, status, spid) = waitid_fd(fd, 0);
    assert_eq!((r, code, status, spid), (0, 2, 15, pid));
    // SAFETY: our fds.
    unsafe {
        close(w);
        close(fd);
    }

    // nonblocking pidfd: EAGAIN while running; WNOHANG returns 0 with an empty siginfo
    let (pid, w) = child_on_pipe(9);
    let fd = pfd_open(pid, PIDFD_NONBLOCK);
    // SAFETY: fd is ours.
    assert_ne!(unsafe { fcntl(fd, 3) } & 0o4000, 0, "O_NONBLOCK");
    fails(waitid_fd(fd, 0).0, EAGAIN);
    assert_eq!(waitid_fd(fd, WNOHANG), (0, 0, 0, 0));
    // SAFETY: our write end.
    unsafe { close(w) };
    assert!(ready(fd, 10000));
    assert_eq!(waitid_fd(fd, 0), (0, 1, 9, pid));
    // SAFETY: our fd.
    unsafe { close(fd) };
    fails(pfd_open(pid, 0) as i64, ESRCH); // reaped
    fails(pfd_open(99999999, 0) as i64, ESRCH);
    fails(pfd_open(pid, 1) as i64, EINVAL); // bad flags
    fails(pfd_open(0, 0) as i64, EINVAL);

    // clone3 thread: stack + stack_size, CLONE_CHILD_CLEARTID futex
    static VAL: AtomicU64 = AtomicU64::new(0);
    // SAFETY: anonymous private RW mapping.
    let stack = unsafe { mmap(0, 1 << 16, 3, 0x22, -1, 0) };
    assert!(stack as isize > 0);
    let args = CloneArgs {
        flags: THREAD_FLAGS,
        child_tid: TID.as_ptr() as u64,
        parent_tid: TID.as_ptr() as u64,
        stack: stack as u64,
        stack_size: 1 << 16,
        ..Default::default()
    };
    // SAFETY: the child runs thread_body on its own stack and exits via SYS_exit.
    let tid = unsafe {
        do_clone3_thread(&args, size_of::<CloneArgs>(), thread_body, VAL.as_ptr())
    };
    assert!(tid > 0, "clone3 thread: {}", errno());
    loop {
        let v = TID.load(SeqCst);
        if v == 0 {
            break;
        }
        assert_eq!(v as i64, tid, "parent_tid");
        // SAFETY: FUTEX_WAIT on a live static.
        unsafe { syscall(SYS_FUTEX, TID.as_ptr(), 0i64, v as i64, 0i64, 0i64, 0i64) };
    }
    assert_eq!(VAL.load(SeqCst), 0x5eed, "thread ran");

    // clone3 fork-like: exit_signal SIGCHLD + CLONE_PIDFD
    let mut pidfd = -1i32;
    let args = CloneArgs {
        flags: CLONE_PIDFD,
        pidfd: &mut pidfd as *mut i32 as u64,
        exit_signal: SIGCHLD,
        ..Default::default()
    };
    // SAFETY: fork-like: the child continues on a copy of this stack.
    let pid = unsafe { syscall(SYS_CLONE3, &args, size_of::<CloneArgs>()) };
    if pid == 0 {
        // SAFETY: plain exit in the child.
        unsafe { _exit(5) }
    }
    assert!(pid > 0, "clone3 fork: {}", errno());
    assert!(pidfd >= 0);
    // SAFETY: fd is ours.
    assert_eq!(unsafe { fcntl(pidfd, 1) } & 1, 1);
    assert!(ready(pidfd, 10000));
    assert_eq!(waitid_fd(pidfd, 0), (0, 1, 5, pid as i32));
    // SAFETY: our fd.
    unsafe { close(pidfd) };

    // size checks: too small, unknown non-zero tail, tail of zeros is fine
    let mut big = [0u8; 128];
    // SAFETY: invalid sizes are rejected before anything is read.
    fails(unsafe { syscall(SYS_CLONE3, big.as_ptr(), 32usize) }, EINVAL);
    big[100] = 1;
    // SAFETY: the kernel only reads the buffer.
    fails(unsafe { syscall(SYS_CLONE3, big.as_ptr(), 128usize) }, E2BIG);
    big[100] = 0;
    big[0..8].copy_from_slice(&(0x1u64 << 33).to_le_bytes()); // CLONE_INTO_CGROUP, fd 0
    // SAFETY: as above.
    let r = unsafe { syscall(SYS_CLONE3, big.as_ptr(), 128usize) };
    // Linux: fd 0 is no cgroup (EBADF); winlinux does not have the flag (EINVAL)
    assert!(r == -1 && matches!(errno(), 9 | EINVAL), "{r} errno {}", errno());
    println!("pidfd OK");
}
