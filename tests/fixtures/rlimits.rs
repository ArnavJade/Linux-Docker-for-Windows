// Resource-limit fixture: RLIMIT_FSIZE (partial write, EFBIG + SIGXFSZ, ftruncate,
// pipes exempt), RLIMIT_AS / RLIMIT_DATA (mmap and brk refused with ENOMEM),
// RLIMIT_NPROC (fork -> EAGAIN, root exempt), RLIMIT_CPU (SIGXCPU while spinning).
// Prints "rlimits OK".
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}
#[repr(C)]
struct Rlimit {
    cur: u64,
    max: u64,
}

unsafe extern "C" {
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn setrlimit(res: i32, r: *const Rlimit) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn pwrite(fd: i32, b: *const u8, n: usize, off: i64) -> isize;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn mmap(a: *mut u8, len: usize, prot: i32, fl: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(a: *mut u8, len: usize) -> i32;
    fn fork() -> i32;
    fn setuid(uid: u32) -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn syscall(n: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
}

const ENOMEM: i32 = 12;
const EAGAIN: i32 = 11;
const EFBIG: i32 = 27;
const SIGXCPU: i32 = 24;
const SIGXFSZ: i32 = 25;
const INF: u64 = u64::MAX;
static XFSZ: AtomicI32 = AtomicI32::new(0);
static XCPU: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_xfsz(_: i32) {
    XFSZ.fetch_add(1, SeqCst);
}
extern "C" fn on_xcpu(_: i32) {
    XCPU.fetch_add(1, SeqCst);
}

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn handler(sig: i32, h: usize) {
    let a = SigAction { handler: h, mask: [0; 16], flags: 0, restorer: 0 };
    // SAFETY: valid sigaction struct (musl fills in the restorer).
    assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
}

fn limit(res: i32, cur: u64, max: u64) {
    // SAFETY: valid rlimit pointer.
    assert_eq!(unsafe { setrlimit(res, &Rlimit { cur, max }) }, 0);
}

fn main() {
    handler(SIGXFSZ, on_xfsz as usize);
    handler(SIGXCPU, on_xcpu as usize);

    // --- FSIZE
    // SAFETY: NUL-terminated path.
    let fd = unsafe { open(c"/tmp/rlimits.dat".as_ptr(), 0o2 | 0o100 | 0o1000, 0o644) };
    assert!(fd >= 0);
    let buf = [7u8; 300];
    limit(1, 100, INF);
    // SAFETY: buffers are valid for the lengths given.
    let (a, b, e_b, x_b) = unsafe {
        let a = write(fd, buf.as_ptr(), 150); // only 100 fit
        assert_eq!(XFSZ.load(SeqCst), 0, "partial write raises no signal");
        let b = write(fd, buf.as_ptr(), 10);
        (a, b, errno(), XFSZ.load(SeqCst))
    };
    // SAFETY: plain calls on our fd.
    let (p1, p2, t1, e_t, x_t, t2) = unsafe {
        let p1 = pwrite(fd, buf.as_ptr(), 20, 90); // 10 fit
        let p2 = pwrite(fd, buf.as_ptr(), 5, 100);
        let t1 = ftruncate(fd, 200);
        let (e_t, x_t) = (errno(), XFSZ.load(SeqCst));
        let t2 = ftruncate(fd, 100);
        (p1, p2, t1, e_t, x_t, t2)
    };
    let mut pf = [0i32; 2];
    // SAFETY: pipe fds out-array; the pipe is not a regular file, so no limit applies.
    let pw = unsafe {
        assert_eq!(pipe(pf.as_mut_ptr()), 0);
        write(pf[1], buf.as_ptr(), 200)
    };
    limit(1, INF, INF);
    assert_eq!((a, b, e_b, x_b), (100, -1, EFBIG, 1));
    assert_eq!((p1, p2), (10, -1));
    assert_eq!((t1, e_t, x_t, t2), (-1, EFBIG, 3, 0));
    assert_eq!(pw, 200);

    // --- AS: vsize + 16 MiB, then a 64 MiB map fails and a 1 MiB map works
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let vsize: u64 = statm.split(' ').next().unwrap().parse::<u64>().unwrap() * 4096;
    limit(9, vsize + (16 << 20), INF);
    // SAFETY: anonymous private maps we unmap again.
    let (big, e_big, small) = unsafe {
        let big = mmap(std::ptr::null_mut(), 64 << 20, 3, 0x22, -1, 0);
        let e = errno();
        let small = mmap(std::ptr::null_mut(), 1 << 20, 3, 0x22, -1, 0);
        (big as isize, e, small)
    };
    limit(9, INF, INF);
    assert_eq!((big, e_big), (-1, ENOMEM));
    assert!(small as isize != -1);
    // SAFETY: unmapping the map above.
    unsafe { munmap(small, 1 << 20) };

    // --- DATA: brk growth and writable private maps are refused, read-only ones are not
    // SAFETY: raw brk(2) and anonymous maps; DATA is restored before anything allocates.
    let (cur, grown, ro, rw, e_rw) = unsafe {
        let cur = syscall(12, 0i64);
        limit(2, 1, INF);
        let grown = syscall(12, cur + 0x4000);
        let ro = mmap(std::ptr::null_mut(), 1 << 20, 1, 0x22, -1, 0);
        let rw = mmap(std::ptr::null_mut(), 1 << 20, 3, 0x22, -1, 0);
        let e = errno();
        limit(2, INF, INF);
        (cur, grown, ro, rw, e)
    };
    assert_eq!(grown, cur, "brk refused");
    assert!(ro as isize != -1);
    assert_eq!((rw as isize, e_rw), (-1, ENOMEM));
    // SAFETY: unmapping the map above.
    unsafe { munmap(ro, 1 << 20) };
    // SAFETY: brk still works once the limit is gone.
    assert_eq!(unsafe { syscall(12, cur + 0x4000) }, cur + 0x4000);

    // --- NPROC: a soft limit of 1 is at or below the live count, so fork fails; not for root
    limit(6, 1, INF);
    let mut st = 0;
    // SAFETY: the children only call setuid, fork and _exit.
    unsafe {
        let pid = fork();
        if pid == 0 {
            if setuid(65534) != 0 {
                _exit(2);
            }
            let f = fork();
            _exit(if f == -1 && errno() == EAGAIN { 0 } else { 1 });
        }
        assert!(pid > 0, "root is exempt from RLIMIT_NPROC: errno {}", errno());
        assert_eq!(waitpid(pid, &mut st, 0), pid);
    }
    limit(6, INF, INF);
    assert_eq!(st, 0, "fork by uid 65534 over RLIMIT_NPROC");

    // --- CPU: 1 s soft limit, SIGXCPU reaches the spinning process
    limit(0, 1, INF);
    let t0 = std::time::Instant::now();
    while XCPU.load(SeqCst) == 0 && t0.elapsed().as_secs() < 15 {
        std::hint::black_box(0u64);
    }
    limit(0, INF, INF);
    assert!(XCPU.load(SeqCst) >= 1, "no SIGXCPU");
    println!("rlimits OK");
}
