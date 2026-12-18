// Advisory locks fixture (ISSUES C2): POSIX record locks between processes
// (conflict, F_GETLK, release on close of ANY fd, release on exit, F_SETLKW
// blocking, EDEADLK), OFD locks, and flock (shared by the description across
// fork, separate from fcntl locks). Prints "locks OK".
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Clone, Copy)]
struct Flock {
    typ: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

unsafe extern "C" {
    fn open(p: *const i8, fl: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn dup(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn flock(fd: i32, op: i32) -> i32;
    fn fork() -> i32;
    fn getpid() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
}

const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const F_GETLK: i32 = 5;
const F_SETLK: i32 = 6;
const F_SETLKW: i32 = 7;
const F_OFD_SETLK: i32 = 37;
const RD: i16 = 0;
const WR: i16 = 1;
const UN: i16 = 2;
const EAGAIN: i32 = 11;
const EDEADLK: i32 = 35;

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn lk(fd: i32, cmd: i32, typ: i16, start: i64, len: i64) -> Result<Flock, i32> {
    let mut f = Flock { typ, whence: 0, start, len, pid: 0 };
    // SAFETY: valid struct flock pointer.
    match unsafe { fcntl(fd, cmd, &mut f as *mut Flock) } {
        0 => Ok(f),
        _ => Err(errno()),
    }
}

fn openf() -> i32 {
    // SAFETY: NUL-terminated path.
    let fd = unsafe { open(c"/tmp/lockfile".as_ptr(), O_RDWR | O_CREAT, 0o644u32) };
    assert!(fd >= 0);
    fd
}

/// Runs `f` in a fork child and returns its exit code.
fn child(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: plain fork; the child only runs `f` then _exit.
    let pid = unsafe { fork() };
    if pid == 0 {
        let c = f();
        unsafe { _exit(c) }
    }
    let mut st = 0;
    // SAFETY: waiting for our own child.
    unsafe { waitpid(pid, &mut st, 0) };
    (st >> 8) & 0xff
}

fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: as in `child`, without waiting.
    let pid = unsafe { fork() };
    if pid == 0 {
        let c = f();
        unsafe { _exit(c) }
    }
    pid
}

fn wait(pid: i32) -> i32 {
    let mut st = 0;
    // SAFETY: waiting for our own child.
    unsafe { waitpid(pid, &mut st, 0) };
    (st >> 8) & 0xff
}

fn main() {
    let fd = openf();
    let me = unsafe { getpid() };

    // 1. POSIX conflict, F_GETLK names the holder, disjoint ranges are fine.
    lk(fd, F_SETLK, WR, 0, 10).unwrap();
    let r = child(|| {
        let fd = openf();
        if lk(fd, F_SETLK, WR, 5, 1).err() != Some(EAGAIN) {
            return 1;
        }
        let g = lk(fd, F_GETLK, RD, 0, 0).unwrap();
        if g.typ != WR || g.pid != me || g.start != 0 || g.len != 10 {
            return 2;
        }
        if lk(fd, F_SETLK, WR, 10, 5).is_err() {
            return 3;
        }
        0
    });
    assert_eq!(r, 0, "posix conflict");

    // 2. Closing ANY fd of the file drops the process's POSIX locks.
    let d = unsafe { dup(openf()) };
    unsafe { close(d) };
    assert_eq!(child(|| lk(openf(), F_SETLK, WR, 0, 10).map_or(1, |_| 0)), 0, "close releases");

    // 3. Locks die with their process; split/unlock of a sub-range.
    lk(fd, F_SETLK, RD, 0, 100).unwrap();
    lk(fd, F_SETLK, UN, 40, 20).unwrap(); // now [0,40) and [60,100)
    let r = child(|| {
        let fd = openf();
        match (lk(fd, F_SETLK, WR, 45, 10), lk(fd, F_SETLK, WR, 30, 1)) {
            (Ok(_), Err(EAGAIN)) => 0,
            _ => 1,
        }
    });
    assert_eq!(r, 0, "split");
    lk(fd, F_SETLK, UN, 0, 0).unwrap();
    assert_eq!(child(|| lk(openf(), F_SETLK, WR, 0, 0).map_or(1, |_| 0)), 0);
    lk(fd, F_SETLK, WR, 0, 0).expect("lock of an exited process is gone");
    lk(fd, F_SETLK, UN, 0, 0).unwrap();

    // 4. F_SETLKW blocks until the holder unlocks.
    let mut p = [0i32; 2];
    unsafe { pipe(p.as_mut_ptr()) };
    let holder = spawn(|| {
        let fd = openf();
        lk(fd, F_SETLK, WR, 0, 1).unwrap();
        unsafe { write(p[1], b"x".as_ptr(), 1) };
        std::thread::sleep(Duration::from_millis(300));
        lk(fd, F_SETLK, UN, 0, 1).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        0
    });
    let mut b = [0u8];
    unsafe { read(p[0], b.as_mut_ptr(), 1) };
    let t = Instant::now();
    lk(fd, F_SETLKW, WR, 0, 1).unwrap();
    let waited = t.elapsed();
    assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(3), "{waited:?}");
    lk(fd, F_SETLK, UN, 0, 1).unwrap();
    assert_eq!(wait(holder), 0);

    // 5. EDEADLK: we hold [0,1), child holds [1,2) and waits for [0,1).
    lk(fd, F_SETLK, WR, 0, 1).unwrap();
    let c = spawn(|| {
        let fd = openf();
        lk(fd, F_SETLK, WR, 1, 1).unwrap();
        unsafe { write(p[1], b"x".as_ptr(), 1) };
        match lk(fd, F_SETLKW, WR, 0, 1) {
            Ok(_) => 0,
            Err(e) => 10 + e,
        }
    });
    unsafe { read(p[0], b.as_mut_ptr(), 1) };
    std::thread::sleep(Duration::from_millis(300)); // let the child block
    assert_eq!(lk(fd, F_SETLKW, WR, 1, 1).err(), Some(EDEADLK), "deadlock detection");
    lk(fd, F_SETLK, UN, 0, 1).unwrap(); // child now gets [0,1)
    assert_eq!(wait(c), 0);

    // 6. OFD locks: owned by the description, conflict with another description.
    let a = openf();
    lk(a, F_OFD_SETLK, WR, 0, 1).unwrap();
    let b2 = openf();
    assert_eq!(lk(b2, F_OFD_SETLK, WR, 0, 1).err(), Some(EAGAIN), "ofd conflict");
    assert!(lk(a, F_OFD_SETLK, WR, 0, 1).is_ok(), "ofd same description");
    unsafe { close(a) };
    assert!(lk(b2, F_OFD_SETLK, WR, 0, 1).is_ok(), "ofd released on last close");
    unsafe { close(b2) };

    // 7. flock: shared with a fork child through the description, separate
    // from fcntl locks, excluded from other descriptions.
    let f1 = openf();
    assert_eq!(unsafe { flock(f1, 2) }, 0);
    lk(fd, F_SETLK, WR, 0, 0).expect("flock and fcntl locks do not interact");
    let r = child(|| {
        let other = openf();
        // SAFETY: flock on valid fds.
        let busy = unsafe { flock(other, 2 | 4) } == -1 && errno() == EAGAIN;
        let same = unsafe { flock(f1, 2 | 4) } == 0; // inherited description
        if busy && same { 0 } else { 1 }
    });
    assert_eq!(r, 0, "flock");
    unsafe { flock(f1, 8) };
    assert_eq!(child(|| unsafe { flock(openf(), 2 | 4) }), 0, "flock unlock");
    println!("locks OK");
}
