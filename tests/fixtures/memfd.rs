// memfd_create and file seals (C10): flags and name, every seal in write, truncate,
// fallocate, mmap and chmod, seals of the file (second open, fork, SCM_RIGHTS).
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::FileExt;

unsafe extern "C" {
    fn syscall(nr: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
}

const EPERM: i64 = -1;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const CLOEXEC: u32 = 1;
const ALLOW: u32 = 2;
const SEAL: i64 = 1;
const SHRINK: i64 = 2;
const GROW: i64 = 4;
const WRITE: i64 = 8;
const EXEC: i64 = 0x20;
const SHARED: i64 = 1;
const PRIVATE: i64 = 2;

macro_rules! sys {
    ($($a:expr),+) => {{
        // SAFETY: valid syscall arguments at each use.
        let r = unsafe { syscall($($a),+) };
        // SAFETY: plain query.
        if r == -1 { -(unsafe { *__errno_location() }) as i64 } else { r }
    }};
}

fn memfd(name: &str, flags: u32) -> i64 {
    let n = format!("{name}\0");
    sys!(319, n.as_ptr(), flags)
}
fn seals(fd: i64) -> i64 {
    sys!(72, fd, 1034i64)
}
fn add(fd: i64, s: i64) -> i64 {
    sys!(72, fd, 1033i64, s)
}
fn size(fd: i64) -> i64 {
    sys!(8, fd, 0i64, 2i64)
}
fn pwrite(fd: i64, b: &[u8], at: i64) -> i64 {
    sys!(18, fd, b.as_ptr(), b.len(), at)
}
fn truncate(fd: i64, len: i64) -> i64 {
    sys!(77, fd, len)
}
fn map(fd: i64, prot: i64, flags: i64) -> i64 {
    sys!(9, 0i64, 4096i64, prot, flags, fd, 0i64)
}
fn link(fd: i64) -> String {
    let p = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
    p.to_string_lossy().into_owned()
}

fn creation() {
    let fd = memfd("some memfd", 0);
    assert!(fd >= 0, "{fd}");
    assert_eq!(link(fd), "/memfd:some memfd (deleted)");
    assert_eq!(seals(fd), SEAL);
    assert_eq!(add(fd, WRITE), EPERM);
    // SAFETY: an fd we own.
    let f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd as RawFd) });
    let mode = std::os::unix::fs::PermissionsExt::mode(&f.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o777);
    assert_eq!(memfd("x", 0x100), EINVAL);
    assert_eq!(memfd(&"n".repeat(250), 0), EINVAL);
    assert!(memfd(&"n".repeat(249), CLOEXEC) >= 0);
    assert_eq!(sys!(319, 8i64, 0i64), EFAULT);
    let plain = std::fs::File::create("/tmp/plain").unwrap();
    let plain = std::os::fd::AsRawFd::as_raw_fd(&plain) as i64;
    assert_eq!(seals(plain), EINVAL);
    assert_eq!(add(plain, WRITE), EINVAL);
}

fn size_seals() {
    let fd = memfd("sizes", ALLOW);
    assert_eq!(seals(fd), 0);
    assert_eq!(add(fd, 0x40), EINVAL);
    assert_eq!(truncate(fd, 4096), 0);
    assert_eq!(add(fd, GROW), 0);
    assert_eq!(truncate(fd, 8192), EPERM);
    assert_eq!(pwrite(fd, &[1; 10], 4096), EPERM);
    assert_eq!(pwrite(fd, &[1; 8192], 0), 4096); // the pages before the end
    assert_eq!(sys!(285, fd, 0i64, 0i64, 8192i64), EPERM);
    assert_eq!(size(fd), 4096);
    assert_eq!(truncate(fd, 100), 0);
    assert_eq!(add(fd, SHRINK), 0);
    assert_eq!(truncate(fd, 99), EPERM);
    assert_eq!(seals(fd), GROW | SHRINK);
    assert_eq!(add(fd, SEAL), 0);
    assert_eq!(add(fd, WRITE), EPERM);
}

fn write_seal() {
    let fd = memfd("writes", ALLOW);
    assert_eq!(pwrite(fd, &[7; 4096], 0), 4096);
    let rw = map(fd, 3, SHARED);
    assert!(rw > 0, "{rw}");
    assert_eq!(add(fd, WRITE), EBUSY);
    assert_eq!(seals(fd), 0);
    assert_eq!(sys!(11, rw, 4096i64), 0);
    assert_eq!(add(fd, WRITE), 0);
    assert_eq!(pwrite(fd, b"x", 0), EPERM);
    assert_eq!(map(fd, 3, SHARED), EPERM);
    assert_eq!(sys!(285, fd, 3i64, 0i64, 10i64), EPERM); // punch a hole
    let ro = map(fd, 1, SHARED);
    assert!(ro > 0, "{ro}");
    assert_eq!(sys!(10, ro, 4096i64, 3i64), EACCES);
    let own = map(fd, 3, PRIVATE);
    assert!(own > 0, "{own}");
    // SAFETY: two mappings of 4096 bytes made above.
    unsafe {
        assert_eq!(*(ro as *const u8), 7);
        *(own as *mut u8) = 1;
        assert_eq!(*(ro as *const u8), 7);
    }
}

/// The seals belong to the file: a second open, a child and a receiver see them.
fn shared() {
    let fd = memfd("shared", ALLOW);
    let again = std::fs::File::open(format!("/proc/self/fd/{fd}")).unwrap();
    let again = std::os::fd::AsRawFd::as_raw_fd(&again) as i64;
    assert_eq!(add(again, WRITE), EPERM); // read-only
    // SAFETY: single-threaded here; the child only adds a seal and exits.
    let pid = sys!(57);
    if pid == 0 {
        std::process::exit(add(fd, GROW) as i32);
    }
    let mut st = 0i32;
    assert_eq!(sys!(61, pid, &mut st as *mut i32, 0i64, 0i64), pid);
    assert_eq!(st, 0);
    assert_eq!(seals(fd), GROW);
    assert_eq!(seals(again), GROW);
    // SCM_RIGHTS, the sender closes before the receiver takes it
    let mut pair = [0i32; 2];
    assert_eq!(sys!(53, 1i64, 1i64, 0i64, pair.as_mut_ptr()), 0);
    let byte = [0u8];
    let iov = [byte.as_ptr() as u64, 1];
    let mut ctl = [20u64, 1 | 1 << 32, fd as u64];
    let msg = [0, 0, iov.as_ptr() as u64, 1, ctl.as_ptr() as u64, 24, 0];
    assert_eq!(sys!(46, pair[0] as i64, msg.as_ptr(), 0i64), 1);
    ctl = [0; 3];
    let mut msg = [0, 0, iov.as_ptr() as u64, 1, ctl.as_mut_ptr() as u64, 24, 0];
    assert_eq!(sys!(47, pair[1] as i64, msg.as_mut_ptr(), 0i64), 1);
    let got = ctl[2] as i32 as i64;
    assert!(got > 2 && got != fd, "{got}");
    assert_eq!(seals(got), GROW);
    assert_eq!(add(got, SHRINK), 0);
    assert_eq!(seals(fd), GROW | SHRINK);
}

fn exec_seal() {
    // MFD_NOEXEC_SEAL: not executable, and stays so
    let fd = memfd("noexec", 8);
    assert_eq!(seals(fd), EXEC);
    assert_eq!(sys!(91, fd, 0o777i64), EPERM);
}

fn main() {
    creation();
    size_seals();
    write_seal();
    shared();
    exec_seal();
    println!("memfd OK");
}
