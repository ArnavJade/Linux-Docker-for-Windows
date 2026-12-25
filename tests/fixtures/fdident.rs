// An inherited / SCM_RIGHTS-passed fd is the SAME open file: memfd, unlinked temp
// files, renamed files (C-G5). Run with `winlinux run --host-elf target/fixtures/fdident alpine:3.20`.
use std::ffi::CString;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
    fn close(fd: i32) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn unlink(path: *const i8) -> i32;
    fn rename(a: *const i8, b: *const i8) -> i32;
    fn mkstemp(tpl: *mut i8) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn mmap(a: *mut u8, l: usize, p: i32, f: i32, fd: i32, o: i64) -> *mut u8;
    fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
    fn sendmsg(fd: i32, m: *const Msg, f: i32) -> isize;
    fn recvmsg(fd: i32, m: *mut Msg, f: i32) -> isize;
    fn lseek(fd: i32, o: i64, w: i32) -> i64;
    fn readlink(p: *const i8, b: *mut u8, n: usize) -> isize;
}

#[repr(C)]
struct Msg {
    name: *mut u8,
    namelen: u32,
    iov: *mut Iov,
    iovlen: usize,
    ctl: *mut u8,
    ctllen: usize,
    flags: i32,
}
#[repr(C)]
struct Iov {
    base: *mut u8,
    len: usize,
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

unsafe fn rd_all(fd: i32, off: i64) -> Vec<u8> {
    let mut b = [0u8; 256];
    let n = unsafe { pread(fd, b.as_mut_ptr(), 256, off) };
    assert!(n >= 0, "pread failed");
    b[..n as usize].to_vec()
}

unsafe fn wait_ok(pid: i32) {
    let mut st = 0;
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 0, "child failed (status {st:#x})");
}

fn main() {
    // SAFETY (whole block): direct libc calls on valid buffers; single-threaded.
    unsafe {
        // memfd_create: unlinked at creation; child reads it via fd and via mmap
        let mfd = syscall(319, cs("m").as_ptr(), 0) as i32;
        assert!(mfd >= 0, "memfd_create");
        assert_eq!(write(mfd, b"memfd-data".as_ptr(), 10), 10);
        let pid = fork();
        if pid == 0 {
            assert_eq!(rd_all(mfd, 0), b"memfd-data");
            let m = mmap(std::ptr::null_mut(), 10, 1, 1, mfd, 0);
            assert!(m as isize != -1, "mmap memfd in child");
            assert_eq!(std::slice::from_raw_parts(m, 10), b"memfd-data");
            assert_eq!(write(mfd, b"+child".as_ptr(), 6), 6); // shared offset: appends
            _exit(0);
        }
        wait_ok(pid);
        assert_eq!(rd_all(mfd, 0), b"memfd-data+child");

        // mkstemp + unlink + fork: child appends through the shared offset
        let mut tpl = *b"/tmp/fdidXXXXXX\0";
        let tfd = mkstemp(tpl.as_mut_ptr() as *mut i8);
        assert!(tfd >= 0, "mkstemp");
        assert_eq!(unlink(tpl.as_ptr() as *const i8), 0);
        assert_eq!(write(tfd, b"abc".as_ptr(), 3), 3);
        let pid = fork();
        if pid == 0 {
            assert_eq!(write(tfd, b"def".as_ptr(), 3), 3);
            _exit(0);
        }
        wait_ok(pid);
        assert_eq!(write(tfd, b"g".as_ptr(), 1), 1);
        assert_eq!(rd_all(tfd, 0), b"abcdefg");
        // readlink shows the deleted path
        let mut lb = [0u8; 128];
        let n = readlink(
            cs(&format!("/proc/self/fd/{tfd}")).as_ptr(),
            lb.as_mut_ptr(),
            128,
        );
        assert!(
            n > 0 && lb[..n as usize].ends_with(b" (deleted)"),
            "readlink deleted"
        );

        // open + rename + fork: the child's writes go to the renamed file
        let (a, b) = (cs("/tmp/fdid_a"), cs("/tmp/fdid_b"));
        unlink(a.as_ptr());
        unlink(b.as_ptr());
        let rfd = open(a.as_ptr(), 0o102, 0o600i32); // O_RDWR|O_CREAT
        assert!(rfd >= 0);
        assert_eq!(rename(a.as_ptr(), b.as_ptr()), 0);
        let pid = fork();
        if pid == 0 {
            assert_eq!(write(rfd, b"renamed".as_ptr(), 7), 7);
            _exit(0);
        }
        wait_ok(pid);
        let r2 = open(b.as_ptr(), 0, 0);
        assert!(r2 >= 0);
        assert_eq!(rd_all(r2, 0), b"renamed");
        assert!(
            open(a.as_ptr(), 0, 0) < 0,
            "old path must not be re-created"
        );
        unlink(b.as_ptr());

        // SCM_RIGHTS of an unlinked temp file to a forked process, and of sockets, which keep their
        // inode number (Dovecot compares it)
        let ino = |fd: i32| {
            let mut b = [0u8; 128];
            let n = readlink(
                cs(&format!("/proc/self/fd/{fd}")).as_ptr(),
                b.as_mut_ptr(),
                128,
            );
            let meta = std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
            let ino = std::os::unix::fs::MetadataExt::ino(&meta);
            let name = String::from_utf8_lossy(&b[..n as usize]).into_owned();
            assert!(
                !name.starts_with("socket") || name == format!("socket:[{ino}]"),
                "{name} {ino}"
            );
            ino
        };
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (unix, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let of = |s: &dyn std::os::fd::AsRawFd| s.as_raw_fd();
        assert_ne!(ino(of(&tcp)), ino(of(&unix)));
        for tfd in [tfd, of(&tcp), of(&unix)] {
            let there = ino(tfd);
            let mut sv = [0i32; 2];
            assert_eq!(socketpair(1, 1, 0, sv.as_mut_ptr()), 0);
            let pid = fork();
            if pid == 0 {
                close(sv[0]);
                let mut data = [0u8; 1];
                let mut iov = Iov {
                    base: data.as_mut_ptr(),
                    len: 1,
                };
                let mut ctl = [0u64; 8];
                let mut m = Msg {
                    name: std::ptr::null_mut(),
                    namelen: 0,
                    iov: &mut iov,
                    iovlen: 1,
                    ctl: ctl.as_mut_ptr() as *mut u8,
                    ctllen: 64,
                    flags: 0,
                };
                assert!(recvmsg(sv[1], &mut m, 0) >= 0, "recvmsg");
                assert!(m.ctllen >= 20, "no fd received");
                let fd = *(ctl.as_ptr() as *const u8).add(16).cast::<i32>();
                assert_eq!((ino(tfd), ino(fd)), (there, there));
                if tfd != of(&tcp) && tfd != of(&unix) {
                    assert_eq!(rd_all(fd, 0), b"abcdefg");
                }
                _exit(0);
            }
            close(sv[1]);
            let mut data = *b"x";
            let mut iov = Iov {
                base: data.as_mut_ptr(),
                len: 1,
            };
            let mut ctl = [0u64; 3]; // cmsghdr (16) + fd (4), padded to 24
            ctl[0] = 20; // cmsg_len
            ctl[1] = 1 | (1 << 32); // SOL_SOCKET, SCM_RIGHTS
            *(ctl.as_mut_ptr().add(2) as *mut i32) = tfd;
            let m = Msg {
                name: std::ptr::null_mut(),
                namelen: 0,
                iov: &mut iov,
                iovlen: 1,
                ctl: ctl.as_mut_ptr() as *mut u8,
                ctllen: 24,
                flags: 0,
            };
            assert_eq!(sendmsg(sv[0], &m, 0), 1, "sendmsg");
            wait_ok(pid);
            close(sv[0]);
        }
        let _ = (read, lseek);
    }
    println!("fdident OK");
}
