// Shared memory fixture: MAP_SHARED anonymous memory across fork, MAP_SHARED file
// mappings coherent with read()/write(), a /dev/shm file mapped by two processes
// (and unlinked while mapped), a cross-process futex wake, memfd_create, and poll() on a pipe
// while another thread is blocked reading it. Run with
// `winlinux run --host-elf target/fixtures/shm alpine:3.20`.
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

const PROT_RW: i32 = 3;
const MAP_SHARED: i32 = 1;
const MAP_ANON: i32 = 0x20;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn open(path: *const c_char, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
    fn pwrite(fd: i32, buf: *const u8, n: usize, off: i64) -> isize;
    fn unlink(path: *const c_char) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, n: usize) -> isize;
    fn poll(fds: *mut [i32; 2], n: u64, timeout: i32) -> i32;
    fn syscall(nr: i64, ...) -> i64;
}

/// Runs `f` in a forked child and asserts it exits 0.
fn in_child(f: impl FnOnce()) {
    // SAFETY: single-threaded at this point; the child only runs `f` then _exit.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            f();
            _exit(0);
        }
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "child failed");
    }
}

fn main() {
    // SAFETY (whole block): libc calls on valid buffers/mappings we own.
    unsafe {
        // 1. anonymous MAP_SHARED is shared with a fork child (and not copied)
        let a = mmap(std::ptr::null_mut(), 8192, PROT_RW, MAP_SHARED | MAP_ANON, -1, 0);
        assert!(a as isize > 0, "mmap shared anon");
        *a = 1;
        in_child(|| {
            assert_eq!(*a, 1);
            *a.add(4096) = 7;
        });
        assert_eq!(*a.add(4096), 7, "child write must be visible to the parent");

        // 2. file MAP_SHARED is coherent with pread/pwrite on the same file
        let fd = open(c"/tmp/shm_file".as_ptr(), O_RDWR | O_CREAT, 0o644u32);
        assert!(fd >= 0);
        assert_eq!(ftruncate(fd, 4096), 0);
        let f = mmap(std::ptr::null_mut(), 4096, PROT_RW, MAP_SHARED, fd, 0);
        assert!(f as isize > 0, "mmap shared file");
        *f.add(10) = b'M';
        let mut b = [0u8; 1];
        assert_eq!(pread(fd, b.as_mut_ptr(), 1, 10), 1);
        assert_eq!(b[0], b'M', "mapping write visible to read()");
        assert_eq!(pwrite(fd, b"W".as_ptr(), 1, 20), 1);
        assert_eq!(*f.add(20), b'W', "write() visible in the mapping");
        assert_eq!(munmap(f, 4096), 0);
        close(fd);

        // 3. a /dev/shm file mapped independently by two processes, unlinked while mapped
        let path = c"/dev/shm/fixture".as_ptr();
        let fd = open(path, O_RDWR | O_CREAT, 0o600u32);
        assert!(fd >= 0, "create in /dev/shm");
        assert_eq!(ftruncate(fd, 4096), 0);
        let s = mmap(std::ptr::null_mut(), 4096, PROT_RW, MAP_SHARED, fd, 0);
        assert!(s as isize > 0);
        close(fd);
        in_child(|| {
            let fd = open(path, O_RDWR);
            assert!(fd >= 0);
            let c = mmap(std::ptr::null_mut(), 4096, PROT_RW, MAP_SHARED, fd, 0);
            assert!(c as isize > 0);
            *c.add(100) = 42;
        });
        assert_eq!(*s.add(100), 42, "/dev/shm mapping shared across processes");
        assert_eq!(unlink(path), 0, "unlink a mapped /dev/shm file");
        *s.add(101) = 1; // mapping stays usable after unlink
        assert!(open(path, O_RDWR) < 0, "unlinked name is gone");

        // 4. futex wake across processes on a shared word (no FUTEX_PRIVATE_FLAG)
        let w = &*(a.add(64) as *const AtomicU32);
        let done = &*(a.add(128) as *const AtomicU32);
        let pid = fork();
        if pid == 0 {
            while w.load(SeqCst) == 0 {
                syscall(202, w as *const AtomicU32, 0 /* FUTEX_WAIT */, 0, 0);
            }
            done.store(1, SeqCst);
            _exit(0);
        }
        std::thread::sleep(Duration::from_millis(50));
        w.store(1, SeqCst);
        syscall(202, w as *const AtomicU32, 1 /* FUTEX_WAKE */, 1);
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!((st, done.load(SeqCst)), (0, 1), "cross-process futex");

        // 6. memfd_create: anonymous file, write() then MAP_SHARED, shared with a child
        let mfd = syscall(319, c"buf".as_ptr(), 1 /* MFD_CLOEXEC */) as i32;
        assert!(mfd >= 0, "memfd_create");
        assert_eq!(pwrite(mfd, b"memfd".as_ptr(), 5, 0), 5);
        assert_eq!(ftruncate(mfd, 4096), 0);
        let m = mmap(std::ptr::null_mut(), 4096, PROT_RW, MAP_SHARED, mfd, 0);
        assert!(m as isize > 0);
        assert_eq!(std::slice::from_raw_parts(m, 5), b"memfd");
        in_child(|| *m = b'M');
        assert_eq!(*m, b'M', "memfd mapping shared with the child");
        close(mfd);

        // 5. poll() must not block while another thread sits in read() on the same pipe
        let mut p = [0i32; 2];
        assert_eq!(pipe(p.as_mut_ptr()), 0);
        let (r, wr) = (p[0], p[1]);
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            read(r, b.as_mut_ptr().cast(), 4)
        });
        std::thread::sleep(Duration::from_millis(50));
        let mut pfd = [r, 1]; // {fd, events=POLLIN, revents=0}
        let t0 = Instant::now();
        assert_eq!(poll(&mut pfd, 1, 100), 0);
        assert!(t0.elapsed() < Duration::from_secs(2), "poll hung behind read()");
        assert_eq!(write(wr, b"ping".as_ptr().cast(), 4), 4);
        assert_eq!(t.join().unwrap(), 4);

        // MAP_SHARED_VALIDATE (3) writes reach the file; with MAP_SYNC (no DAX):
        // EOPNOTSUPP. (InnoDB's redo log: was a silent private copy.)
        std::fs::write("/tmp/msv", [0u8; 8192]).unwrap();
        let f = std::fs::OpenOptions::new().read(true).write(true).open("/tmp/msv").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&f);
        let bad = mmap(std::ptr::null_mut(), 8192, PROT_RW, 3 | 0x80000, fd, 0);
        assert_eq!(bad as isize, -1, "MAP_SYNC must fail");
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(95));
        let m = mmap(std::ptr::null_mut(), 8192, PROT_RW, 3, fd, 0);
        assert!(m as isize > 0, "MAP_SHARED_VALIDATE");
        *m.add(100) = 0x5a;
        let mut c = [0u8; 1];
        assert_eq!(pread(fd, c.as_mut_ptr(), 1, 100), 1);
        assert_eq!(c[0], 0x5a, "MAP_SHARED_VALIDATE write not in the file");

        // Mapping far beyond EOF (bolt, LMDB, etcd): madvise covers it, data the file
        // grows by shows up, also in a forked child; past EOF is SIGBUS.
        const G: usize = 1 << 30;
        let m = mmap(std::ptr::null_mut(), G, 1, 1, fd, 0);
        assert!(m as isize > 0, "map beyond EOF");
        assert_eq!(syscall(28, m, G, 1 /* MADV_RANDOM */), 0, "madvise beyond EOF");
        assert_eq!(*m.add(100), 0x5a);
        assert_eq!(ftruncate(fd, 5 << 20), 0);
        assert_eq!(pwrite(fd, b"grown".as_ptr(), 5, 4 << 20), 5);
        assert_eq!(std::slice::from_raw_parts(m.add(4 << 20), 5), b"grown");
        assert_eq!(ftruncate(fd, 9 << 20), 0);
        in_child(|| assert_eq!(*m.add(8 << 20), 0));
        let pid = fork();
        if pid == 0 {
            _exit(std::hint::black_box(*m.add(64 << 20)) as i32);
        }
        let mut st = 0;
        waitpid(pid, &mut st, 0);
        assert_eq!(st & 0x7f, 7, "SIGBUS past EOF");
    }
    println!("shm OK");
}
