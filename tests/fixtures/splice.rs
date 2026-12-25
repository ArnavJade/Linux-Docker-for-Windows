// splice / tee / vmsplice / copy_file_range (A13): data, offset pointers, file
// positions, and the Linux error cases. Prints "splice OK".
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn socketpair(domain: i32, ty: i32, proto: i32, fds: *mut i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn getrlimit(res: i32, lim: *mut u64) -> i32;
    fn setrlimit(res: i32, lim: *const u64) -> i32;
}

const SPLICE: i64 = 275;
const TEE: i64 = 276;
const VMSPLICE: i64 = 278;
const COPY_FILE_RANGE: i64 = 326;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

fn mkpipe() -> (i32, i32) {
    let mut f = [0i32; 2];
    assert_eq!(unsafe { pipe(f.as_mut_ptr()) }, 0);
    (f[0], f[1])
}

fn rd(fd: i32, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let r = unsafe { read(fd, v[got..].as_mut_ptr(), n - got) };
        assert!(r > 0, "read {r}");
        got += r as usize;
    }
    v
}

fn wr(fd: i32, b: &[u8]) {
    assert_eq!(unsafe { write(fd, b.as_ptr(), b.len()) }, b.len() as isize);
}

/// Only what the output takes leaves the input pipe.
fn nothing_is_dropped(file: i64) {
    let e = |r: i64| if r == -1 { errno() } else { 0 };
    let bytes: Vec<u8> = (0..32768u32).map(|i| (i % 251) as u8).collect();
    let splice = |from: i32, to: i64, n: i64, fl: i64| unsafe {
        syscall(SPLICE, from as i64, 0i64, to, 0i64, n, fl)
    };

    // a nearly full output pipe takes what fits, without blocking for the rest
    let (ar, aw) = mkpipe();
    let (br, bw) = mkpipe();
    assert_eq!(unsafe { fcntl(bw, 1031, 8192) }, 8192); // F_SETPIPE_SZ
    wr(aw, &bytes[..8192]);
    wr(bw, &bytes[..4096]);
    assert_eq!(splice(ar, bw as i64, 8192, 0), 4096);
    assert_eq!(e(splice(ar, bw as i64, 8192, 2)), 11); // full, NONBLOCK
    assert_eq!(e(unsafe { syscall(TEE, ar as i64, bw as i64, 100i64, 2i64) }), 11);
    rd(br, 4096);
    assert_eq!(unsafe { syscall(TEE, ar as i64, bw as i64, 8192i64, 0i64) }, 4096);
    assert_eq!(rd(br, 8192), &bytes[..8192]);
    assert_eq!(rd(ar, 4096), &bytes[4096..8192]);
    assert_eq!(splice(ar, bw as i64, 0, 0), 0); // nothing asked, nothing waited for

    // a socket that takes a part, then none
    let mut s = [0i32; 2];
    assert_eq!(unsafe { socketpair(1, 1 | 0o4000, 0, s.as_mut_ptr()) }, 0); // AF_UNIX, nonblock
    let small = 4096i32;
    assert_eq!(unsafe { setsockopt(s[0], 1, 7, &small, 4) }, 0); // SO_SNDBUF
    let mut sent = 0;
    loop {
        wr(aw, &bytes);
        let n = splice(ar, s[0] as i64, bytes.len() as i64, 0);
        let taken = n.max(0) as usize;
        assert_eq!(rd(ar, bytes.len() - taken), &bytes[taken..]);
        if n < 0 {
            assert_eq!(errno(), 11);
            break;
        }
        sent += taken;
        assert!(sent < 1 << 24, "the socket never fills");
    }
    assert!(sent > 0);

    // a file that may not grow
    wr(aw, b"kept");
    let at = i64::MAX - 1;
    let mut p = at;
    let r = unsafe { syscall(SPLICE, ar as i64, 0i64, file, &mut p as *mut i64, 3i64, 0i64) };
    assert_eq!(e(r), 22);
    unsafe { signal(25, 1) }; // SIGXFSZ ignored
    let mut old = [0u64; 2];
    assert_eq!(unsafe { getrlimit(1, old.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { setrlimit(1, [1, old[1]].as_ptr()) }, 0);
    let mut p: i64 = 100;
    let r = unsafe { syscall(SPLICE, ar as i64, 0i64, file, &mut p as *mut i64, 4i64, 0i64) };
    assert_eq!(e(r), 27); // EFBIG
    assert_eq!(unsafe { setrlimit(1, old.as_ptr()) }, 0);
    assert_eq!(rd(ar, 4), b"kept");
}

/// A socket gives up only what the pipe takes.
fn socket_keeps_its_data() {
    let splice = |from: i32, to: i32| unsafe {
        syscall(SPLICE, from as i64, 0i64, to as i64, 0i64, 100i64, 0i64)
    };
    let tcp = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (c, l.accept().unwrap().0)
    };
    let unix = std::os::unix::net::UnixStream::pair().unwrap();
    for (from, to) in [
        (tcp.0.as_raw_fd(), tcp.1.as_raw_fd()),
        (unix.0.as_raw_fd(), unix.1.as_raw_fd()),
    ] {
        wr(from, b"from a socket");
        let (r, w) = mkpipe();
        unsafe { close(r) };
        assert_eq!((splice(to, w), errno()), (-1, 32)); // EPIPE: nobody reads the pipe
        unsafe { close(w) };
        let (r, w) = mkpipe();
        let n = splice(to, w);
        assert!(n > 0, "splice from a socket: {n}");
        assert_eq!(rd(r, n as usize), &b"from a socket"[..n as usize]);
        assert_eq!(rd(to, 13 - n as usize), &b"from a socket"[n as usize..]);
        unsafe { (close(r), close(w)) };
    }
}

/// What vmsplice cannot store stays in the pipe (fio tries a read-only map first).
fn what_cannot_be_stored_stays() {
    let (r, w) = mkpipe();
    let bytes: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    // mmap: two private anonymous pages, read-only
    let ro = unsafe { syscall(9, 0i64, 8192i64, 1i64, 0x22i64, -1i64, 0i64) };
    assert!(ro > 0, "mmap {}", errno());
    let vmsplice = |base: usize, len: usize| {
        let iov = [base, len];
        let n = unsafe { syscall(VMSPLICE, r as i64, iov.as_ptr(), 1i64, 2i64) };
        (n, if n < 0 { errno() } else { 0 })
    };
    wr(w, &bytes);
    assert_eq!(vmsplice(ro as usize, 8192), (-1, 14));
    let mut got = vec![0u8; 8192];
    assert_eq!(vmsplice(got.as_mut_ptr() as usize, 8192), (8192, 0));
    assert!(got == bytes);
    // a hole after one page: that page is moved, the rest stays
    let half = unsafe { syscall(9, 0i64, 8192i64, 3i64, 0x22i64, -1i64, 0i64) };
    assert!(half > 0 && unsafe { syscall(10, half + 4096, 4096i64, 1i64) } == 0);
    wr(w, &bytes);
    assert_eq!(vmsplice(half as usize, 8192), (4096, 0));
    assert_eq!(rd(r, 4096), &bytes[4096..]);
    unsafe {
        close(r);
        close(w);
    }
}

fn main() {
    what_cannot_be_stored_stays();
    socket_keeps_its_data();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write("/tmp/sp-a", &data).unwrap();
    let a = File::open("/tmp/sp-a").unwrap();
    let (fa, (pr, pw)) = (a.as_raw_fd() as i64, mkpipe());

    // file -> pipe with an offset pointer: pointer advances, file position does not.
    let mut off: i64 = 1000;
    let n = unsafe { syscall(SPLICE, fa, &mut off as *mut i64, pw as i64, 0i64, 32768i64, 0i64) };
    assert!(n > 0 && n <= 32768, "splice file->pipe {n}");
    assert_eq!(off, 1000 + n);
    assert_eq!(rd(pr, n as usize), &data[1000..1000 + n as usize]);
    assert_eq!((&a).stream_position().unwrap(), 0);

    // file -> pipe without a pointer: file position advances.
    let n = unsafe { syscall(SPLICE, fa, 0i64, pw as i64, 0i64, 100i64, 0i64) };
    assert_eq!(n, 100);
    assert_eq!(rd(pr, 100), &data[..100]);
    assert_eq!((&a).stream_position().unwrap(), 100);

    // tee duplicates without consuming.
    let (qr, qw) = mkpipe();
    wr(pw, b"hello");
    assert_eq!(unsafe { syscall(TEE, pr as i64, qw as i64, 100i64, 0i64) }, 5);
    assert_eq!(rd(qr, 5), b"hello");
    assert_eq!(rd(pr, 5), b"hello");

    // pipe -> file at an offset.
    let b = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("/tmp/sp-b")
        .unwrap();
    let fb = b.as_raw_fd() as i64;
    wr(pw, b"world");
    let mut ob: i64 = 10;
    let n = unsafe { syscall(SPLICE, pr as i64, 0i64, fb, &mut ob as *mut i64, 5i64, 0i64) };
    assert_eq!((n, ob), (5, 15));
    let mut got = [0u8; 5];
    b.read_exact_at(&mut got, 10).unwrap();
    assert_eq!(&got, b"world");

    // vmsplice = writev into the pipe.
    let (x, y) = (b"ab", b"cd");
    let iov: [(usize, usize); 2] = [(x.as_ptr() as usize, 2), (y.as_ptr() as usize, 2)];
    assert_eq!(unsafe { syscall(VMSPLICE, pw as i64, iov.as_ptr(), 2i64, 0i64) }, 4);
    assert_eq!(rd(pr, 4), b"abcd");

    // copy_file_range with NULL offsets: both positions advance; caller loops.
    let mut c = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("/tmp/sp-c")
        .unwrap();
    (&a).seek(SeekFrom::Start(0)).unwrap();
    let mut total = 0;
    loop {
        let n = unsafe {
            syscall(COPY_FILE_RANGE, fa, 0i64, c.as_raw_fd() as i64, 0i64, 1i64 << 30, 0i64)
        };
        assert!(n >= 0, "copy_file_range errno {}", errno());
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, data.len() as i64);
    assert_eq!((&a).stream_position().unwrap(), data.len() as u64);
    assert_eq!(c.stream_position().unwrap(), data.len() as u64);
    let mut back = Vec::new();
    c.seek(SeekFrom::Start(0)).unwrap();
    c.read_to_end(&mut back).unwrap();
    assert!(back == data, "copy_file_range data");

    // copy_file_range with both pointers: positions untouched.
    let (mut oi, mut oo): (i64, i64) = (5, 0);
    let n = unsafe {
        syscall(COPY_FILE_RANGE, fa, &mut oi as *mut i64, fb, &mut oo as *mut i64, 7i64, 0i64)
    };
    assert_eq!((n, oi, oo), (7, 12, 7));
    let mut got = [0u8; 7];
    b.read_exact_at(&mut got, 0).unwrap();
    assert_eq!(&got, &data[5..12]);
    c.flush().unwrap();

    // Errors.
    let e = |r: i64| if r == -1 { errno() } else { 0 };
    assert_eq!(e(unsafe { syscall(SPLICE, fa, 0i64, fb, 0i64, 10i64, 0i64) }), 22); // EINVAL
    let mut z: i64 = 0;
    let r = unsafe { syscall(SPLICE, pr as i64, &mut z as *mut i64, fb, 0i64, 10i64, 0i64) };
    assert_eq!(e(r), 29); // ESPIPE
    assert_eq!(e(unsafe { syscall(TEE, fa, qw as i64, 10i64, 0i64) }), 22);
    let r = unsafe { syscall(COPY_FILE_RANGE, fa, 0i64, fb, 0i64, 10i64, 1i64) };
    assert_eq!(e(r), 22);
    let r = unsafe { syscall(SPLICE, pr as i64, 0i64, fb, 0i64, 10i64, 2i64) };
    assert_eq!(e(r), 11); // SPLICE_F_NONBLOCK on an empty pipe: EAGAIN
    let r = unsafe { syscall(TEE, pr as i64, qw as i64, 10i64, 2i64) };
    assert_eq!(e(r), 11);

    nothing_is_dropped(fb);

    // EOF: writer closed, splice returns 0.
    unsafe { close(pw) };
    assert_eq!(unsafe { syscall(SPLICE, pr as i64, 0i64, fb, 0i64, 10i64, 0i64) }, 0);
    println!("splice OK");
}

