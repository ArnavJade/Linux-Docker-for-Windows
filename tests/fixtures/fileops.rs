// File-call conformance: metadata of open files, O_PATH, vectored and positional I/O,
// sendfile, splice, dup, record locks, sync and advice, fallocate, path errors.
// Every expectation is what Linux does. Prints "fileops OK".
use std::ffi::CString;

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
}

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EXDEV: i64 = -18;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;
const ENAMETOOLONG: i64 = -36;
const EOPNOTSUPP: i64 = -95;

/// The result of a syscall, or minus its errno.
fn ret(r: i64) -> i64 {
    match r {
        -1 => -(std::io::Error::last_os_error().raw_os_error().unwrap() as i64),
        r => r,
    }
}

macro_rules! sys {
    ($n:expr $(, $a:expr)*) => {
        ret(unsafe { syscall($n $(, $a)*) })
    };
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn open(path: &str, flags: i64) -> i64 {
    let fd = sys!(2, c(path).as_ptr(), flags, 0o644i64);
    assert!(fd >= 0, "open {path}: {fd}");
    fd
}

const O_RDONLY: i64 = 0;
const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const O_CREAT: i64 = 0o100;
const O_TRUNC: i64 = 0o1000;
const O_APPEND: i64 = 0o2000;
const O_NOFOLLOW: i64 = 0o400000;
const O_DIRECTORY: i64 = 0o200000;
const O_PATH: i64 = 0o10000000;

/// st_mode, st_uid, st_gid, st_nlink, st_size of an fd.
fn fstat(fd: i64) -> (u32, u32, u32, u64, u64) {
    let mut s = [0u64; 18];
    assert_eq!(sys!(5, fd, s.as_mut_ptr()), 0);
    (s[3] as u32, (s[3] >> 32) as u32, s[4] as u32, s[2], s[6])
}

#[repr(C)]
struct Iov {
    base: *const u8,
    len: isize,
}

fn iov(b: &[u8]) -> Iov {
    Iov {
        base: b.as_ptr(),
        len: b.len() as isize,
    }
}

fn pipe() -> (i64, i64) {
    let mut p = [0i32; 2];
    assert_eq!(sys!(22, p.as_mut_ptr()), 0);
    (p[0] as i64, p[1] as i64)
}

fn metadata() {
    let fd = open("m", O_CREAT | O_RDWR);
    assert_eq!(sys!(91, fd, 0o4750i64), 0); // fchmod
    assert_eq!(fstat(fd).0 & 0o7777, 0o4750);
    assert_eq!(sys!(93, fd, 700i64, 701i64), 0); // fchown clears set-uid
    let s = fstat(fd);
    assert_eq!((s.0 & 0o7777, s.1, s.2, s.3), (0o750, 700, 701, 1));
    assert_eq!(sys!(86, c("m").as_ptr(), c("m2").as_ptr()), 0); // link
    assert_eq!(fstat(fd).3, 2);
    assert_eq!(sys!(87, c("m2").as_ptr()), 0);
    assert_eq!(sys!(82, c("m").as_ptr(), c("m3").as_ptr()), 0); // rename
    assert_eq!(sys!(91, fd, 0o600i64), 0);
    assert_eq!(fstat(fd).0 & 0o7777, 0o600);
    assert_eq!(sys!(87, c("m3").as_ptr()), 0);
    assert_eq!(fstat(fd).3, 0); // unlinked while open
    sys!(3, fd);
}

fn o_path() {
    std::fs::write("p", "data").unwrap();
    let fd = open("p", O_PATH);
    let mut b = [0u8; 4];
    assert_eq!(sys!(0, fd, b.as_mut_ptr(), 4u64), EBADF);
    assert_eq!(sys!(91, fd, 0o600i64), EBADF);
    assert_eq!(sys!(93, fd, 0i64, 0i64), EBADF);
    assert_eq!(sys!(16, fd, 0x5413i64, b.as_mut_ptr()), EBADF); // ioctl
    assert_eq!(fstat(fd).4, 4);
    let again = open(&format!("/proc/self/fd/{fd}"), O_RDONLY);
    assert_eq!(sys!(0, again, b.as_mut_ptr(), 4u64), 4);
    assert_eq!(&b, b"data");
    assert_eq!(sys!(86 + 2, c("p").as_ptr(), c("pl").as_ptr()), 0); // symlink
    let l = open("pl", O_PATH | O_NOFOLLOW);
    assert_eq!(fstat(l).0 & 0o170000, 0o120000);
    assert_eq!(sys!(267, l, c"".as_ptr(), b.as_mut_ptr(), 4u64), 1);
    assert_eq!(b[0], b'p');
}

fn vectored() {
    let fd = open("v", O_CREAT | O_RDWR | O_TRUNC);
    let (a, b) = (b"abc", b"def");
    let good = [iov(a), iov(b)];
    assert_eq!(sys!(20, fd, good.as_ptr(), 2u64), 6);
    let bad_len = [Iov { base: a.as_ptr(), len: -1 }, iov(b)];
    assert_eq!(sys!(20, fd, bad_len.as_ptr(), 2u64), EINVAL);
    assert_eq!(sys!(19, fd, bad_len.as_ptr(), 2u64), EINVAL);
    assert_eq!(sys!(20, fd, good.as_ptr(), -1i64), EINVAL);
    let bad_base = [Iov { base: 8 as *const u8, len: 4 }];
    assert_eq!(sys!(20, fd, bad_base.as_ptr(), 1u64), EFAULT);
    let (r, w) = pipe();
    let mut buf = [0u8; 8];
    assert_eq!(sys!(17, r, buf.as_mut_ptr(), 1u64, 0i64), ESPIPE); // pread
    assert_eq!(sys!(18, w, buf.as_ptr(), 1u64, 0i64), ESPIPE);
    assert_eq!(sys!(17, fd, buf.as_mut_ptr(), 1u64, -1i64), EINVAL);
    assert_eq!(sys!(18, fd, buf.as_ptr(), 1u64, -1i64), EINVAL);
    assert_eq!(sys!(295, fd, good.as_ptr(), 2u64, -1i64, 0i64), EINVAL); // preadv
    assert_eq!(sys!(295, r, good.as_ptr(), 1u64, 0i64, 0i64), ESPIPE);
    assert_eq!(sys!(296, w, good.as_ptr(), 1u64, 0i64, 0i64), ESPIPE);
    // pwritev2: offset -1 is the position; RWF_APPEND; unknown flags
    assert_eq!(sys!(8, fd, 0i64, 0i64), 0);
    assert_eq!(sys!(328, fd, good.as_ptr(), 1u64, -1i64, 0i64, 0i64), 3);
    assert_eq!(sys!(8, fd, 0i64, 1i64), 3);
    assert_eq!(sys!(328, fd, good.as_ptr(), 1u64, 0i64, 0i64, 0x10i64), 3);
    assert_eq!(std::fs::read("v").unwrap(), b"abcdefabc");
    assert_eq!(sys!(328, fd, good.as_ptr(), 1u64, 0i64, 0i64, 0x800i64), EOPNOTSUPP);
    let mut dst = [0u8; 3];
    let v = [iov(&dst)];
    assert_eq!(sys!(327, fd, v.as_ptr(), 1u64, 3i64, 0i64, 0i64), 3);
    assert_eq!(sys!(17, fd, dst.as_mut_ptr(), 3u64, 3i64), 3);
    assert_eq!(&dst, b"def");
    assert_eq!(sys!(77, fd, -1i64), EINVAL); // ftruncate
    for f in [fd, r, w] {
        sys!(3, f);
    }
}

fn sendfile_splice() {
    let big = vec![7u8; 8 << 20];
    std::fs::write("big", &big).unwrap();
    let inp = open("big", O_RDONLY);
    let out = open("out", O_CREAT | O_WRONLY | O_TRUNC);
    let ro = open("big", O_RDONLY);
    assert_eq!(sys!(40, ro, inp, 0i64, 4i64), EBADF);
    let mut off: i64 = -1;
    assert_eq!(sys!(40, out, inp, &mut off, 4i64), EINVAL);
    off = 0;
    assert_eq!(sys!(40, out, inp, &mut off, big.len() as i64), big.len() as i64);
    assert_eq!(off, big.len() as i64);
    assert_eq!(fstat(out).4, big.len() as u64);

    let (r, w) = pipe();
    assert_eq!(sys!(275, r, 0i64, w, 0i64, 1i64, 0i64), EINVAL); // same pipe
    assert_eq!(sys!(276, r, w, 1i64, 0i64), EINVAL);
    let app = open("app", O_CREAT | O_WRONLY | O_APPEND);
    assert_eq!(sys!(1, w, b"x".as_ptr(), 1u64), 1);
    assert_eq!(sys!(275, r, 0i64, app, 0i64, 1i64, 0i64), EINVAL);
    let mut one = [0u8; 1];
    assert_eq!(sys!(0, r, one.as_mut_ptr(), 1u64), 1);

    // vmsplice moves what fits, and splice takes all of it out again
    let data: Vec<u8> = (0..1u32 << 17).map(|i| (i % 251) as u8).collect();
    let v = [iov(&data)];
    assert_eq!(sys!(278, out, v.as_ptr(), 1u64, 0i64), EBADF);
    let n = sys!(278, w, v.as_ptr(), 1u64, 0i64);
    assert!(n > 0 && n <= data.len() as i64, "vmsplice {n}");
    let file = open("vm", O_CREAT | O_RDWR | O_TRUNC);
    assert_eq!(sys!(275, r, 0i64, file, 0i64, n, 0i64), n);
    assert_eq!(std::fs::read("vm").unwrap(), data[..n as usize]);
    let n = sys!(278, w, v.as_ptr(), 1u64, 0i64);
    let mut back = vec![0u8; n as usize];
    let bv = [iov(&back)];
    assert_eq!(sys!(278, r, bv.as_ptr(), 1u64, 0i64), n);
    assert_eq!(back[..], data[..n as usize]);
    back.clear();
    for f in [inp, out, ro, r, w, app, file] {
        sys!(3, f);
    }
}

fn dups() {
    let fd = open("d", O_CREAT | O_RDWR);
    assert_eq!(sys!(292, fd, fd, 0i64), EINVAL); // dup3
    assert_eq!(sys!(292, 900i64, 900i64, 0i64), EINVAL);
    assert_eq!(sys!(292, fd, 901i64, -1i64), EINVAL);
    assert_eq!(sys!(33, fd, fd), fd);
    assert_eq!(sys!(33, 900i64, 900i64), EBADF);
    assert_eq!(sys!(436, 4i64, 3i64, 0i64), EINVAL); // close_range
    assert_eq!(sys!(436, 900i64, 901i64, 8i64), EINVAL);
    let low = sys!(32, fd);
    let high = sys!(32, fd);
    sys!(3, low);
    assert_eq!(sys!(32, fd), low); // the lowest free one again
    sys!(3, low);
    sys!(3, high);
    sys!(3, fd);
}

/// (l_type, l_start, l_len) that F_OFD_GETLK reports for a write lock of [start, start+len).
fn getlk(fd: i64, start: i64, len: i64) -> (i16, i64, i64) {
    let mut fl = [1u64, start as u64, len as u64, 0]; // F_WRLCK, SEEK_SET
    assert_eq!(sys!(72, fd, 36i64, fl.as_mut_ptr()), 0);
    (fl[0] as i16, fl[1] as i64, fl[2] as i64)
}

fn setlk(fd: i64, typ: u64, start: u64, len: u64) {
    let fl = [typ, start, len, 0];
    assert_eq!(sys!(72, fd, 37i64, fl.as_ptr()), 0);
}

fn locks() {
    let (a, b) = (open("l", O_CREAT | O_RDWR), open("l", O_RDWR));
    const RD: u64 = 0;
    const WR: u64 = 1;
    const UN: u64 = 2;
    setlk(a, WR, 10, 10);
    setlk(a, RD, 1, 5);
    assert_eq!(getlk(b, 0, 0), (0, 1, 5)); // the one that starts first
    setlk(a, RD, 6, 4); // touches [1,6): one lock [1,10)
    assert_eq!(getlk(b, 0, 0), (0, 1, 9));
    setlk(a, WR, 4, 2); // splits it
    assert_eq!(getlk(b, 0, 0), (0, 1, 3));
    assert_eq!(getlk(b, 4, 1), (1, 4, 2));
    assert_eq!(getlk(b, 6, 1), (0, 6, 4));
    setlk(a, WR, 6, 4); // [4,20) is one write lock now
    assert_eq!(getlk(b, 8, 1), (1, 4, 16));
    setlk(a, UN, 0, 0);
    assert_eq!(getlk(b, 0, 0).0, 2);
    sys!(3, a);
    sys!(3, b);
}

fn sync_alloc() {
    let (r, w) = pipe();
    let null = open("/dev/null", O_RDWR);
    for f in [r, w, null] {
        assert_eq!(sys!(74, f), EINVAL); // fsync
        assert_eq!(sys!(75, f), EINVAL);
    }
    assert_eq!(sys!(221, r, 0i64, 0i64, 0i64), ESPIPE); // fadvise
    assert_eq!(sys!(277, r, 0i64, 0i64, 0i64), ESPIPE); // sync_file_range
    let fd = open("a", O_CREAT | O_RDWR | O_TRUNC);
    assert_eq!(sys!(221, fd, 0i64, 0i64, 9i64), EINVAL);
    assert_eq!(sys!(277, fd, -1i64, 1i64, 1i64), EINVAL);
    assert_eq!(sys!(277, fd, 0i64, 1i64, 8i64), EINVAL);
    assert_eq!(sys!(187, 1000i64, 0i64, 1i64), EBADF); // readahead
    let dir = open(".", O_RDONLY | O_DIRECTORY);
    assert_eq!(sys!(187, dir, 0i64, 1i64), EINVAL);

    assert_eq!(sys!(1, fd, [1u8; 8192].as_ptr(), 8192u64), 8192);
    let ro = open("a", O_RDONLY);
    assert_eq!(sys!(285, ro, 0i64, 0i64, 1i64), EBADF);
    assert_eq!(sys!(285, fd, 0i64, 0i64, 0i64), EINVAL);
    assert_eq!(sys!(285, fd, 0i64, -1i64, 1i64), EINVAL);
    assert_eq!(sys!(285, fd, 3i64, 100i64, 200i64), 0); // punch a hole
    let d = std::fs::read("a").unwrap();
    assert_eq!((d.len(), d[99], d[100], d[299], d[300]), (8192, 1, 0, 0, 1));
    assert_eq!(sys!(285, fd, 0x10i64, 8000i64, 1000i64), 0); // zero range, extends
    let d = std::fs::read("a").unwrap();
    assert_eq!((d.len(), d[7999], d[8000]), (9000, 1, 0));
    for f in [r, w, null, fd, dir, ro] {
        sys!(3, f);
    }
}

fn paths() {
    let mut st = [0u64; 32];
    assert_eq!(sys!(6, 0u64, st.as_mut_ptr()), EFAULT); // lstat(NULL)
    let long = "n".repeat(300);
    assert_eq!(sys!(4, c(&long).as_ptr(), st.as_mut_ptr()), ENAMETOOLONG);
    assert_eq!(sys!(80, c(&long).as_ptr()), ENAMETOOLONG);
    std::fs::write("s", "").unwrap();
    assert_eq!(sys!(262, -100i64, c("s").as_ptr(), st.as_mut_ptr(), 1i64), EINVAL);
    assert_eq!(sys!(332, -100i64, c("s").as_ptr(), 0x6000i64, 0x7ffi64, st.as_mut_ptr()), EINVAL);
    assert_eq!(sys!(332, -100i64, c("s").as_ptr(), 0i64, 0x8000_0000i64, st.as_mut_ptr()), EINVAL);
    assert_eq!(sys!(265, -100i64, c("s").as_ptr(), -100i64, c("s2").as_ptr(), 1i64), EINVAL);
    let proc = c("/proc/cpuinfo");
    assert_eq!(sys!(265, -100i64, proc.as_ptr(), -100i64, c("s2").as_ptr(), 0i64), EXDEV);
    assert_eq!(sys!(263, -100i64, c("s").as_ptr(), 9999i64), EINVAL);
    assert_eq!(sys!(87, c("nothing").as_ptr()), ENOENT);

    assert!(sys!(139, 3i64) > 0); // sysfs
    assert!(sys!(139, 1i64, c"proc".as_ptr()) >= 0);
    assert_eq!(sys!(139, 1i64, c"nofs".as_ptr()), EINVAL);
    assert_eq!(sys!(136, 0x7fff_ffffi64, st.as_mut_ptr()), EINVAL); // ustat
}

/// setxattr/removexattr, old getdents, lseek and utimes errnos, RENAME_EXCHANGE.
fn xattrs_and_errnos() {
    std::fs::write("x", "one").unwrap();
    std::fs::create_dir("dd").unwrap();
    std::fs::write("dd/inner", "").unwrap();
    let (x, n, mut got) = (c("x"), c("user.a"), [0u8; 8]);
    let set = |v: &[u8], flags: i64| sys!(188, x.as_ptr(), n.as_ptr(), v.as_ptr(), v.len(), flags);
    let get = |got: &mut [u8; 8]| sys!(191, x.as_ptr(), n.as_ptr(), got.as_mut_ptr(), 8usize);
    assert_eq!(set(b"1", 2), -61); // XATTR_REPLACE of nothing: ENODATA
    assert_eq!(set(b"hello", 0), 0);
    assert_eq!(set(b"1", 1), -17); // XATTR_CREATE: EEXIST
    assert_eq!(set(b"1", 4), EINVAL);
    assert_eq!(set(b"hey", 2), 0);
    assert_eq!((get(&mut got), &got[..3]), (3, &b"hey"[..]));
    assert_eq!(sys!(197, x.as_ptr(), n.as_ptr()), 0);
    assert_eq!(sys!(197, x.as_ptr(), n.as_ptr()), -61);
    assert_eq!(get(&mut got), -61);
    let bad = c("nope.a");
    assert_eq!(sys!(188, x.as_ptr(), bad.as_ptr(), got.as_ptr(), 1usize, 0), EOPNOTSUPP);
    let fd = open("x", O_RDONLY);
    assert_eq!(sys!(190, fd, n.as_ptr(), got.as_ptr(), 1usize, 0), 0);
    assert_eq!(sys!(199, fd, n.as_ptr()), 0);

    // lseek
    assert_eq!(sys!(8, fd, 0i64, 9i64), EINVAL);
    let (r, _w) = pipe();
    assert_eq!(sys!(8, r, 0i64, 9i64), EINVAL);
    assert_eq!(sys!(8, r, 0i64, 0i64), ESPIPE);
    assert_eq!(sys!(8, open("x", O_PATH), 0i64, 0i64), EBADF);
    let dir = open("dd", O_RDONLY);
    assert_eq!(sys!(8, dir, 0i64, 1i64), 0);

    // getdents (78): d_type in the last byte of each record
    let mut buf = [0u8; 512];
    let len = sys!(78, dir, buf.as_mut_ptr(), buf.len());
    assert!(len > 0, "{len}");
    let (mut at, mut found) = (0usize, false);
    while at < len as usize {
        let rec = u16::from_le_bytes(buf[at + 16..at + 18].try_into().unwrap()) as usize;
        if buf[at + 18..].starts_with(b"inner\0") {
            assert_eq!(buf[at + rec - 1], 8); // DT_REG
            found = true;
        }
        at += rec;
    }
    assert!(found);

    // utimes: microseconds out of range, a null path
    let times = [[1i64, 1_000_000], [1, 0]];
    assert_eq!(sys!(261, -100i64, x.as_ptr(), times.as_ptr()), EINVAL);
    let times = [[5i64, 0], [6, 0]];
    assert_eq!(sys!(261, -100i64, 0usize, times.as_ptr()), EFAULT);
    assert_eq!(sys!(261, fd, 0usize, times.as_ptr()), 0);
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata("x").unwrap();
    assert_eq!((m.atime(), m.mtime()), (5, 6));
    assert_eq!(sys!(132, x.as_ptr(), [7i64, 8].as_ptr()), 0); // utime
    let m = std::fs::metadata("x").unwrap();
    assert_eq!((m.atime(), m.mtime()), (7, 8));

    // renameat2(RENAME_EXCHANGE): a file and a directory swap names
    let (d, none) = (c("dd"), c("none"));
    let swap = |a: &CString, b: &CString| sys!(316, -100i64, a.as_ptr(), -100i64, b.as_ptr(), 2i64);
    assert_eq!(swap(&x, &none), ENOENT);
    assert_eq!(swap(&x, &d), 0);
    assert_eq!(std::fs::read("dd").unwrap(), b"one");
    assert!(std::fs::metadata("x/inner").is_ok());
    assert_eq!(swap(&x, &d), 0);
}

/// An unlinked file lives until its last descriptor is closed, in whatever process.
fn unlinked() {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let mut f = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("gone")
        .unwrap();
    f.write_all(b"abc").unwrap();
    std::fs::remove_file("gone").unwrap();
    let fd = f.as_raw_fd() as i64;
    let m = f.metadata().unwrap();
    assert_eq!((m.len(), m.nlink()), (3, 0));
    assert_eq!(sys!(91, fd, 0o640i64), 0); // fchmod
    assert_eq!(sys!(93, fd, 1000i64, 1000i64), 0); // fchown
    let times = [[5i64, 0], [6, 0]];
    assert_eq!(sys!(280, fd, 0usize, times.as_ptr(), 0i64), 0); // futimens
    let m = f.metadata().unwrap();
    assert_eq!((m.mode() & 0o777, m.uid(), m.mtime()), (0o640, 1000, 6));
    f.write_all(b"def").unwrap();
    f.rewind().unwrap();
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "abcdef");
}

/// openat2: the checks of struct open_how and the RESOLVE_* limits.
fn openat2() {
    const NO_XDEV: u64 = 1;
    const NO_MAGIC: u64 = 2;
    const NO_SYMLINKS: u64 = 4;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, at).unwrap();
    std::fs::create_dir_all("jail/sub").unwrap();
    std::fs::write("jail/sub/f", "in").unwrap();
    std::fs::write("out", "out").unwrap();
    link("sub/f", "jail/rel");
    link("/sub/f", "jail/abs");
    link("../out", "jail/up");
    let jail = open("jail", O_PATH | O_DIRECTORY);
    let how = |dir: i64, path: &str, flags: u64, mode: u64, resolve: u64| {
        let how = [flags, mode, resolve, 0];
        let fd = sys!(437, dir, c(path).as_ptr(), how.as_ptr(), 24usize);
        if fd >= 0 {
            sys!(3, fd);
        }
        fd.min(0)
    };
    let at = |path: &str, resolve: u64| how(jail, path, 0, 0, resolve);
    for resolve in [0, BENEATH, IN_ROOT] {
        assert_eq!(at("sub/f", resolve), 0);
        assert_eq!(at("rel", resolve), 0);
        assert_eq!(at("sub/../sub/f", resolve), 0);
        assert_eq!(at("sub/f", resolve | NO_SYMLINKS), 0);
        assert_eq!(at("rel", resolve | NO_SYMLINKS), -40);
    }
    assert_eq!(at("abs", 0), ENOENT); // the container's /sub/f
    assert_eq!(at("up", 0), 0);
    assert_eq!(at("abs", IN_ROOT), 0);
    assert_eq!(at("/sub/f", IN_ROOT), 0);
    assert_eq!(at("../sub/f", IN_ROOT), 0); // ".." stops at the root
    assert_eq!(at("up", IN_ROOT), ENOENT);
    for path in ["abs", "/sub/f", "..", "sub/../..", "up"] {
        assert_eq!(at(path, BENEATH), EXDEV, "{path}");
    }
    assert_eq!(how(-100, "/proc/version", 0, 0, NO_XDEV), EXDEV);
    assert_eq!(how(-100, "/proc/self/exe", 0, 0, NO_MAGIC), -40);
    assert_eq!(how(-100, "/proc/self/exe", 0, 0, 0), 0);
    // how: unknown bits, a mode without O_CREAT, both scopes, a bad size
    assert_eq!(at("sub/f", 0x40), EINVAL);
    assert_eq!(at("sub/f", BENEATH | IN_ROOT), EINVAL);
    assert_eq!(how(jail, "sub/f", 1 << 40, 0, 0), EINVAL);
    assert_eq!(how(jail, "sub/f", 0, 0o600, 0), EINVAL);
    assert_eq!(how(jail, "sub/f", O_PATH as u64 | 1, 0, 0), EINVAL);
    let h = [0u64; 4];
    assert_eq!(sys!(437, jail, c("sub/f").as_ptr(), h.as_ptr(), 16usize), EINVAL);
    let h = [0u64, 0, 0, 1];
    assert_eq!(sys!(437, jail, c("sub/f").as_ptr(), h.as_ptr(), 32usize), -7); // E2BIG
    assert_eq!(how(jail, "made", (O_CREAT | O_WRONLY) as u64, 0o600, BENEATH), 0);
    assert!(std::fs::metadata("jail/made").is_ok());
    sys!(3, jail);
}

/// mkdir, unlink, rmdir and rename of paths that end in "." or "..".
fn dot_paths() {
    std::fs::create_dir_all("dots/in").unwrap();
    std::fs::write("dots/file", "").unwrap();
    let mkdir = |p: &str| sys!(83, c(p).as_ptr(), 0o755);
    let unlink = |p: &str| sys!(87, c(p).as_ptr());
    let rmdir = |p: &str| sys!(84, c(p).as_ptr());
    let rename = |a: &str, b: &str, fl: i64| {
        sys!(316, -100i64, c(a).as_ptr(), -100i64, c(b).as_ptr(), fl)
    };
    for p in ["dots/in/.", "dots/in/..", "dots/in/./"] {
        assert_eq!(mkdir(p), -17, "{p}");
        assert_eq!(unlink(p), -21, "{p}");
        assert_eq!(rename(p, "dots/new", 0), -16, "{p}");
        assert_eq!(rename("dots/file", p, 0), -16, "{p}");
        assert_eq!(rename("dots/file", p, 1), -17, "{p}");
    }
    assert_eq!(rmdir("dots/in/."), EINVAL);
    assert_eq!(rmdir("dots/in/.."), -39);
    assert_eq!(rmdir("dots/none/."), ENOENT);
    assert_eq!(rmdir("dots/file/."), -20);
    assert_eq!(rmdir("dots/in/"), 0);
}

fn cwd() -> String {
    std::env::current_dir().unwrap().to_str().unwrap().to_string()
}

/// A working directory and an open directory stay the same ones when they are renamed.
fn renamed_dirs() {
    let rename = |a: &str, b: &str, fl: i64| {
        sys!(316, -100i64, c(a).as_ptr(), -100i64, c(b).as_ptr(), fl)
    };
    let top = cwd();
    let abs = |p: &str| format!("{top}/{p}");
    std::fs::create_dir_all("mv/a/in").unwrap();
    std::fs::create_dir_all("mv/x").unwrap();
    std::fs::write("mv/a/in/file", "1").unwrap();
    let dir = open("mv/a/in", O_RDONLY | O_DIRECTORY);
    std::env::set_current_dir("mv/a/in").unwrap();
    assert_eq!(rename("../../a", "../../b", 0), 0);
    assert_eq!(cwd(), abs("mv/b/in"));
    assert_eq!(std::fs::read("file").unwrap(), b"1");
    let fd = sys!(257, dir, c"file".as_ptr(), O_RDONLY, 0i64);
    assert!(fd >= 0, "openat below a renamed directory: {fd}");
    sys!(3, fd);
    // by another process, and exchanged with another directory
    let mv = |a: &str, b: &str| {
        let s = std::process::Command::new("/bin/mv").args([abs(a), abs(b)]).status();
        assert!(s.unwrap().success());
    };
    mv("mv/b", "mv/c");
    assert_eq!(cwd(), abs("mv/c/in"));
    assert_eq!(rename(&abs("mv/c"), &abs("mv/x"), 2), 0);
    assert_eq!(cwd(), abs("mv/x/in"));
    // a child starts where its parent is, and what it renames moves the parent
    let s = std::process::Command::new("/bin/sh")
        .args(["-c", "cat file && mv ../../x ../../y && cat file"])
        .output()
        .unwrap();
    assert_eq!(s.stdout, b"11", "{}", String::from_utf8_lossy(&s.stderr));
    assert_eq!(sys!(87, c"file".as_ptr()), 0, "unlink after the rename");
    assert_eq!(sys!(81, dir), 0);
    assert_eq!(cwd(), abs("mv/y/in"));
    sys!(3, dir);
    std::env::set_current_dir(&top).unwrap();
}

/// fs.protected_symlinks: who follows a link in a sticky directory that all may write to.
fn sticky_links() {
    use std::os::unix::fs::{PermissionsExt, lchown, symlink};
    let on = std::fs::read("/proc/sys/fs/protected_symlinks").unwrap()[0] == b'1';
    std::fs::create_dir("st").unwrap();
    std::fs::create_dir("st/real").unwrap();
    std::fs::write("st/real/f", "").unwrap();
    for (name, to, uid) in [("own", "real/f", 0), ("other", "real/f", 1000), ("dir", "real", 1000)] {
        symlink(to, format!("st/{name}")).unwrap();
        lchown(format!("st/{name}"), Some(uid), Some(uid)).unwrap();
    }
    let try_open = |p: &str| match sys!(2, c(p).as_ptr(), O_RDONLY, 0i64) {
        fd if fd >= 0 => sys!(3, fd),
        e => e,
    };
    let mode = |m| std::fs::set_permissions("st", PermissionsExt::from_mode(m)).unwrap();
    let no = if on { -13 } else { 0 };
    for (m, want) in [(0o755, 0), (0o777, 0), (0o1755, 0), (0o1777, no)] {
        mode(m);
        assert_eq!(try_open("st/own"), 0, "{m:o}");
        assert_eq!(try_open("st/other"), want, "{m:o}"); // root, too
        assert_eq!(try_open("st/dir/f"), 0, "{m:o}: not at the end of the path");
        assert_eq!(try_open("st/dir"), want, "{m:o}");
    }
    std::os::unix::fs::chown("st", Some(1000), None).unwrap();
    assert_eq!(try_open("st/other"), 0, "of the directory's owner");
}

fn main() {
    let d = "/tmp/fileops";
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
    std::env::set_current_dir(d).unwrap();
    metadata();
    o_path();
    vectored();
    sendfile_splice();
    dups();
    locks();
    sync_alloc();
    paths();
    xattrs_and_errnos();
    unlinked();
    openat2();
    dot_paths();
    // tests/run_fixtures.rs has no other programs and no process table
    if std::path::Path::new("/bin/mv").exists() {
        renamed_dirs();
        sticky_links();
    }
    std::env::set_current_dir("/").unwrap();
    std::fs::remove_dir_all(d).unwrap();
    println!("fileops OK");
}
