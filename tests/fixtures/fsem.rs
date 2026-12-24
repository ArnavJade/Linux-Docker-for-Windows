// File semantics: O_TMPFILE, transfers that run into bad memory, timestamps, set-id bits,
// stat details and path errnos. Every expectation is what Linux does (overlayfs on ext4, or
// tmpfs); runs as root without extra capabilities. Prints "fsem OK" or what differs.
use std::ffi::CString;
use std::sync::atomic::{AtomicU32, Ordering};

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
}

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const EROFS: i64 = -30;
const ENODATA: i64 = -61;
const ENODEV: i64 = -19;
const EFBIG: i64 = -27;
const ENOTEMPTY: i64 = -39;
const EACCES: i64 = -13;
const FSETID: u32 = 1 << 4;

const O_RDONLY: i64 = 0;
const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const O_CREAT: i64 = 0o100;
const O_EXCL: i64 = 0o200;
const O_TRUNC: i64 = 0o1000;
const O_DIRECTORY: i64 = 0o200000;
const O_NOFOLLOW: i64 = 0o400000;
const O_PATH: i64 = 0o10000000;
const O_TMPFILE: i64 = 0o20200000;
const AT_FDCWD: i64 = -100;
const AT_SYMLINK_NOFOLLOW: i64 = 0x100;
const AT_SYMLINK_FOLLOW: i64 = 0x400;
const AT_EMPTY_PATH: i64 = 0x1000;

static FAILED: AtomicU32 = AtomicU32::new(0);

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

/// Notes a difference and goes on, so that one run lists them all.
macro_rules! check {
    ($got:expr, $($want:tt)+) => {{
        let got = $got;
        if !matches!(got, $($want)+) {
            println!("line {}: got {got:?}, want {}", line!(), stringify!($($want)+));
            FAILED.fetch_add(1, Ordering::Relaxed);
        }
    }};
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn openat(path: &str, flags: i64, mode: i64) -> i64 {
    sys!(257, AT_FDCWD, c(path).as_ptr(), flags, mode)
}

fn open(path: &str, flags: i64) -> i64 {
    let fd = openat(path, flags, 0o644);
    assert!(fd >= 0, "open {path}: {fd}");
    fd
}

fn close(fd: i64) {
    sys!(3, fd);
}

fn write_all(fd: i64, b: &[u8]) {
    assert_eq!(sys!(1, fd, b.as_ptr(), b.len() as i64), b.len() as i64);
}

fn make(path: &str, data: &[u8]) {
    sys!(87, c(path).as_ptr());
    let fd = open(path, O_CREAT | O_WRONLY | O_TRUNC);
    write_all(fd, data);
    close(fd);
}

fn content(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}

fn linkat(old: &str, new: &str, flags: i64) -> i64 {
    let (old, new) = (c(old), c(new));
    sys!(265, AT_FDCWD, old.as_ptr(), AT_FDCWD, new.as_ptr(), flags)
}

#[derive(Clone, Copy, Debug, Default)]
struct St {
    ino: u64,
    nlink: u64,
    mode: u32,
    size: u64,
    blocks: u64,
    a: (i64, i64),
    m: (i64, i64),
    c: (i64, i64),
}

fn parse(s: [u64; 18]) -> St {
    let t = |i: usize| (s[i] as i64, s[i + 1] as i64);
    St {
        ino: s[1],
        nlink: s[2],
        mode: s[3] as u32,
        size: s[6],
        blocks: s[8],
        a: t(9),
        m: t(11),
        c: t(13),
    }
}

fn fstatat(path: &str, flags: i64) -> Result<St, i64> {
    let mut s = [0u64; 18];
    match sys!(262, AT_FDCWD, c(path).as_ptr(), s.as_mut_ptr(), flags) {
        0 => Ok(parse(s)),
        e => Err(e),
    }
}

fn stat(path: &str) -> St {
    fstatat(path, 0).unwrap_or_else(|e| panic!("stat {path}: {e}"))
}

fn lstat(path: &str) -> St {
    fstatat(path, AT_SYMLINK_NOFOLLOW).unwrap_or_else(|e| panic!("lstat {path}: {e}"))
}

fn fstat(fd: i64) -> St {
    let mut s = [0u64; 18];
    assert_eq!(sys!(5, fd, s.as_mut_ptr()), 0);
    parse(s)
}

fn tick() {
    std::thread::sleep(std::time::Duration::from_millis(30));
}

fn tmpfile(dir: &str) {
    let name = format!("{dir}/fsem-named");
    let proc_fd = |fd: i64| format!("/proc/self/fd/{fd}");
    sys!(87, c(&name).as_ptr());
    let fd = openat(dir, O_TMPFILE | O_RDWR, 0o666);
    check!(fd, 0..);
    if fd < 0 {
        return;
    }
    let s = fstat(fd);
    check!((s.nlink, s.size, s.mode), (0, 0, 0o100644));
    write_all(fd, b"unnamed");
    check!(fstat(fd).size, 7);
    check!(linkat(&proc_fd(fd), &name, AT_SYMLINK_FOLLOW), 0);
    let n = stat(&name);
    check!((n.nlink, n.ino == s.ino), (1, true));
    check!(content(&name), ref d if d == b"unnamed");
    check!(linkat(&proc_fd(fd), &name, AT_SYMLINK_FOLLOW), EEXIST);
    // it is an ordinary file now: a second name, and none after the last one goes
    let second = format!("{dir}/fsem-second");
    sys!(87, c(&second).as_ptr());
    check!(linkat(&proc_fd(fd), &second, AT_SYMLINK_FOLLOW), 0);
    check!(fstat(fd).nlink, 2);
    sys!(87, c(&second).as_ptr());
    sys!(87, c(&name).as_ptr());
    check!(linkat(&proc_fd(fd), &name, AT_SYMLINK_FOLLOW), ENOENT);
    close(fd);

    // O_EXCL: never to be named
    let fd = openat(dir, O_TMPFILE | O_WRONLY | O_EXCL, 0o600);
    check!(fd, 0..);
    check!(linkat(&proc_fd(fd), &name, AT_SYMLINK_FOLLOW), ENOENT);
    close(fd);
    // by AT_EMPTY_PATH (older kernels want CAP_DAC_READ_SEARCH for it: ENOENT)
    let fd = openat(dir, O_TMPFILE | O_WRONLY, 0o600);
    let r = sys!(265, fd, c("").as_ptr(), AT_FDCWD, c(&name).as_ptr(), AT_EMPTY_PATH);
    check!(r, 0 | ENOENT);
    if r == 0 {
        check!(stat(&name).nlink, 1);
    }
    close(fd);
    sys!(87, c(&name).as_ptr());

    check!(openat(dir, O_TMPFILE | O_RDONLY, 0o600), EINVAL);
    check!(openat(dir, O_TMPFILE | O_RDWR | O_CREAT, 0o600), EINVAL);
    check!(openat("/tmp/fsem-none", O_TMPFILE | O_RDWR, 0o600), ENOENT);
    make("/tmp/fsem-file", b"x");
    check!(openat("/tmp/fsem-file", O_TMPFILE | O_RDWR, 0o600), ENOTDIR);
}

/// Two pages, the second without access.
fn holed() -> *mut u8 {
    let p = sys!(9, 0i64, 8192i64, 3i64, 0x22i64, -1i64, 0i64);
    assert!(p > 0, "mmap {p}");
    assert_eq!(sys!(10, p + 4096, 4096i64, 0i64), 0);
    p as *mut u8
}

#[repr(C)]
struct Iov {
    base: *const u8,
    len: u64,
}

fn iov(base: *const u8, len: u64) -> Iov {
    Iov { base, len }
}

/// IOCB_CMD_PREADV (7) or PWRITEV (8) of one vector: the event's result.
fn aio(fd: i64, opcode: u16, v: &Iov) -> i64 {
    let mut ctx = 0u64;
    assert_eq!(sys!(206, 8i64, &mut ctx as *mut u64), 0);
    let mut cb = [0u64; 8];
    cb[2] = opcode as u64 | ((fd as u64) << 32);
    cb[3] = v as *const Iov as u64;
    cb[4] = 1;
    let cbs = [cb.as_ptr()];
    let mut ev = [0u64; 4];
    let r = sys!(209, ctx, 1i64, cbs.as_ptr());
    let r = if r == 1 {
        assert_eq!(sys!(208, ctx, 1i64, 1i64, ev.as_mut_ptr(), 0i64), 1);
        ev[2] as i64
    } else {
        r
    };
    sys!(207, ctx);
    r
}

fn bad_memory() {
    make("/tmp/fsem-read", &[b'h'; 16384]);
    let fd = open("/tmp/fsem-read", O_RDWR);
    let p = holed();
    // one byte of the buffer is there
    let last = unsafe { p.add(4095) };
    check!(sys!(0, fd, last, 4096i64), 1);
    check!(sys!(17, fd, last, 10i64, 0i64), 1);
    check!(sys!(19, fd, &iov(last, 4096), 1i64), 1);
    check!(sys!(295, fd, &iov(last, 10), 1i64, 0i64), 1);
    check!(sys!(8, fd, 0i64, 1i64), 2); // the position moved by what arrived
    // several buffers: up to the hole, in the middle of one
    let v = [iov(p, 4096), iov(p, 8192)];
    check!(sys!(295, fd, v.as_ptr(), 2i64, 0i64), 8192);
    check!(sys!(19, fd, &iov(unsafe { p.add(4096) }, 1), 1i64), EFAULT);
    // and as a source: a short write, or nothing at all (ext4 may copy by pages)
    let out = open("/tmp/fsem-out", O_CREAT | O_TRUNC | O_WRONLY);
    check!(sys!(296, out, v.as_ptr(), 2i64, 0i64), 8192);
    check!(fstat(out).size, 8192);
    check!(sys!(18, out, last, 10i64, 0i64), 1 | EFAULT);
    check!(sys!(1, out, unsafe { p.add(4096) }, 10i64), EFAULT);
    // an address no program has refuses the whole vector
    let wild = [iov(p, 1), iov(0xffff_ffff_0000_0000u64 as *const u8, 1)];
    check!(sys!(19, fd, wild.as_ptr(), 2i64), EFAULT);
    check!(sys!(20, out, wild.as_ptr(), 2i64), EFAULT);
    // native AIO
    check!(aio(fd, 7, &iov(p, 8192)), 4096);
    check!(aio(out, 8, &iov(p, 8192)), 4096);
    check!(aio(fd, 7, &iov(unsafe { p.add(4096) }, 4096)), EFAULT);
    check!(aio(fd, 7, &iov(0xffff_ffff_0000_0000u64 as *const u8, 1)), EFAULT);
    close(fd);
    close(out);

    // an endless device gives all of a large request at once
    let zero = open("/dev/zero", O_RDONLY);
    let mut big = vec![1u8; 40 << 20];
    check!(sys!(0, zero, big.as_mut_ptr(), big.len() as i64), 41943040);
    check!(big[big.len() - 1], 0);
    close(zero);
}

fn getdents() {
    std::fs::create_dir_all("/tmp/fsem-dir/sub").unwrap();
    make("/tmp/fsem-dir/a", b"x");
    let p = holed();
    let fd = open("/tmp/fsem-dir", O_DIRECTORY);
    let rewind = || sys!(8, fd, 0i64, 0i64);
    let end = |n: usize| unsafe { p.add(4096 - n) };
    check!(sys!(217, fd, end(1), 4096i64), EFAULT);
    check!(sys!(217, fd, end(1), 10i64), EINVAL);
    check!(rewind(), 0);
    check!(sys!(217, fd, end(30), 4096i64), 1..=30);
    // the rest follows: nothing was skipped
    let mut b = [0u8; 4096];
    let n = sys!(217, fd, b.as_mut_ptr(), 4096i64);
    check!(n, 1..);
    check!(rewind(), 0);
    // "." is the directory that stat shows
    let n = sys!(217, fd, b.as_mut_ptr(), 4096i64) as usize;
    let (mut at, mut seen) = (0, 0);
    while at < n {
        let ino = u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let len = u16::from_le_bytes(b[at + 16..at + 18].try_into().unwrap()) as usize;
        let name = b[at + 19..at + len].split(|&c| c == 0).next().unwrap();
        match name {
            b"." => check!(ino == fstat(fd).ino, true),
            _ => {}
        }
        seen += 1;
        at += len;
    }
    check!(seen, 4);
    close(fd);
}

/// atime moved, mtime moved, ctime moved.
fn moved(before: St, after: St) -> (bool, bool, bool) {
    (after.a > before.a, after.m > before.m, after.c > before.c)
}

fn times(dir: &str) {
    let f = format!("{dir}/fsem-times");
    make(&f, b"0123456789");
    let s = stat(&f);
    check!(s.a <= s.m, true);
    let fd = open(&f, O_RDWR);
    let mut b = [0u8; 4];
    tick();
    let s = stat(&f);
    check!(sys!(0, fd, b.as_mut_ptr(), 4i64), 4);
    let s2 = stat(&f);
    check!(moved(s, s2), (true, false, false));
    tick();
    check!(sys!(0, fd, b.as_mut_ptr(), 4i64), 4);
    check!(moved(s2, stat(&f)), (false, false, false)); // relatime
    write_all(fd, b"x");
    let s3 = stat(&f);
    check!(moved(s2, s3), (false, true, true));
    tick();
    check!(sys!(91, fd, 0o600i64), 0);
    let s4 = stat(&f);
    check!(moved(s3, s4), (false, false, true));
    tick();
    let to = format!("{dir}/fsem-times2");
    check!(sys!(82, c(&f).as_ptr(), c(&to).as_ptr()), 0);
    let s5 = stat(&to);
    check!(moved(s4, s5), (false, false, true));
    // the size stays, the times move
    tick();
    check!(sys!(77, fd, s5.size as i64), 0);
    let s6 = stat(&to);
    check!(moved(s5, s6), (false, true, true));
    tick();
    check!(sys!(285, fd, 1i64, 0i64, 4i64), 0); // FALLOC_FL_KEEP_SIZE
    let s7 = stat(&to);
    if dir == "/tmp" {
        check!(moved(s6, s7), (false, true, true)); // ext4; tmpfs kernels differ
    }
    tick();
    let other = open(&to, O_WRONLY | O_TRUNC);
    check!(stat(&to).m > s7.m, true);
    close(other);
    close(fd);
    // both omitted: not even the name is looked at
    let omit = [[0i64, 0x3ffffffe]; 2];
    let none = c("/tmp/fsem-none");
    check!(sys!(280, AT_FDCWD, none.as_ptr(), omit.as_ptr(), 0i64), 0);

    // listing a directory and reading a link
    let d = format!("{dir}/fsem-listed");
    std::fs::create_dir_all(&d).unwrap();
    make(&format!("{d}/x"), b"");
    let l = format!("{dir}/fsem-link");
    sys!(87, c(&l).as_ptr());
    check!(sys!(88, c("x").as_ptr(), c(&l).as_ptr()), 0);
    tick();
    let (s, sl) = (stat(&d), lstat(&l));
    assert!(std::fs::read_dir(&d).unwrap().count() == 1);
    std::fs::read_link(&l).unwrap();
    check!(moved(s, stat(&d)), (true, false, false));
    check!(moved(sl, lstat(&l)), (true, false, false));
}

fn capability(bits: u32, drop: bool) {
    let mut hdr = [0x20080522u32, 0];
    let mut data = [0u32; 6];
    assert_eq!(sys!(125, hdr.as_mut_ptr(), data.as_mut_ptr()), 0);
    data[0] = if drop {
        data[0] & !bits
    } else {
        data[0] | (data[1] & bits)
    };
    assert_eq!(sys!(126, hdr.as_mut_ptr(), data.as_mut_ptr()), 0);
}

fn setid() {
    let f = "/tmp/fsem-setid";
    make(f, b"0123456789");
    let chmod = |m: i64| sys!(90, c(f).as_ptr(), m);
    let perm = || stat(f).mode & 0o7777;
    let write = || {
        let fd = open(f, O_WRONLY);
        write_all(fd, b"y");
        close(fd);
    };
    // with CAP_FSETID the bits stay
    chmod(0o6775);
    write();
    check!(perm(), 0o6775);
    capability(FSETID, true);
    write();
    check!(perm(), 0o775);
    chmod(0o4755);
    check!(sys!(76, c(f).as_ptr(), 1i64), 0); // truncate
    check!(perm(), 0o755);
    chmod(0o4755);
    let fd = open(f, O_WRONLY);
    check!(sys!(77, fd, 5i64), 0);
    check!(perm(), 0o755);
    chmod(0o4755);
    check!(sys!(285, fd, 0i64, 0i64, 20i64), 0);
    check!(perm(), 0o755);
    close(fd);
    chmod(0o4755);
    close(open(f, O_WRONLY | O_TRUNC));
    check!(perm(), 0o755);
    capability(FSETID, false);
    // chown takes them from anyone
    chmod(0o6755);
    check!(sys!(92, c(f).as_ptr(), 1000i64, 1000i64), 0);
    check!(perm(), 0o755);
    check!(sys!(92, c(f).as_ptr(), 0i64, 0i64), 0);

    // file capabilities go with any change of the content, or of the owner
    let name = c("security.capability");
    let mut cap = [0u8; 20];
    cap[3] = 2; // VFS_CAP_REVISION_2
    cap[5] = 4; // CAP_NET_BIND_SERVICE permitted
    let set = || sys!(188, c(f).as_ptr(), name.as_ptr(), cap.as_ptr(), 20i64, 0i64);
    let get = || sys!(191, c(f).as_ptr(), name.as_ptr(), 0i64, 0i64);
    check!(set(), 0);
    check!(get(), 20);
    write();
    check!(get(), ENODATA);
    check!(set(), 0);
    check!(sys!(92, c(f).as_ptr(), 0i64, 0i64), 0);
    check!(get(), ENODATA);
}

/// stx_mask and stx_mnt_id.
fn statx(path: &str) -> (u32, u64) {
    let mut s = [0u64; 32];
    let p = c(path);
    assert_eq!(sys!(332, AT_FDCWD, p.as_ptr(), 0i64, 0x1fffi64, s.as_mut_ptr()), 0);
    (s[0] as u32, s[18])
}

fn stats() {
    make("/tmp/fsem-one", b"x");
    let s = stat("/tmp/fsem-one");
    check!(s.blocks, 8);
    let fd = open("/tmp/fsem-one", O_RDONLY);
    check!(fstat(fd).blocks, 8);
    // overlayfs says 1 for a merged directory, a plain one counts its subdirectories
    let _ = std::fs::remove_dir_all("/tmp/fsem-nl");
    std::fs::create_dir_all("/tmp/fsem-nl/a").unwrap();
    std::fs::create_dir_all("/tmp/fsem-nl/b").unwrap();
    check!(stat("/tmp/fsem-nl").nlink, 1 | 4);
    let (mask, id) = statx("/tmp/fsem-one");
    check!(mask & 0x17ff, 0x17ff);
    check!(statx("/tmp/fsem-nl").1 == id, true);
    check!(statx("/proc/version").1 == id, false);
    check!(lstat("/proc/self").mode & 0o170000, 0o120000);
    check!(stat("/proc/self").mode & 0o170000, 0o040000);
    let magic = format!("/proc/self/fd/{fd}");
    check!(lstat(&magic).mode & 0o170000, 0o120000);
    check!(stat(&magic).ino == s.ino, true);
    let name = c("user.fsem");
    check!(sys!(191, c(&magic).as_ptr(), name.as_ptr(), 0i64, 0i64), ENODATA);
    close(fd);
    let proc = open("/proc/meminfo", O_RDONLY);
    check!(sys!(8, proc, 0i64, 2i64), EINVAL);
    close(proc);
    let dir = open("/proc/self", O_DIRECTORY);
    check!(sys!(8, dir, 0i64, 2i64), 0..);
    close(dir);
}

/// Files that are replaced by rename are always there, and whole.
fn replaced() {
    std::fs::write("/tmp/fsem-r", "000").unwrap();
    let bad = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for t in 0..2 {
            s.spawn(move || {
                for i in 0..40usize {
                    let new = format!("/tmp/fsem-r{t}");
                    // below and above the size that is kept in the database
                    let text = format!("{i:03}").repeat([1, 1000, 7000][i % 3]);
                    std::fs::write(&new, text).unwrap();
                    std::fs::rename(&new, "/tmp/fsem-r").unwrap();
                }
            });
        }
        for _ in 0..3 {
            s.spawn(|| {
                for _ in 0..80 {
                    let whole = std::fs::read("/tmp/fsem-r")
                        .is_ok_and(|b| !b.is_empty() && b.chunks(3).all(|c| c == &b[..3]));
                    bad.fetch_add(!whole as usize, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    check!(bad.into_inner(), 0);
    std::fs::remove_file("/tmp/fsem-r").unwrap();
}

fn paths() {
    make("/tmp/fsem-p", b"x");
    check!(linkat("/tmp/fsem-p", "/tmp/fsem-new/", 0), ENOENT);
    let sym = c("/tmp/fsem-new/");
    check!(sys!(88, c("x").as_ptr(), sym.as_ptr()), ENOENT);
    check!(linkat("/tmp/fsem-p", "/sys/fsem-new", 0), EROFS | EXDEV);
    check!(sys!(82, c("/tmp/fsem-p").as_ptr(), c("/sys/fsem-new").as_ptr()), EROFS | EXDEV);
    check!(openat("/sys/fsem-new", O_CREAT | O_WRONLY, 0o600), EROFS | -13);
    // reopening an unlinked file whose name is taken again
    let ro = open("/tmp/fsem-gone", O_CREAT | O_RDONLY);
    sys!(87, c("/tmp/fsem-gone").as_ptr());
    make("/tmp/fsem-gone", b"bbb");
    let rw = open(&format!("/proc/self/fd/{ro}"), O_RDWR);
    check!(sys!(18, rw, b"ccc".as_ptr(), 3i64, 0i64), 3);
    let mut b = [0u8; 8];
    check!(sys!(17, ro, b.as_mut_ptr(), 8i64, 0i64), 3);
    check!(content("/tmp/fsem-gone"), ref d if d == b"bbb");
    close(rw);
    close(ro);
    // O_TRUNC needs no write access mode
    make("/tmp/fsem-trunc", b"123456");
    let fd = open("/tmp/fsem-trunc", O_RDONLY | O_TRUNC);
    check!(fstat(fd).size, 0);
    check!(sys!(1, fd, b"x".as_ptr(), 1i64), EBADF);
    close(fd);
    let link = c("/tmp/fsem-dirlink");
    sys!(87, link.as_ptr());
    check!(sys!(88, c("/tmp").as_ptr(), link.as_ptr()), 0);
    check!(openat("/tmp/fsem-dirlink", O_DIRECTORY | O_NOFOLLOW, 0), ENOTDIR);
    check!(openat("/tmp", O_CREAT | O_TRUNC, 0o600), -21);

    // flock on a pipe: its two ends are two openers of one file
    let mut p = [0i32; 2];
    assert_eq!(sys!(22, p.as_mut_ptr()), 0);
    check!(sys!(73, p[0] as i64, 2i64 | 4), 0);
    check!(sys!(73, p[1] as i64, 2i64 | 4), EAGAIN);
    check!(sys!(73, p[0] as i64, 8i64), 0);
    check!(sys!(73, p[1] as i64, 2i64 | 4), 0);
    check!(sys!(93, p[0] as i64, 0i64, 0i64), 0); // fchown of a pipe
    check!(sys!(93, p[0] as i64, -1i64, -1i64), 0);
    // by name, as `chown nobody /dev/stdout` does, and a device
    for name in [format!("/proc/self/fd/{}\0", p[1]), "/dev/null\0".into()] {
        let name = name.as_ptr();
        check!(sys!(92, name, 0i64, 0i64), 0);
        check!(sys!(260, -100i64, name, 0i64, 0i64, 0i64), 0);
        check!(sys!(90, name, 0o666i64), 0);
        check!(sys!(268, -100i64, name, 0o666i64), 0);
    }
    let path = open("/tmp/fsem-p", O_PATH);
    check!(sys!(73, path, 1i64 | 4), EBADF);
    close(path);
    check!(openat("/tmp/fsem-p", O_CREAT | O_EXCL | O_WRONLY, 0o600), EEXIST);

    // a signalfd is open for both, and is no file to allocate in
    let mask = 0u64;
    let sfd = sys!(289, -1i64, &mask as *const u64, 8i64, 0i64);
    check!(sys!(72, sfd, 3i64) & 3, 2);
    check!(sys!(285, sfd, 0i64, 0i64, 10i64), ENODEV);
    close(sfd);
    let fd = open("/tmp/fsem-p", O_RDWR);
    check!(sys!(77, fd, 1i64 << 62), EFBIG);
    close(fd);
    let fd = open("/tmp", O_RDONLY);
    check!(sys!(77, fd, 0i64), EINVAL);
    close(fd);
}

/// renameat2: what is said before permissions, and both walks before a missing name.
fn renames() {
    let dir = "/tmp/fsem-mv";
    let (sub, f) = (format!("{dir}/sub"), format!("{dir}/sub/f"));
    check!(sys!(83, c(dir).as_ptr(), 0o755i64), 0);
    check!(sys!(83, c(&sub).as_ptr(), 0o755i64), 0);
    make(&f, b"x");
    let rename = |a: &str, b: &str, fl: i64| {
        sys!(316, AT_FDCWD, c(a).as_ptr(), AT_FDCWD, c(b).as_ptr(), fl)
    };
    let chmod = |m: i64| sys!(90, c(dir).as_ptr(), m);
    let dac = 1 << 1 | 1 << 2; // CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH
    chmod(0o555);
    capability(dac, true);
    check!(rename(&f, &sub, 2), EINVAL);
    check!(rename(&sub, &f, 2), EINVAL);
    check!(rename(&sub, &f, 0), EINVAL);
    check!(rename(&sub, &f, 1), EEXIST);
    check!(rename(&f, &sub, 0), ENOTEMPTY);
    chmod(0);
    check!(rename("/tmp/fsem-nothing", &format!("{dir}/x"), 0), EACCES);
    capability(dac, false);
    chmod(0o755);
}

fn leases() {
    let get = |fd: i64| sys!(72, fd, 1025i64);
    let set = |fd: i64, kind: i64| sys!(72, fd, 1024i64, kind);
    // on /tmp overlayfs may refuse a write lease: tmpfs only
    let dir = if fstatat("/dev/shm", 0).is_ok() { "/dev/shm" } else { "/tmp" };
    let f = format!("{dir}/fsem-lease");
    make(&f, b"x");
    let a = open(&f, O_RDONLY);
    check!(get(a), 2); // F_UNLCK
    check!(set(a, 2), EAGAIN); // nothing to give up
    check!(set(a, 7), EINVAL);
    check!(set(a, 0), 0);
    check!(get(a), 0);
    check!(set(a, 2), 0);
    check!(get(a), 2);
    check!(set(a, 1), 0);
    check!(get(a), 1);
    check!(set(a, 0), 0); // downgrade
    check!(set(a, 2), 0);
    let b = open(&f, O_RDONLY);
    check!(set(a, 1), EAGAIN);
    check!(set(a, 0), 0);
    check!(set(a, 2), 0);
    close(b);
    let w = open(&f, O_RDWR);
    check!(set(a, 0), EAGAIN);
    check!(set(w, 0), EAGAIN);
    close(w);
    close(a);
    let dirfd = open("/tmp", O_RDONLY);
    check!(set(dirfd, 0), EINVAL);
    close(dirfd);
}

fn main() {
    sys!(95, 0o022i64);
    tmpfile("/tmp");
    if fstatat("/dev/shm", 0).is_ok() {
        tmpfile("/dev/shm");
        times("/dev/shm");
    }
    bad_memory();
    getdents();
    times("/tmp");
    setid();
    stats();
    paths();
    replaced();
    renames();
    leases();
    let n = FAILED.load(Ordering::Relaxed);
    if n > 0 {
        println!("fsem: {n} differences");
        std::process::exit(1);
    }
    println!("fsem OK");
}
