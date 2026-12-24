// inotify fixture (C3): create/modify/close_write/delete/rename (cookies) with names in
// a watched dir, IN_ISDIR, a forked child's change seen by the parent's watch,
// IN_ONESHOT, rm_watch -> IN_IGNORED, EAGAIN, EINVAL for a short buffer, FIONREAD,
// epoll readiness, a blocking read woken by a child, and a watched file's
// ATTRIB/MODIFY/DELETE_SELF + IGNORED, the watch in fdinfo, and an overflow as the last
// event of a queue. fcntl F_NOTIFY: a signal for a change in a directory, once or with
// DN_MULTISHOT each time. Prints "inotify OK".
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};

#[repr(C)]
struct EpollEvent {
    events: u32,
    data: u64,
}

unsafe extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const i8, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut EpollEvent) -> i32;
    fn epoll_wait(ep: i32, evs: *mut EpollEvent, max: i32, timeout: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn usleep(us: u32) -> i32;
    fn _exit(c: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn utimensat(dir: i32, path: *const i8, times: *const [i64; 2], flags: i32) -> i32;
    fn truncate(path: *const i8, len: i64) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
}

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

/// Of the last F_NOTIFY signal: how many came, si_code, si_fd.
static TOLD: AtomicU32 = AtomicU32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static FD: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_notify(_: i32, info: *const i32, _: *const u8) {
    // SAFETY: a siginfo: si_code at byte 8, si_fd at byte 24.
    unsafe {
        CODE.store(*info.add(2), SeqCst);
        FD.store(*info.add(6), SeqCst);
    }
    TOLD.fetch_add(1, SeqCst);
}

fn dnotify() {
    const F_SETSIG: i32 = 10;
    const F_NOTIFY: i32 = 1026;
    const DN_CREATE: u32 = 4;
    const DN_DELETE: u32 = 8;
    const DN_MULTISHOT: u32 = 0x8000_0000;
    let sig = 40;
    fs::create_dir_all("/tmp/dn").unwrap();
    let dir = fs::File::open("/tmp/dn").unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&dir);
    let a = SigAction {
        handler: on_notify as *const () as usize,
        mask: [0; 16],
        flags: 4 | 0x1000_0000, // SA_SIGINFO | SA_RESTART
        restorer: 0,
    };
    let told = |n: u32| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while TOLD.load(SeqCst) < n && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // and no more than that
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(TOLD.load(SeqCst), n);
    };
    // SAFETY: plain calls with live structures.
    unsafe {
        assert_eq!(sigaction(sig, &a, std::ptr::null_mut()), 0);
        let file = fs::File::create("/tmp/dn/file").unwrap();
        let ffd = std::os::fd::AsRawFd::as_raw_fd(&file);
        assert_eq!((fcntl(ffd, F_NOTIFY, DN_CREATE), errno()), (-1, 20)); // ENOTDIR
        assert_eq!(fcntl(fd, F_SETSIG, sig), 0);
        assert_eq!(fcntl(fd, F_NOTIFY, DN_CREATE | DN_MULTISHOT), 0);
        fs::write("/tmp/dn/a", "").unwrap();
        told(1);
        assert_eq!((CODE.load(SeqCst), FD.load(SeqCst)), (3, fd)); // POLL_MSG
        fs::write("/tmp/dn/b", "").unwrap();
        told(2);
        // no events: taken back
        assert_eq!(fcntl(fd, F_NOTIFY, 0), 0);
        fs::write("/tmp/dn/c", "").unwrap();
        told(2);
        // without DN_MULTISHOT once
        assert_eq!(fcntl(fd, F_NOTIFY, DN_DELETE), 0);
        fs::remove_file("/tmp/dn/a").unwrap();
        told(3);
        fs::remove_file("/tmp/dn/b").unwrap();
        told(3);
    }
}

const UTIME_OMIT: i64 = (1 << 30) - 2;

const IN_MODIFY: u32 = 0x2;
const IN_ATTRIB: u32 = 0x4;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_IGNORED: u32 = 0x8000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
const IN_NONBLOCK: i32 = 0o4000;
const IN_CLOEXEC: i32 = 0o2000000;
const FIONREAD: u64 = 0x541b;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;

type Ev = (i32, u32, u32, String); // wd, mask, cookie, name

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn watch(fd: i32, path: &str, mask: u32) -> i32 {
    let c = CString::new(path).unwrap();
    // SAFETY: valid NUL-terminated path.
    unsafe { inotify_add_watch(fd, c.as_ptr(), mask) }
}

/// Reads everything queued (nonblocking fd) and splits it into events.
fn drain(fd: i32) -> Vec<Ev> {
    let mut buf = vec![0u8; 8192];
    // SAFETY: buf is valid for 8192 bytes.
    let n = unsafe { read(fd, buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        assert_eq!(errno(), EAGAIN, "read errno");
        return vec![];
    }
    parse(&buf[..n as usize])
}

fn parse(buf: &[u8]) -> Vec<Ev> {
    let mut out = vec![];
    let mut i = 0;
    while i < buf.len() {
        let u = |o: usize| u32::from_le_bytes(buf[i + o..i + o + 4].try_into().unwrap());
        let len = u(12) as usize;
        assert_eq!(len % 4, 0, "name padding");
        let raw = &buf[i + 16..i + 16 + len];
        let name = raw.split(|&b| b == 0).next().unwrap();
        out.push((u(0) as i32, u(4), u(8), String::from_utf8(name.to_vec()).unwrap()));
        i += 16 + len;
    }
    assert_eq!(i, buf.len());
    out
}

fn ev(wd: i32, mask: u32, name: &str) -> Ev {
    (wd, mask, 0, name.to_string())
}

/// Compares ignoring cookies.
fn expect(got: Vec<Ev>, want: Vec<Ev>) {
    let g: Vec<_> = got.iter().map(|e| (e.0, e.1, e.3.clone())).collect();
    let w: Vec<_> = want.iter().map(|e| (e.0, e.1, e.3.clone())).collect();
    assert_eq!(g, w, "events");
}

fn fork_run(f: impl FnOnce()) {
    // SAFETY: the child only runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        f();
        // SAFETY: plain exit of the child.
        unsafe { _exit(0) }
    }
    let mut st = 0;
    // SAFETY: valid status pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 0);
}

/// IN_ACCESS, the events of an object about itself, their order around a removal,
/// IN_EXCL_UNLINK, utimensat, truncate, link and execve.
fn more() {
    use std::io::Read;
    const ACCESS: u32 = 0x1;
    const OPEN: u32 = 0x20;
    const NOWRITE: u32 = 0x10;
    const MOVE_SELF: u32 = 0x800;
    const EXCL_UNLINK: u32 = 0x0400_0000;
    const MASK_CREATE: u32 = 0x1000_0000;
    const MASK_ADD: u32 = 0x2000_0000;
    fs::create_dir("/tmp/more").unwrap();
    fs::write("/tmp/more/f", "data").unwrap();
    // SAFETY: plain call.
    let fd = unsafe { inotify_init1(IN_NONBLOCK) };
    assert_eq!((watch(fd, "/tmp/more", MASK_ADD | MASK_CREATE | ACCESS), errno()), (-1, EINVAL));
    let d = watch(fd, "/tmp/more", 0xfff);
    let f = watch(fd, "/tmp/more/f", 0xfff);

    let mut b = String::new();
    let mut file = fs::File::open("/tmp/more/f").unwrap();
    assert_eq!(file.read(&mut []).unwrap(), 0); // nothing read, no event
    file.read_to_string(&mut b).unwrap();
    drop(file);
    let both = |mask| [ev(d, mask, "f"), ev(f, mask, "")];
    expect(drain(fd), [both(OPEN), both(ACCESS), both(NOWRITE)].concat());

    let _ = fs::read_dir("/tmp/more").unwrap().count();
    let got = drain(fd);
    assert!(got.contains(&ev(d, ACCESS | IN_ISDIR, "")), "{got:?}");

    let c = CString::new("/tmp/more/f").unwrap();
    for (times, mask) in [
        ([[1i64, 0], [0, UTIME_OMIT]], ACCESS),
        ([[0, UTIME_OMIT], [2, 0]], IN_MODIFY),
        ([[3, 0], [4, 0]], IN_ATTRIB),
    ] {
        // SAFETY: a path and two timespecs.
        assert_eq!(unsafe { utimensat(-100, c.as_ptr(), times.as_ptr(), 0) }, 0);
        expect(drain(fd), both(mask).to_vec());
    }
    let m = fs::metadata("/tmp/more/f").unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!((m.atime(), m.mtime()), (3, 4));
    // SAFETY: a path.
    assert_eq!(unsafe { truncate(c.as_ptr(), 1) }, 0);
    expect(drain(fd), both(IN_MODIFY).to_vec());
    fs::hard_link("/tmp/more/f", "/tmp/more/g").unwrap();
    expect(drain(fd), vec![ev(f, IN_ATTRIB, ""), ev(d, IN_CREATE, "g")]);
    fs::remove_file("/tmp/more/g").unwrap();
    expect(drain(fd), vec![ev(f, IN_ATTRIB, ""), ev(d, IN_DELETE, "g")]);
    // the last name: the link count, the file itself, then its name in the parent
    fs::remove_file("/tmp/more/f").unwrap();
    expect(
        drain(fd),
        vec![
            ev(f, IN_ATTRIB, ""),
            ev(f, IN_DELETE_SELF, ""),
            ev(f, IN_IGNORED, ""),
            ev(d, IN_DELETE, "f"),
        ],
    );
    // a directory says goodbye before its parent hears of it; no IN_ISDIR about itself
    fs::create_dir("/tmp/more/sub").unwrap();
    drain(fd);
    let s = watch(fd, "/tmp/more/sub", IN_DELETE_SELF | MOVE_SELF);
    fs::rename("/tmp/more/sub", "/tmp/more/sub2").unwrap();
    let got = drain(fd);
    assert_eq!(got.last(), Some(&ev(s, MOVE_SELF, "")), "{got:?}");
    fs::remove_dir("/tmp/more/sub2").unwrap();
    expect(
        drain(fd),
        vec![
            ev(s, IN_DELETE_SELF, ""),
            ev(s, IN_IGNORED, ""),
            ev(d, IN_DELETE | IN_ISDIR, "sub2"),
        ],
    );
    // IN_EXCL_UNLINK: nothing about a name that is gone
    assert_eq!(watch(fd, "/tmp/more", IN_MODIFY | EXCL_UNLINK), d);
    let mut open = fs::File::create("/tmp/more/u").unwrap();
    fs::remove_file("/tmp/more/u").unwrap();
    open.write_all(b"x").unwrap();
    expect(drain(fd), vec![]);

    drop(open);
    // unlinked but open: the watched file goes with the last descriptor
    fs::write("/tmp/more/held", "x").unwrap();
    drain(fd);
    let h = watch(fd, "/tmp/more/held", 0xfff);
    let held = fs::File::open("/tmp/more/held").unwrap();
    fs::remove_file("/tmp/more/held").unwrap();
    assert_eq!(watch(fd, "/tmp/more", 0xfff), d);
    let got = drain(fd);
    assert!(!got.contains(&ev(h, IN_DELETE_SELF, "")), "{got:?}");
    drop(held);
    expect(
        drain(fd),
        vec![
            ev(d, NOWRITE, "held"),
            ev(h, NOWRITE, ""),
            ev(h, IN_DELETE_SELF, ""),
            ev(h, IN_IGNORED, ""),
        ],
    );
    assert_eq!(watch(fd, "/tmp/more", IN_MODIFY), d);

    // execve opens, reads and closes the program
    fs::copy("/proc/self/exe", "/tmp/more/prog").unwrap();
    drain(fd);
    let p = watch(fd, "/tmp/more/prog", OPEN | ACCESS | NOWRITE);
    fork_run(|| {
        let e = std::os::unix::process::CommandExt::exec(
            std::process::Command::new("/tmp/more/prog").arg("exit"),
        );
        panic!("exec: {e}");
    });
    let got = drain(fd);
    assert_eq!(got[..2], [ev(p, OPEN, ""), ev(p, ACCESS, "")], "{got:?}");
    assert!(got.contains(&ev(p, NOWRITE, "")), "{got:?}");
}

/// An unlinked file (here: replaced by a rename) stays for a child that holds it after the
/// parent closed it. (Not in fileops: run_fixtures cannot fork.)
fn held_by_child() {
    use std::io::{Read, Seek};
    use std::os::unix::fs::PermissionsExt;
    fs::write("/tmp/old", "old").unwrap();
    fs::write("/tmp/new", "new").unwrap();
    let mut old = fs::File::open("/tmp/old").unwrap();
    fs::rename("/tmp/new", "/tmp/old").unwrap();
    // SAFETY: the child sleeps, reads, checks and exits.
    let pid = unsafe { fork() };
    if pid == 0 {
        // SAFETY: waits for the parent to close its descriptor.
        unsafe { usleep(200_000) };
        let mut s = String::new();
        old.rewind().unwrap();
        old.read_to_string(&mut s).unwrap();
        let chmod = old.set_permissions(fs::Permissions::from_mode(0o600));
        // SAFETY: ends the child.
        unsafe { _exit((s != "old" || chmod.is_err()) as i32) };
    }
    drop(old);
    let mut st = 0;
    // SAFETY: plain call.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    assert_eq!(st, 0);
}

/// The watch is shown in fdinfo, and a queue that overflows ends in IN_Q_OVERFLOW.
fn overflow_and_fdinfo() {
    use std::io::{Read, Seek};
    const IN_ALL: u32 = 0xfff;
    const IN_EXCL_UNLINK: u32 = 0x0400_0000;
    const IN_Q_OVERFLOW: u32 = 0x4000;
    fs::write("/tmp/loud", "x").unwrap();
    // SAFETY: plain syscall.
    let fd = unsafe { inotify_init1(IN_NONBLOCK) };
    let wd = watch(fd, "/tmp/loud", IN_ALL | IN_EXCL_UNLINK);
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
    let line = info.lines().find(|l| l.starts_with("inotify ")).unwrap();
    assert!(line.starts_with(&format!("inotify wd:{wd} ino:")), "{line}");
    let mask = line.split(' ').find_map(|f| f.strip_prefix("mask:"));
    assert_eq!(
        u32::from_str_radix(mask.unwrap(), 16),
        Ok(IN_ALL | IN_EXCL_UNLINK),
        "{line}"
    );
    let mut f = fs::File::options()
        .read(true)
        .write(true)
        .open("/tmp/loud")
        .unwrap();
    let mut b = [0u8];
    // more than max_queued_events (16384), none equal to the one before it
    for _ in 0..9000 {
        f.rewind().unwrap();
        f.read_exact(&mut b).unwrap();
        f.rewind().unwrap();
        f.write_all(&b).unwrap();
    }
    let mut last = None;
    loop {
        let events = drain(fd);
        let Some(e) = events.last() else { break };
        assert!(
            events[..events.len() - 1]
                .iter()
                .all(|e| e.1 != IN_Q_OVERFLOW),
            "overflow is not the last event"
        );
        last = Some(e.clone());
    }
    assert_eq!(last, Some((-1, IN_Q_OVERFLOW, 0, String::new())));
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("exit") {
        return;
    }
    held_by_child();
    overflow_and_fdinfo();
    more();
    dnotify();
    fs::create_dir_all("/tmp/w").unwrap();
    // SAFETY: plain syscall.
    let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
    assert!(fd >= 0);
    assert!(drain(fd).is_empty(), "empty queue is EAGAIN");

    let mask = IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
    let wd = watch(fd, "/tmp/w", mask);
    assert!(wd >= 1);
    assert_eq!(watch(fd, "/tmp/w", mask), wd, "same inode, same wd");
    assert_eq!(watch(fd, "/tmp/nope", mask), -1);
    assert_eq!(errno(), 2);
    assert_eq!(watch(fd, "/tmp/w", 0), -1, "no event bits");
    assert_eq!(errno(), EINVAL);

    // create + write + close: names, order, padding, FIONREAD
    fs::write("/tmp/w/a", "hi").unwrap();
    let mut n = 0i32;
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { ioctl(fd, FIONREAD, &mut n as *mut i32) }, 0);
    assert!(n > 0 && n % 16 == 0, "FIONREAD {n}");
    let mut small = [0u8; 8];
    // SAFETY: valid buffer.
    assert_eq!(unsafe { read(fd, small.as_mut_ptr(), small.len()) }, -1);
    assert_eq!(errno(), EINVAL, "buffer too small");
    let mut one = vec![0u8; 16 + 16]; // exactly one event with a short name
    // SAFETY: valid buffer.
    let r = unsafe { read(fd, one.as_mut_ptr(), one.len()) };
    assert_eq!(r, 32, "one event fits");
    let first = parse(&one[..32]);
    let rest = drain(fd);
    assert_eq!(32 + rest.iter().map(|_| 32).sum::<i32>(), n, "FIONREAD matches");
    let mut all = first;
    all.extend(rest);
    expect(all, vec![ev(wd, IN_CREATE, "a"), ev(wd, IN_MODIFY, "a"), ev(wd, IN_CLOSE_WRITE, "a")]);

    // rename: MOVED_FROM / MOVED_TO share a cookie
    fs::rename("/tmp/w/a", "/tmp/w/b").unwrap();
    let e = drain(fd);
    expect(e.clone(), vec![ev(wd, IN_MOVED_FROM, "a"), ev(wd, IN_MOVED_TO, "b")]);
    assert!(e[0].2 != 0 && e[0].2 == e[1].2, "cookies {e:?}");
    fs::remove_file("/tmp/w/b").unwrap();
    expect(drain(fd), vec![ev(wd, IN_DELETE, "b")]);

    // directories carry IN_ISDIR
    fs::create_dir("/tmp/w/sub").unwrap();
    fs::remove_dir("/tmp/w/sub").unwrap();
    expect(
        drain(fd),
        vec![ev(wd, IN_CREATE | IN_ISDIR, "sub"), ev(wd, IN_DELETE | IN_ISDIR, "sub")],
    );

    // a forked child's changes reach the parent's watch
    fork_run(|| {
        fs::write("/tmp/w/c", "").unwrap();
    });
    expect(drain(fd), vec![ev(wd, IN_CREATE, "c"), ev(wd, IN_CLOSE_WRITE, "c")]);

    // epoll readiness (level triggered)
    // SAFETY: plain syscalls with valid event structs.
    unsafe {
        let ep = epoll_create1(0);
        let mut e = EpollEvent { events: 1, data: 7 };
        assert_eq!(epoll_ctl(ep, 1, fd, &mut e), 0);
        let mut out = EpollEvent { events: 0, data: 0 };
        assert_eq!(epoll_wait(ep, &mut out, 1, 0), 0, "nothing queued");
        fs::remove_file("/tmp/w/c").unwrap();
        assert_eq!(epoll_wait(ep, &mut out, 1, 2000), 1);
        let (ev_, data) = (out.events, out.data);
        assert_eq!((ev_ & 1, data), (1, 7));
    }
    expect(drain(fd), vec![ev(wd, IN_DELETE, "c")]);

    // rm_watch -> IN_IGNORED, then the wd is gone
    // SAFETY: plain syscalls.
    assert_eq!(unsafe { inotify_rm_watch(fd, wd) }, 0);
    expect(drain(fd), vec![ev(wd, IN_IGNORED, "")]);
    // SAFETY: plain syscall.
    assert_eq!(unsafe { inotify_rm_watch(fd, wd) }, -1);
    assert_eq!(errno(), EINVAL);
    fs::write("/tmp/w/z", "").unwrap();
    assert!(drain(fd).is_empty(), "removed watch is silent");

    // IN_ONESHOT
    fs::create_dir_all("/tmp/o").unwrap();
    let ow = watch(fd, "/tmp/o", IN_CREATE | IN_ONESHOT);
    fs::write("/tmp/o/x", "").unwrap();
    fs::write("/tmp/o/y", "").unwrap();
    expect(drain(fd), vec![ev(ow, IN_CREATE, "x"), ev(ow, IN_IGNORED, "")]);

    // a watched file: ATTRIB, MODIFY, then DELETE_SELF + IGNORED
    fs::write("/tmp/f", "x").unwrap();
    let fw = watch(fd, "/tmp/f", IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF);
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions("/tmp/f", fs::Permissions::from_mode(0o600)).unwrap();
    let mut f = fs::OpenOptions::new().append(true).open("/tmp/f").unwrap();
    f.write_all(b"yy").unwrap();
    drop(f);
    fs::remove_file("/tmp/f").unwrap();
    let e = drain(fd);
    let m: Vec<_> = e.iter().map(|e| (e.0, e.1)).collect();
    assert_eq!(m.first(), Some(&(fw, IN_ATTRIB)), "{e:?}");
    assert!(m.contains(&(fw, IN_MODIFY)), "{e:?}");
    assert_eq!(&m[m.len() - 2..], &[(fw, IN_DELETE_SELF), (fw, IN_IGNORED)], "{e:?}");

    // blocking read woken by a child
    // SAFETY: plain syscall.
    let bfd = unsafe { inotify_init1(0) };
    fs::create_dir_all("/tmp/b").unwrap();
    let bw = watch(bfd, "/tmp/b", IN_CREATE);
    // SAFETY: the child only sleeps, creates a file and _exits.
    let pid = unsafe { fork() };
    if pid == 0 {
        // SAFETY: plain sleep.
        unsafe { usleep(150_000) };
        fs::write("/tmp/b/late", "").unwrap();
        // SAFETY: plain exit of the child.
        unsafe { _exit(0) }
    }
    let mut buf = [0u8; 256];
    // SAFETY: valid buffer.
    let n = unsafe { read(bfd, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0);
    expect(parse(&buf[..n as usize]), vec![ev(bw, IN_CREATE, "late")]);
    // SAFETY: valid status pointer.
    unsafe { waitpid(pid, std::ptr::null_mut(), 0) };

    println!("inotify OK");
}
