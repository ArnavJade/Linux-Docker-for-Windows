// Software ptys (E1): posix_openpt/grantpt/unlockpt/ptsname, a locked slave opens
// EIO, ttyname/isatty, canonical editing + echo + ONLCR, ^D EOF, raw mode (no
// echo, no signals), controlling tty by session leader open + /dev/tty, ^C ->
// SIGINT to the foreground group, TIOCSWINSZ -> SIGWINCH, master EIO once every
// slave is closed, SIGHUP to the session when the master closes. Prints "pty OK".
use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 32],
    ispeed: u32,
    ospeed: u32,
}

unsafe extern "C" {
    fn posix_openpt(flags: i32) -> i32;
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname(fd: i32) -> *const c_char;
    fn ttyname(fd: i32) -> *const c_char;
    fn isatty(fd: i32) -> i32;
    fn tcgetattr(fd: i32, t: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, act: i32, t: *const Termios) -> i32;
    fn cfmakeraw(t: *mut Termios);
    fn tcgetpgrp(fd: i32) -> i32;
    fn open(p: *const c_char, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, b: *mut c_void, n: usize) -> isize;
    fn write(fd: i32, b: *const c_void, n: usize) -> isize;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn fork() -> i32;
    fn setsid() -> i32;
    fn getpid() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn usleep(us: u32) -> i32;
    fn __errno_location() -> *mut i32;
    fn _exit(c: i32) -> !;
}

const O_RDWR: i32 = 2;
const O_NOCTTY: i32 = 0o400;
const O_NONBLOCK: i32 = 0o4000;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGWINSZ: u64 = 0x5413;

static WINCH: AtomicI32 = AtomicI32::new(0);
extern "C" fn on_winch(_: i32) {
    WINCH.store(1, SeqCst);
}

fn errno() -> i32 {
    // SAFETY: musl's thread-local errno.
    unsafe { *__errno_location() }
}

fn wr(fd: i32, b: &[u8]) {
    // SAFETY: valid buffer.
    assert_eq!(unsafe { write(fd, b.as_ptr().cast(), b.len()) }, b.len() as isize);
}

fn rd(fd: i32) -> Vec<u8> {
    let mut b = [0u8; 256];
    // SAFETY: valid buffer.
    let n = unsafe { read(fd, b.as_mut_ptr().cast(), b.len()) };
    assert!(n >= 0, "read errno {}", errno());
    b[..n as usize].to_vec()
}

/// Reads the master until `want` has arrived (output may come in pieces).
fn expect(m: &mut i32, want: &[u8]) {
    let mut got = Vec::new();
    while got.len() < want.len() {
        got.extend(rd(*m));
    }
    assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(want));
}

fn new_pty() -> (i32, String) {
    // SAFETY: plain libc calls; ptsname returns a static buffer copied at once.
    unsafe {
        let m = posix_openpt(O_RDWR | O_NOCTTY);
        assert!(m >= 0, "posix_openpt errno {}", errno());
        assert_eq!(grantpt(m), 0);
        let name = CStr::from_ptr(ptsname(m)).to_str().unwrap().to_string();
        (m, name)
    }
}

fn open_path(p: &str, flags: i32) -> i32 {
    let c = CString::new(p).unwrap();
    // SAFETY: valid C string.
    unsafe { open(c.as_ptr(), flags) }
}

fn spawn(f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child runs `f` and _exits.
    let pid = unsafe { fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let c = f();
        // SAFETY: plain exit.
        unsafe { _exit(c) }
    }
    pid
}

fn wait(pid: i32) -> i32 {
    let mut st = 0;
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}

fn main() {
    let (mut m, name) = new_pty();
    let n: u32 = name.strip_prefix("/dev/pts/").unwrap().parse().unwrap();
    // locked until unlockpt
    assert_eq!(open_path(&name, O_RDWR | O_NOCTTY), -1);
    assert_eq!(errno(), EIO);
    // SAFETY: plain libc calls on our fds.
    unsafe { assert_eq!(unlockpt(m), 0) };
    let s = open_path(&name, O_RDWR | O_NOCTTY);
    assert!(s >= 0);
    // SAFETY: ttyname returns a static buffer copied at once.
    unsafe {
        assert_eq!(isatty(s), 1);
        assert_eq!(isatty(m), 1);
        assert_eq!(CStr::from_ptr(ttyname(s)).to_str().unwrap(), name);
    }
    let listing: Vec<String> = std::fs::read_dir("/dev/pts")
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(listing.contains(&n.to_string()), "{listing:?}");

    // canonical mode: erase, echo with ONLCR, one line per read, ^D on an empty line
    wr(m, b"ab\x7fc\n");
    assert_eq!(rd(s), b"ac\n");
    expect(&mut m, b"ab\x08 \x08c\r\n");
    wr(m, b"l1\nl2\n");
    assert_eq!(rd(s), b"l1\n");
    assert_eq!(rd(s), b"l2\n");
    expect(&mut m, b"l1\r\nl2\r\n");
    wr(m, b"\x04");
    assert_eq!(rd(s), b"");
    wr(s, b"x\ny");
    expect(&mut m, b"x\r\ny");

    // raw mode: bytes pass untouched, no echo, ^C is data
    // SAFETY: termios structs on the stack.
    let saved = unsafe {
        let mut t: Termios = std::mem::zeroed();
        assert_eq!(tcgetattr(s, &mut t), 0);
        let saved = t;
        cfmakeraw(&mut t);
        assert_eq!(tcsetattr(s, 0, &t), 0);
        saved
    };
    wr(m, b"\x03q\r");
    assert_eq!(rd(s), b"\x03q\r");
    wr(s, b"a\nb");
    expect(&mut m, b"a\nb");
    let mn = open_path("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
    assert!(mn >= 0);
    let mut b = [0u8; 8];
    // SAFETY: valid buffer; nothing was written to the new pty.
    unsafe {
        assert_eq!(read(mn, b.as_mut_ptr().cast(), 8), -1);
        assert_eq!(errno(), EAGAIN);
        close(mn);
        assert_eq!(tcsetattr(s, 0, &saved), 0);
    }

    // controlling tty: a session leader opening the slave acquires it; ^C kills it
    let child = spawn(|| {
        // SAFETY: plain libc calls in the forked child.
        unsafe {
            setsid();
            let c = open_path(&name, O_RDWR);
            let t = open_path("/dev/tty", O_RDWR);
            if c < 0 || t < 0 || tcgetpgrp(c) != getpid() {
                return 10;
            }
            // an fd of /dev/tty is named so, also in a forked child
            let named = || (CStr::from_ptr(ttyname(t)) != c"/dev/tty") as i32;
            if named() != 0 || wait(spawn(named)) != 0 {
                return 11;
            }
            wr(c, b"ready\n");
            let mut b = [0u8; 8];
            read(c, b.as_mut_ptr().cast(), 8); // killed by ^C here
            12
        }
    });
    expect(&mut m, b"ready\r\n");
    wr(m, b"\x03");
    assert_eq!(wait(child), 2, "child not killed by SIGINT");
    expect(&mut m, b"^C"); // ECHOCTL

    // TIOCSWINSZ from the master: SIGWINCH to the foreground group, size visible
    let child = spawn(|| {
        let a = SigAction {
            handler: on_winch as extern "C" fn(i32) as usize,
            mask: [0; 16],
            flags: 0,
            restorer: 0,
        };
        // SAFETY: plain libc calls in the forked child.
        unsafe {
            sigaction(28, &a, std::ptr::null_mut());
            setsid();
            let c = open_path(&name, O_RDWR);
            wr(c, b"go\n");
            for _ in 0..500 {
                if WINCH.load(SeqCst) == 1 {
                    let mut ws = [0u16; 4];
                    ioctl(c, TIOCGWINSZ, ws.as_mut_ptr());
                    return if ws[0] == 40 && ws[1] == 100 { 0 } else { 21 };
                }
                usleep(10_000);
            }
            20
        }
    });
    expect(&mut m, b"go\r\n");
    let ws: [u16; 4] = [40, 100, 0, 0];
    // SAFETY: valid winsize.
    assert_eq!(unsafe { ioctl(m, TIOCSWINSZ, ws.as_ptr()) }, 0);
    assert_eq!(wait(child), 0, "no SIGWINCH");

    // every slave closed: the master reads EIO
    // SAFETY: closing our fd.
    unsafe { close(s) };
    // SAFETY: valid buffer.
    assert_eq!(unsafe { read(m, b.as_mut_ptr().cast(), 8) }, -1);
    assert_eq!(errno(), EIO);

    // closing the master hangs up the session: SIGHUP
    let (m2, name2) = new_pty();
    // SAFETY: plain libc call.
    unsafe { unlockpt(m2) };
    let child = spawn(|| {
        // SAFETY: plain libc calls in the forked child.
        unsafe {
            close(m2); // like Linux, an inherited master copy would keep the pty up
            setsid();
            let c = open_path(&name2, O_RDWR);
            wr(c, b"h\n");
            for _ in 0..500 {
                usleep(10_000);
            }
            30
        }
    });
    let mut m2 = m2;
    expect(&mut m2, b"h\r\n");
    // SAFETY: closing our fd.
    unsafe { close(m2) };
    assert_eq!(wait(child), 1, "no SIGHUP on master close");
    println!("pty OK");
}
