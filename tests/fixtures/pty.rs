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
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn poll(f: *mut [i32; 2], n: u64, ms: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const O_RDWR: i32 = 2;
const O_NOCTTY: i32 = 0o400;
const O_NONBLOCK: i32 = 0o4000;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCGLCKTRMIOS: u64 = 0x5456;
const TIOCSLCKTRMIOS: u64 = 0x5457;
const EPERM: i32 = 1;
const EFAULT: i32 = 14;
const ENOTTY: i32 = 25;
const TIOCNOTTY: u64 = 0x5422;
const TIOCGSID: u64 = 0x5429;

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

/// poll for IN, PRI and OUT: the events that are up after at most `ms`.
fn ready(fd: i32, ms: i32) -> i32 {
    let mut p = [[fd, 7]];
    // SAFETY: one pollfd: fd, then events in the low half and revents in the high half.
    assert!(unsafe { poll(p.as_mut_ptr(), 1, ms) } >= 0);
    p[0][1] >> 16
}

fn ctl<T>(fd: i32, req: u64, arg: *mut T) -> i32 {
    // SAFETY: the callers pass what the request reads or writes.
    if unsafe { ioctl(fd, req, arg) } == 0 { 0 } else { -errno() }
}

fn set(fd: i32, f: impl FnOnce(&mut Termios)) {
    // SAFETY: a termios on the stack.
    unsafe {
        let mut t: Termios = std::mem::zeroed();
        assert_eq!(tcgetattr(fd, &mut t), 0);
        f(&mut t);
        assert_eq!(tcsetattr(fd, 0, &t), 0);
    }
}

/// As sshd does: the parent closes the slave as soon as fork returns, and what the child holds of
/// it must count from then on.
fn handed_over() {
    for _ in 0..10 {
        let (m, name) = new_pty();
        // SAFETY: plain libc calls on our fds.
        let s = unsafe {
            assert_eq!(unlockpt(m), 0);
            open_path(&name, O_RDWR | O_NOCTTY)
        };
        let pid = spawn(|| {
            // SAFETY: as above.
            unsafe { close(m) };
            std::thread::sleep(std::time::Duration::from_millis(20));
            wr(s, b"from the child");
            0
        });
        // SAFETY: as above.
        unsafe { close(s) };
        let mut p = [[m, 1]];
        // SAFETY: one pollfd, as in `ready`.
        assert_eq!(unsafe { poll(p.as_mut_ptr(), 1, -1) }, 1);
        assert_eq!(p[0][1] >> 16 & 1, 1, "hung up with a slave in the child");
        assert_eq!(rd(m), b"from the child");
        assert_eq!(wait(pid), 0);
        // SAFETY: as above.
        unsafe { close(m) };
    }
}

/// TCGETS2, packet mode, back to canonical mode, IUTF8 and a hung-up master.
fn modes() {
    const TCFLSH: u64 = 0x540B;
    const TIOCPKT: u64 = 0x5420;
    const TCGETS2: u64 = 0x802C_542A;
    const TCSETS2: u64 = 0x402C_542B;
    const ICANON: u32 = 2;
    const ECHO: u32 = 0o10;
    let (mut m, name) = new_pty();
    // SAFETY: plain libc call.
    unsafe { unlockpt(m) };
    let s = open_path(&name, O_RDWR | O_NOCTTY);

    let mut t2 = [0u32; 11];
    assert_eq!(ctl(s, TCGETS2, &mut t2), 0);
    assert_eq!((t2[9], t2[10]), (38400, 38400));
    assert_eq!(ctl(s, TCSETS2, &mut t2), 0);

    let mut on = 1i32;
    assert_eq!(ctl(s, TIOCPKT, &mut on), -25, "packet mode is the master's");
    assert_eq!(ctl(m, TIOCPKT, &mut on), 0);
    wr(s, b"a");
    expect(&mut m, b"\0a");
    // what the slave flushes is reported; what the master flushes is not
    for (queue, status) in [(0u64, 1u8), (1, 2), (2, 3)] {
        assert_eq!(ctl(s, TCFLSH, queue as *mut u8), 0);
        assert_eq!(ready(m, 1000), 7, "PRI, IN and OUT");
        assert_eq!(rd(m), [status]);
    }
    assert_eq!(ctl(m, TCFLSH, std::ptr::null_mut::<u8>()), 0);
    assert_eq!(ready(m, 0), 4);
    set(s, |t| t.iflag &= !0o2000); // IXON off: TIOCPKT_NOSTOP
    assert_eq!(rd(m), [16]);
    set(s, |t| t.iflag |= 0o2000);
    assert_eq!(rd(m), [32]);
    let mut off = 0i32;
    assert_eq!(ctl(m, TIOCPKT, &mut off), 0);

    // raw input that is still unread becomes one line when canonical mode returns
    set(s, |t| t.lflag &= !(ICANON | ECHO));
    wr(m, b"ab\ncd");
    assert_eq!(ready(s, 1000) & 1, 1);
    set(s, |t| t.lflag |= ICANON);
    assert_eq!(ready(s, 1000) & 1, 1);
    assert_eq!(rd(s), b"ab\ncd");

    // IUTF8: erase takes a whole character
    set(s, |t| t.iflag |= 0o40000);
    wr(m, b"a\xc3\xa9\x7f\n");
    assert_eq!(rd(s), b"a\n");

    // every slave closed, nothing queued: the master is hung up, not readable
    // SAFETY: closing our fd.
    unsafe { close(s) };
    assert_eq!(ready(m, 1000), 0x14);
    // SAFETY: closing our fd.
    unsafe { close(m) };
}

/// SIGTTIN and SIGTTOU for a group in the background of its terminal.
fn job_control() {
    let (m, name) = new_pty();
    // SAFETY: plain libc call.
    unsafe { unlockpt(m) };
    let leader = spawn(|| {
        // SAFETY: plain libc calls in the forked child.
        unsafe {
            close(m);
            setsid();
            let c = open_path(&name, O_RDWR); // becomes the controlling terminal
            // runs `f` in a background group: the signal that stops it, or its exit code
            let background = |f: &dyn Fn() -> i32| {
                let p = spawn(|| {
                    setpgid(0, 0);
                    f()
                });
                let mut st = 0;
                assert_eq!(waitpid(p, &mut st, 2 /* WUNTRACED */), p);
                if st & 0xff == 0x7f {
                    kill(p, 9);
                    wait(p);
                    -(st >> 8)
                } else {
                    st >> 8
                }
            };
            let read_one = || {
                let mut b = [0u8; 8];
                if read(c, b.as_mut_ptr().cast(), 8) < 0 { errno() } else { 0 }
            };
            let write_one = || write(c, b"w".as_ptr().cast(), 1) as i32;
            let quiet = |t: &mut Termios| t.lflag &= !0o400; // TOSTOP off
            if background(&read_one) != -21 {
                return 1;
            }
            let ignoring = || {
                let a = SigAction {
                    handler: 1, // SIG_IGN
                    mask: [0; 16],
                    flags: 0,
                    restorer: 0,
                };
                sigaction(21, &a, std::ptr::null_mut());
                read_one()
            };
            if background(&ignoring) != EIO {
                return 2;
            }
            if background(&write_one) != 1 {
                return 3;
            }
            let change = || {
                set(c, |_| {});
                0
            };
            if background(&change) != -22 {
                return 4;
            }
            set(c, |t| t.lflag |= 0o400); // TOSTOP
            if background(&write_one) != -22 {
                return 5;
            }
            set(c, quiet);
            0
        }
    });
    let st = wait(leader);
    assert_eq!(st, 0, "job control: exit status {st:#x}");
    // SAFETY: closing our fd.
    unsafe { close(m) };
}

/// TIOCNOTTY: only the session's leader gives up its terminal, with SIGHUP and then SIGCONT to
/// the foreground group; and who may ask for the session.
fn given_up() {
    static GOT: AtomicI32 = AtomicI32::new(0);
    extern "C" fn on(sig: i32) {
        GOT.store(GOT.load(SeqCst) * 100 + sig, SeqCst);
    }
    let (m, name) = new_pty();
    let none = std::ptr::null_mut::<i32>();
    let mut sid = 0i32;
    // SAFETY: plain libc call.
    unsafe { unlockpt(m) };
    assert_eq!(ctl(m, TIOCGSID, &mut sid), -ENOTTY);
    let leader = spawn(|| {
        for sig in [1, 18] {
            let a = SigAction {
                handler: on as extern "C" fn(i32) as usize,
                mask: [!0; 16],
                flags: 0x1000_0000, // SA_RESTART
                restorer: 0,
            };
            // SAFETY: a valid struct.
            unsafe { sigaction(sig, &a, std::ptr::null_mut()) };
        }
        // SAFETY: plain libc calls in the forked child.
        unsafe {
            setsid();
            let c = open_path(&name, O_RDWR);
            let me = getpid();
            let mut sid = 0i32;
            if (ctl(c, TIOCGSID, &mut sid), sid) != (0, me) {
                return 1;
            }
            if ctl(m, TIOCNOTTY, none) != -ENOTTY {
                return 2;
            }
            // a daemon that was not started as a leader: its session keeps the terminal
            if wait(spawn(|| -ctl(c, TIOCNOTTY, none))) != 0 {
                return 3;
            }
            usleep(50_000);
            if tcgetpgrp(c) != me || GOT.load(SeqCst) != 0 {
                return 4;
            }
            // another session has nothing to do with it
            let stranger = || {
                setsid();
                let mut sid = 0i32;
                let asked = [ctl(c, TIOCGSID, &mut sid), ctl(c, TIOCNOTTY, none)];
                (asked != [-ENOTTY; 2]) as i32
            };
            if wait(spawn(stranger)) != 0 {
                return 5;
            }
            // two in the foreground, one of them the leader, and one beside it
            let count = |want: i32| {
                for _ in 0..200 {
                    if GOT.load(SeqCst) == want && want != 0 {
                        return 0;
                    }
                    usleep(10_000);
                }
                (GOT.load(SeqCst) != want) as i32
            };
            let front = spawn(|| count(118));
            let beside = spawn(|| {
                setpgid(0, 0);
                count(0)
            });
            setpgid(beside, beside);
            if ctl(c, TIOCNOTTY, none) != 0 {
                return 6;
            }
            if wait(front) != 0 || wait(beside) != 0 || count(118) != 0 {
                return 7;
            }
            if ctl(c, TIOCGSID, &mut sid) != -ENOTTY || open_path("/dev/tty", O_RDWR) >= 0 {
                return 8;
            }
            0
        }
    });
    let st = wait(leader);
    assert_eq!(st, 0, "TIOCNOTTY: exit status {st:#x}");
    // SAFETY: closing our fd.
    unsafe { close(m) };
}

fn main() {
    handed_over();
    given_up();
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

    // nothing of a new pty's termios is locked, on either side; locking takes a capability
    for fd in [m, s] {
        let mut mask = [0xffu8; 36];
        // SAFETY: struct termios of the kernel is 36 bytes; a bad address for EFAULT.
        unsafe {
            assert_eq!(ioctl(fd, TIOCGLCKTRMIOS, mask.as_mut_ptr()), 0);
            assert_eq!(mask, [0; 36]);
            assert_eq!(ioctl(fd, TIOCSLCKTRMIOS, mask.as_ptr()), -1);
            assert_eq!(errno(), EPERM);
            assert_eq!(ioctl(fd, TIOCGLCKTRMIOS, 1u64), -1);
            assert_eq!(errno(), EFAULT);
        }
    }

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
    modes();
    job_control();
    println!("pty OK");
}
