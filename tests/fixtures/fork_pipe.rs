// fork / pipe / wait4 / execve / kill fixture. Needs /bin/sh, /bin/cat, /bin/sleep in
// the image (run with `winlinux run --host-elf target/fixtures/fork_pipe alpine:3.20`).
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn getpid() -> i32;
    fn getppid() -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn alarm(s: u32) -> u32;
}

use std::sync::atomic::{AtomicI32, Ordering::Relaxed};
static COUNTER: AtomicI32 = AtomicI32::new(1);

fn main() {
    // SAFETY (whole block): direct libc calls on valid buffers; single-threaded.
    unsafe {
        let mut fds = [0i32; 2];
        assert_eq!(pipe(fds.as_mut_ptr()), 0);
        let parent = getpid();
        let pid = fork();
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            close(fds[0]);
            COUNTER.store(99, Relaxed); // must not be visible to the parent
            let msg = format!("child ppid-ok={} counter={}", getppid() == parent, COUNTER.load(Relaxed));
            write(fds[1], msg.as_ptr(), msg.len());
            _exit(42);
        }
        close(fds[1]);
        let mut buf = [0u8; 64];
        let n = read(fds[0], buf.as_mut_ptr(), 64);
        assert_eq!(&buf[..n as usize], b"child ppid-ok=true counter=99");
        assert_eq!(read(fds[0], buf.as_mut_ptr(), 64), 0, "EOF after child exit");
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 42 << 8, "exit status");
        assert_eq!(COUNTER.load(Relaxed), 1, "fork must copy memory, not share it");
        assert_eq!(waitpid(-1, &mut st, 0), -1, "no more children");
    }

    // posix_spawn / vfork-style clone + execve + exit status
    let out = Command::new("/bin/sh").arg("-c").arg("echo spawned; echo err >&2; exit 3").output().unwrap();
    assert_eq!(out.stdout, b"spawned\n");
    assert_eq!(out.stderr, b"err\n");
    assert_eq!(out.status.code(), Some(3));

    // stdin piping through a child
    let mut c = Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(b"via cat").unwrap();
    assert_eq!(c.wait_with_output().unwrap().stdout, b"via cat");

    // exec failure is reported to the parent
    assert!(Command::new("/no/such/binary").status().is_err());
    broken_programs();

    // kill
    let mut c = Command::new("/bin/sleep").arg("10").spawn().unwrap();
    c.kill().unwrap();
    assert_eq!(c.wait().unwrap().signal(), Some(9));

    // F32: fork while another thread is blocked reading a pipe. The fork snapshot
    // used to wait for that read's position lock: a hang here (SIGALRM after 10 s).
    // SAFETY: plain libc calls on our own fds.
    unsafe {
        alarm(10);
        let mut fds = [0i32; 2];
        assert_eq!(pipe(fds.as_mut_ptr()), 0);
        let r = fds[0];
        let reader = std::thread::spawn(move || {
            let mut b = [0u8; 4];
            read(r, b.as_mut_ptr(), 4)
        });
        std::thread::sleep(std::time::Duration::from_millis(100)); // reader is blocked now
        let pid = fork();
        if pid == 0 {
            _exit(3);
        }
        let mut st = 0;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!((st >> 8) & 0xff, 3);
        assert_eq!(write(fds[1], b"done".as_ptr(), 4), 4);
        assert_eq!(reader.join().unwrap(), 4);
        alarm(0);
    }

    println!("fork_pipe OK");
}

/// execve refuses a program it cannot load and leaves the caller alone.
fn broken_programs() {
    use std::os::unix::fs::OpenOptionsExt;
    let put = |path: &str, data: &[u8]| {
        let _ = std::fs::remove_file(path);
        let mut o = std::fs::OpenOptions::new();
        let f = o.write(true).create(true).mode(0o755).open(path);
        f.unwrap().write_all(data).unwrap();
    };
    let run = |data: &[u8]| {
        put("/tmp/prog", data);
        let r = Command::new("/tmp/prog").arg0("true").status();
        r.map(|s| s.code()).map_err(|e| e.raw_os_error().unwrap())
    };
    use std::os::unix::process::CommandExt;
    const ENOEXEC: i32 = 8;
    let good = std::fs::read("/bin/busybox").unwrap();
    let with = |at: usize, new: &[u8]| {
        let mut d = good.clone();
        d[at..at + new.len()].copy_from_slice(new);
        d
    };
    assert_eq!(run(&good), Ok(Some(0)));
    assert_eq!(run(&good[..40]), Err(ENOEXEC));
    assert_eq!(run(&with(0x38, &[0, 0])), Err(ENOEXEC)); // e_phnum
    let arm = with(0x12, &[0x28, 0]); // e_machine
    assert_eq!(run(&arm), Err(ENOEXEC));
    // e_phoff behind the end of the file: EIO on some kernels
    let r = run(&with(0x20, &(1u64 << 40).to_le_bytes()));
    assert!(matches!(r, Err(ENOEXEC | 5)), "{r:?}");
    // the interpreter: missing, and of another machine (ELIBBAD)
    let name: &[u8] = if cfg!(target_arch = "aarch64") {
        b"/lib/ld-musl-aarch64.so.1\0"
    } else {
        b"/lib/ld-musl-x86_64.so.1\0"
    };
    let at = good.windows(name.len()).position(|w| w == name).unwrap();
    let other = with(at, b"/tmp/ld\0");
    let _ = std::fs::remove_file("/tmp/ld");
    assert_eq!(run(&other), Err(2));
    put("/tmp/ld", &arm);
    assert_eq!(run(&other), Err(80));
}
