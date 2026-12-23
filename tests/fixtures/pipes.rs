// Pipes and FIFOs: capacity, atomic writes, many readers and writers, open rules, hang-up
// (also by kill -9), wake-ups. Run with `winlinux run --host-elf target/fixtures/pipes alpine:3.20`.
// PIPES=ping only measures the round trip between two processes.
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, h: usize) -> usize;
    fn pipe2(p: *mut i32, flags: i32) -> i32;
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn mkfifo(path: *const u8, mode: u32) -> i32;
    fn unlink(path: *const u8) -> i32;
    fn close(fd: i32) -> i32;
    fn dup(fd: i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn poll(p: *mut PollFd, n: u64, ms: i32) -> i32;
    fn tee(a: i32, b: i32, n: usize, flags: u32) -> isize;
    fn getrlimit(r: i32, l: *mut [u64; 2]) -> i32;
    fn setrlimit(r: i32, l: *const [u64; 2]) -> i32;
    fn alarm(s: u32) -> u32;
    fn vmsplice(fd: i32, iov: *const [usize; 2], n: usize, flags: u32) -> isize;
    fn __errno_location() -> *mut i32;
}

const RDONLY: i32 = 0;
const WRONLY: i32 = 1;
const RDWR: i32 = 2;
const NONBLOCK: i32 = 0o4000;
const IN: i16 = 1;
const OUT: i16 = 4;
const ERR: i16 = 8;
const HUP: i16 = 0x10;
const EINTR: isize = 4;
const ENXIO: i32 = 6;
const EAGAIN: isize = 11;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const EPIPE: isize = 32;
const SETPIPE: i32 = 1031;
const GETPIPE: i32 = 1032;

fn errno() -> i32 {
    // SAFETY: plain query.
    unsafe { *__errno_location() }
}
fn e(r: i32) -> i32 {
    if r < 0 { -errno() } else { r }
}
fn mk(flags: i32) -> (i32, i32) {
    let mut p = [0; 2];
    // SAFETY: out-array of two.
    assert_eq!(unsafe { pipe2(p.as_mut_ptr(), flags) }, 0);
    (p[0], p[1])
}
/// The count, or -errno.
fn put(fd: i32, b: &[u8]) -> isize {
    // SAFETY: valid buffer.
    let n = unsafe { write(fd, b.as_ptr(), b.len()) };
    if n < 0 { -errno() as isize } else { n }
}
fn get(fd: i32, b: &mut [u8]) -> isize {
    // SAFETY: valid buffer.
    let n = unsafe { read(fd, b.as_mut_ptr(), b.len()) };
    if n < 0 { -errno() as isize } else { n }
}
fn shut(fd: i32) {
    // SAFETY: plain call.
    assert_eq!(unsafe { close(fd) }, 0);
}
fn opens(path: &str, flags: i32) -> i32 {
    let p = format!("{path}\0");
    // SAFETY: NUL-terminated path.
    e(unsafe { open(p.as_ptr(), flags) })
}
fn fifo(name: &str) -> String {
    let p = format!("/tmp/{name}\0");
    // SAFETY: NUL-terminated path.
    unsafe {
        unlink(p.as_ptr());
        assert_eq!(mkfifo(p.as_ptr(), 0o666), 0, "mkfifo {}", errno());
    }
    p.trim_end_matches('\0').to_string()
}
fn child(f: impl FnOnce()) -> i32 {
    // SAFETY: single-threaded at that moment; the child only runs `f`.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            f();
            _exit(0);
        }
        pid
    }
}
fn join(pid: i32) -> i32 {
    let mut st = 0;
    // SAFETY: plain call.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}
fn polls(fd: i32, events: i16, ms: i32) -> i16 {
    let mut p = PollFd { fd, events, revents: 0 };
    // SAFETY: one valid entry.
    let n = unsafe { poll(&mut p, 1, ms) };
    assert!(n >= 0, "poll {}", errno());
    p.revents
}
fn state(pid: i32) -> char {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    s.rsplit(") ").next().and_then(|r| r.chars().next()).unwrap_or('?')
}
/// Until process `pid` sleeps in the kernel.
fn asleep(pid: i32) {
    let t = Instant::now();
    while state(pid) != 'S' {
        assert!(t.elapsed() < Duration::from_secs(10), "state {}", state(pid));
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn ping() {
    let ((r1, w1), (r2, w2)) = (mk(0), mk(0));
    let n = 20000;
    let pid = child(|| {
        shut(w1);
        let mut b = [0];
        while get(r1, &mut b) == 1 {
            put(w2, &b);
        }
    });
    shut(r1);
    for round in 0..3 {
        let t = Instant::now();
        let mut b = [0];
        for _ in 0..n {
            assert_eq!(put(w1, &[1]), 1);
            assert_eq!(get(r2, &mut b), 1);
        }
        println!("round trip {round}: {:.2} us", t.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    shut(w1);
    join(pid);
    shut(r2);
    shut(w2);
}

fn capacity() {
    let (r, w) = mk(NONBLOCK);
    let mut b = vec![0u8; 2 << 20];
    // SAFETY: plain calls on our own fds.
    unsafe {
        assert_eq!(fcntl(w, GETPIPE), 65536);
        assert_eq!(put(w, &vec![1; 65536 + 4096]), 65536);
        assert_eq!(put(w, b"x"), -EAGAIN);
        assert_eq!(polls(w, OUT, 0), 0);
        let mut n = 0i32;
        assert_eq!((ioctl(w, 0x541B, &mut n), n), (0, 65536)); // FIONREAD
        assert_eq!(e(fcntl(w, SETPIPE, 32768)), -EBUSY);
        assert_eq!(e(fcntl(w, SETPIPE, 0x8000_0001u32)), -EINVAL);
        assert_eq!(fcntl(r, SETPIPE, 100_000), 131072);
        assert_eq!(put(w, &[2; 70000]), 65536);
        assert_eq!(fcntl(w, SETPIPE, 1 << 20), 1 << 20);
        let max = std::fs::read_to_string("/proc/sys/fs/pipe-max-size").unwrap();
        assert_eq!(max.trim(), "1048576");
        assert_eq!(get(r, &mut b), 131072);
        assert!(b[..65536].iter().all(|&x| x == 1) && b[65536..131072].iter().all(|&x| x == 2));
        assert_eq!(put(w, &vec![3; 2 << 20]), 1 << 20);
        let mut n = 0;
        while n < 1 << 20 {
            n += get(r, &mut b);
        }
        // vmsplice fills what the pipe holds, not just the default 64 KiB
        let data = vec![8u8; 200_000];
        assert_eq!(vmsplice(w, &[data.as_ptr() as usize, data.len()], 1, 0), 200_000);
        let mut n = 0;
        while n < 200_000 {
            n += get(r, &mut b);
        }
        assert_eq!(fcntl(w, SETPIPE, 0), 4096);
        // a write of up to PIPE_BUF bytes is not split
        assert_eq!((put(w, &[4; 4000]), put(w, &[5; 200])), (4000, -EAGAIN));
        assert_eq!(get(r, &mut b[..4000]), 4000);
        // a blocking write waits for room; its process sleeps
        assert_eq!(put(w, &[6; 4096]), 4096);
        fcntl(w, 4, 0);
        let pid = child(|| {
            assert_eq!(put(w, &[7; 10000]), 10000);
        });
        asleep(pid);
        let mut n = 0;
        fcntl(r, 4, 0);
        while n < 14096 {
            let k = get(r, &mut b);
            assert!(k > 0 && b[..k as usize].iter().all(|&x| x == 7 || (n == 0 && x == 6)));
            n += k;
        }
        assert_eq!(join(pid), 0);
    }
    shut(w);
    assert_eq!(polls(r, IN, 0), HUP);
    assert_eq!(get(r, &mut b), 0);
    shut(r);

    // tee leaves the bytes where they are; not from a pipe to itself
    let ((r, w), (r2, w2)) = (mk(0), mk(0));
    put(w, b"hello");
    // SAFETY: plain calls on our own fds.
    unsafe {
        assert_eq!(tee(r, w2, 3, 0), 3);
        assert_eq!((tee(r, w, 3, 0), errno()), (-1, EINVAL));
    }
    assert_eq!((get(r2, &mut b), get(r, &mut b)), (3, 5));
    [r, w, r2, w2].map(shut);
}

fn hangup() {
    let mut b = [0u8; 65536];
    // SAFETY: plain calls; SIGPIPE ignored in this process, default in the children that say so.
    unsafe {
        signal(13, 1);
        let t = Instant::now();
        // the last writer is killed while a read waits
        let (r, w) = mk(0);
        let pid = child(|| loop {
            std::thread::sleep(Duration::from_secs(9));
        });
        let reader = child(|| {
            close(w);
            let mut b = [0];
            assert_eq!(get(r, &mut b), 0);
        });
        shut(w);
        asleep(reader);
        kill(pid, 9);
        assert_eq!(join(pid), 9);
        assert_eq!(join(reader), 0);
        assert_eq!((polls(r, IN, 1000), get(r, &mut b)), (HUP, 0));
        shut(r);
        println!("  writer killed: {:?}", t.elapsed());
        // the last reader is killed while a write waits
        let (r, w) = mk(0);
        let pid = child(|| loop {
            std::thread::sleep(Duration::from_secs(9));
        });
        let writer = child(|| {
            close(r);
            put(w, &[0; 65536]);
            assert_eq!(put(w, b"x"), -EPIPE);
        });
        shut(r);
        asleep(writer);
        kill(pid, 9);
        join(pid);
        assert_eq!(join(writer), 0);
        assert_eq!((put(w, b"x"), polls(w, OUT, 0) & ERR), (-EPIPE, ERR));
        println!("  reader killed: {:?}", t.elapsed());
        // SIGPIPE
        let pid = child(|| {
            signal(13, 0);
            put(w, b"x");
        });
        assert_eq!(join(pid), 13);
        shut(w);
        // many readers all learn of the end
        let (r, w) = mk(0);
        let pids: Vec<i32> = (0..10)
            .map(|_| {
                child(|| {
                    close(w);
                    assert_eq!(get(r, &mut [0]), 0);
                })
            })
            .collect();
        pids.iter().for_each(|&p| asleep(p));
        shut(w);
        assert!(pids.into_iter().all(|p| join(p) == 0));
        shut(r);
    }
}

fn fifo_open() {
    let p = fifo("f1");
    let mut b = [0u8; 100];
    assert_eq!(opens(&p, WRONLY | NONBLOCK), -ENXIO);
    let r = opens(&p, RDONLY | NONBLOCK);
    // the descriptor is the file: same inode and mode, also in a child, and fchmod works
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let id = |m: std::fs::Metadata| (m.dev(), m.ino(), m.mode());
    let named = id(std::fs::metadata(&p).unwrap());
    let fd_path = format!("/proc/self/fd/{r}");
    assert_eq!(id(std::fs::metadata(&fd_path).unwrap()), named);
    assert_eq!(std::fs::read_link(&fd_path).unwrap().to_str(), Some(&p[..]));
    assert_eq!(join(child(|| assert_eq!(id(std::fs::metadata(&fd_path).unwrap()), named))), 0);
    // SAFETY: the descriptor stays open and is not closed by the File.
    let f = std::mem::ManuallyDrop::new(unsafe {
        <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(r)
    });
    f.set_permissions(std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
    // no writer yet: end of file, but not hung up
    assert_eq!((get(r, &mut b), polls(r, IN, 0)), (0, 0));
    let w = opens(&p, WRONLY | NONBLOCK);
    assert_eq!((get(r, &mut b), polls(r, IN, 0)), (-EAGAIN, 0));
    // a second writer and a second reader, and a duplicate
    let (w2, r2) = (opens(&p, WRONLY), opens(&p, RDONLY));
    // SAFETY: plain call.
    let w3 = unsafe { dup(w) };
    assert_eq!((put(w, b"ab"), put(w2, b"cd"), put(w3, b"e")), (2, 2, 1));
    assert_eq!((get(r2, &mut b[..3]), get(r, &mut b)), (3, 2));
    shut(w);
    shut(w2);
    assert_eq!(polls(r, IN, 0), 0);
    shut(w3);
    assert_eq!((polls(r, IN, 0), get(r2, &mut b)), (HUP, 0));
    // a new writer brings it back to life
    let w = opens(&p, WRONLY);
    assert_eq!((polls(r, IN, 0), put(w, b"x"), polls(r, IN, 0)), (0, 1, IN));
    shut(r);
    shut(r2);
    assert_eq!((put(w, b"x"), polls(w, OUT, 0)), (-EPIPE, OUT | ERR));
    shut(w);

    // both ends in one descriptor; what is in it goes with the last one
    let rw = opens(&p, RDWR);
    assert_eq!((put(rw, b"hello"), get(rw, &mut b)), (5, 5));
    assert_eq!((polls(rw, IN | OUT, 0), put(rw, b"lost")), (OUT, 4));
    shut(rw);
    let r = opens(&p, RDONLY | NONBLOCK);
    assert_eq!(get(r, &mut b), 0);
    // poll waits for the first writer and its data
    let pid = child(|| {
        std::thread::sleep(Duration::from_millis(50));
        let w = opens(&p, WRONLY);
        std::thread::sleep(Duration::from_millis(50));
        put(w, b"late");
    });
    assert_eq!((polls(r, IN, 5000) & IN, get(r, &mut b)), (IN, 4));
    join(pid);
    shut(r);

    // an open waits for the other side, also for one that is gone again at once
    for flags in [RDONLY, WRONLY] {
        let pid = child(|| {
            let f = opens(&p, flags);
            assert!(f >= 0);
            if flags == RDONLY {
                assert_eq!(get(f, &mut [0; 9]), 0);
            }
        });
        asleep(pid);
        shut(opens(&p, if flags == RDONLY { WRONLY } else { RDONLY }));
        assert_eq!(join(pid), 0);
    }
    // ... and a signal ends the wait
    let pid = child(|| {
        extern "C" fn on(_: i32) {}
        #[repr(C)]
        struct Act(usize, [u64; 16], i32, usize);
        unsafe extern "C" {
            fn sigaction(sig: i32, new: *const Act, old: usize) -> i32;
        }
        // SAFETY: a valid action without SA_RESTART.
        unsafe { sigaction(14, &Act(on as *const () as usize, [0; 16], 0, 0), 0) };
        // SAFETY: plain call.
        unsafe { alarm(1) };
        assert_eq!(opens(&p, RDONLY), -EINTR as i32);
    });
    assert_eq!(join(pid), 0);
}

/// Writers in several processes, blocks of just under PIPE_BUF: every read of a block gives
/// one whole block, also when the pipe is full and when the reader is slow.
fn blocks() {
    const LEN: usize = 4090;
    let (n, rounds) = (4u8, std::env::var("ROUNDS").map_or(2000, |v| v.parse().unwrap()));
    let (r, w) = mk(0);
    let pids: Vec<i32> = (0..n)
        .map(|k| {
            child(|| {
                shut(r);
                for i in 0..rounds {
                    let b: [u8; LEN] = std::array::from_fn(|at| k ^ (at + i) as u8 & 0xfc);
                    assert_eq!(put(w, &b), LEN as isize);
                }
            })
        })
        .collect();
    shut(w);
    let mut next = [0usize; 4];
    let mut b = [0u8; LEN];
    for total in 0.. {
        match get(r, &mut b) {
            0 => break,
            len => assert_eq!(len, LEN as isize, "block {total}"),
        }
        let k = (b[0] & 3) as usize;
        let i = next[k];
        let bad = (0..LEN).find(|&at| b[at] != k as u8 ^ (at + i) as u8 & 0xfc);
        assert_eq!(bad, None, "block {total}, number {i} of writer {k}");
        next[k] += 1;
        if total % 1000 == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(next, [rounds; 4]);
    assert!(pids.into_iter().all(|p| join(p) == 0));
    shut(r);
}

/// Four writers and three readers on one FIFO: no record is torn, lost or doubled.
fn fifo_crowd() {
    const REC: usize = 1024;
    const N: u32 = 500;
    let p = fifo("f2");
    let (tr, tw) = mk(0);
    let hold = opens(&p, RDWR); // no end of file before every reader is there
    let writers: Vec<i32> = (0..4u32)
        .map(|k| {
            child(|| {
                shut(hold);
                let w = opens(&p, WRONLY);
                for i in 0..N {
                    let mut rec = [(k * 7 + i) as u8; REC];
                    rec[..4].copy_from_slice(&(k * N + i).to_le_bytes());
                    assert_eq!(put(w, &rec), REC as isize);
                }
            })
        })
        .collect();
    let readers: Vec<i32> = (0..3)
        .map(|_| {
            child(|| {
                shut(tr);
                shut(hold);
                let r = opens(&p, RDONLY);
                put(tw, &u32::MAX.to_le_bytes());
                let mut rec = [0u8; REC];
                loop {
                    match get(r, &mut rec) {
                        0 => break,
                        n => assert_eq!(n, REC as isize),
                    }
                    let id = u32::from_le_bytes(rec[..4].try_into().unwrap());
                    let want = (id / N * 7 + id % N) as u8;
                    assert!(rec[4..].iter().all(|&x| x == want), "torn record {id}");
                    put(tw, &rec[..4]);
                }
            })
        })
        .collect();
    shut(tw);
    let mut seen = vec![0; 4 * N as usize];
    let (mut b, mut ready) = ([0u8; 4], 0);
    while get(tr, &mut b) == 4 {
        match u32::from_le_bytes(b) {
            u32::MAX => ready += 1,
            id => seen[id as usize] += 1,
        }
        if ready == 3 {
            shut(hold);
            ready = 0;
        }
    }
    assert!(seen.iter().all(|&n| n == 1), "records lost or doubled");
    for pid in writers.into_iter().chain(readers) {
        assert_eq!(join(pid), 0);
    }
    shut(tr);
}

fn wakeups() {
    // a full pipe tells poll at once when there is room
    let (r, w) = mk(NONBLOCK);
    put(w, &[0; 65536]);
    let t = std::thread::spawn(move || {
        let mut worst = Duration::ZERO;
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(5));
            let t = Instant::now();
            assert_eq!(get(r, &mut [0; 65536]), 65536);
            while polls(r, IN, 5000) & IN == 0 {}
            worst = worst.max(t.elapsed());
        }
        worst
    });
    for _ in 0..20 {
        assert_eq!(polls(w, OUT, 5000), OUT);
        assert_eq!(put(w, &[0; 65536]), 65536);
    }
    println!("full pipe -> poll -> write -> poll: {:?} at worst", t.join().unwrap());
    // many pipes in one poll, the last one gets something
    let ps: Vec<(i32, i32)> = (0..200).map(|_| mk(0)).collect();
    let mut set: Vec<PollFd> =
        ps.iter().map(|p| PollFd { fd: p.0, events: IN, revents: 0 }).collect();
    let mut worst = Duration::ZERO;
    for k in [199, 0, 61, 62, 63, 100] {
        let (w, t0) = (ps[k].1, Instant::now());
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            put(w, b"x");
        });
        // SAFETY: valid array.
        assert_eq!(unsafe { poll(set.as_mut_ptr(), 200, 5000) }, 1);
        worst = worst.max(t0.elapsed() - Duration::from_millis(20));
        assert_eq!((set[k].revents, get(ps[k].0, &mut [0; 9])), (IN, 1));
        t.join().unwrap();
    }
    println!("200 pipes in a poll: {worst:?} at worst");
    ps.into_iter().for_each(|(r, w)| {
        shut(r);
        shut(w)
    });
    shut(w);
}

fn limit() {
    let mut old = [0u64; 2];
    // SAFETY: valid pointers.
    unsafe {
        getrlimit(7, &mut old);
        assert_eq!(setrlimit(7, &[64, old[1]]), 0);
        for _ in 0..2 {
            let before = std::fs::read_dir("/proc/self/fd").unwrap().count() as i32 - 1;
            let mut fds = Vec::new();
            let mut p = [0; 2];
            while pipe2(p.as_mut_ptr(), 0) == 0 {
                fds.extend(p);
            }
            assert_eq!(errno(), EMFILE);
            assert_eq!(fds.len() as i32, (64 - before) / 2 * 2);
            fds.into_iter().for_each(shut);
        }
        assert_eq!(setrlimit(7, &old), 0);
    }
}

/// Readers that look first (poll) and then read without waiting, on one pipe, never block.
fn look_then_read() {
    let (r, w) = mk(NONBLOCK);
    let pids: Vec<i32> = (0..3)
        .map(|_| {
            child(|| {
                shut(w);
                loop {
                    let p = polls(r, IN, 5000);
                    assert!(p != 0, "poll timed out");
                    match get(r, &mut [0; 1]) {
                        0 => break,
                        n => assert!(n == 1 || n == -EAGAIN),
                    }
                }
            })
        })
        .collect();
    for _ in 0..3000 {
        while put(w, b"x") != 1 {}
    }
    shut(w);
    assert!(pids.into_iter().all(|p| join(p) == 0));
    shut(r);
}

fn main() {
    ping();
    if std::env::var("PIPES").is_ok_and(|v| v == "ping") {
        return;
    }
    let step = |name: &str, f: fn()| {
        let t = Instant::now();
        f();
        println!("{name}: {} ms", t.elapsed().as_millis());
    };
    step("blocks", blocks);
    step("capacity", capacity);
    step("hangup", hangup);
    step("fifo_open", fifo_open);
    step("fifo_crowd", fifo_crowd);
    step("wakeups", wakeups);
    step("limit", limit);
    step("look_then_read", look_then_read);
    println!("pipes OK");
}
