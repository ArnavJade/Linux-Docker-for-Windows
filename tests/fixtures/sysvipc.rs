// SysV semaphores and message queues, and shared memory that outlives its creator. Run with
// `winlinux run --host-elf target/fixtures/sysvipc alpine:3.20`.
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn kill(pid: i32, sig: i32) -> i32;
    fn pause() -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn syscall(nr: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
}

const CREAT: i64 = 0o1000;
const EXCL: i64 = 0o2000;
const NOWAIT: i64 = 0o4000;
const UNDO: i16 = 0x1000;
const RMID: i64 = 0;
const STAT: i64 = 2;
const ENOENT: i64 = 2;
const E2BIG: i64 = 7;
const EAGAIN: i64 = 11;
const EPERM: i64 = 1;
const EACCES: i64 = 13;
const EEXIST: i64 = 17;
const EINVAL: i64 = 22;
const EFBIG: i64 = 27;
const ERANGE: i64 = 34;
const ENOMSG: i64 = 42;
const EIDRM: i64 = 43;

/// The result, or -errno.
fn sys(nr: i64, a: [i64; 5]) -> i64 {
    // SAFETY: every caller passes valid buffers for the call.
    unsafe {
        let r = syscall(nr, a[0], a[1], a[2], a[3], a[4]);
        if r < 0 {
            -(*__errno_location() as i64)
        } else {
            r
        }
    }
}
fn semget(key: i64, n: i64, flags: i64) -> i64 {
    sys(64, [key, n, flags, 0, 0])
}
fn semctl(id: i64, num: i64, cmd: i64, arg: i64) -> i64 {
    sys(66, [id, num, cmd, arg, 0])
}
fn semop(id: i64, ops: &[(u16, i16, i16)]) -> i64 {
    let raw: Vec<[i16; 3]> = ops.iter().map(|o| [o.0 as i16, o.1, o.2]).collect();
    sys(65, [id, raw.as_ptr() as i64, raw.len() as i64, 0, 0])
}
fn val(id: i64, num: i64) -> i64 {
    semctl(id, num, 12, 0)
}
fn snd(id: i64, kind: i64, text: &[u8], flags: i64) -> i64 {
    let mut m = kind.to_le_bytes().to_vec();
    m.extend(text);
    sys(69, [id, m.as_ptr() as i64, text.len() as i64, flags, 0])
}
fn rcv(id: i64, max: usize, want: i64, flags: i64) -> Result<(i64, Vec<u8>), i64> {
    let mut m = vec![0u8; 8 + max];
    let n = sys(70, [id, m.as_mut_ptr() as i64, max as i64, want, flags]);
    if n < 0 {
        return Err(n);
    }
    let kind = i64::from_le_bytes(m[..8].try_into().unwrap());
    Ok((kind, m[8..8 + n as usize].to_vec()))
}

fn child(f: impl FnOnce()) -> i32 {
    // SAFETY: single-threaded; the child only runs `f`.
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
/// A child that is about to sleep in `f`: fork alone can take longer than any time to wait.
fn sleeper(f: impl FnOnce()) -> i32 {
    use std::io::{Read, Write};
    let (mut r, mut w) = std::io::pipe().unwrap();
    let pid = child(|| {
        w.write_all(b"x").unwrap();
        f();
    });
    r.read_exact(&mut [0]).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    pid
}
fn join(pid: i32) -> i32 {
    let mut st = 0;
    // SAFETY: plain call.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn semaphores() {
    let id = semget(0x51, 3, CREAT | EXCL | 0o600);
    assert!(id >= 0, "semget {id}");
    assert_eq!(semget(0x51, 3, CREAT | EXCL | 0o600), -EEXIST);
    assert_eq!(semget(0x51, 0, 0), id);
    assert_eq!(semget(0x51, 4, 0), -EINVAL);
    assert_eq!(semget(0x52, 1, 0), -ENOENT);
    assert_eq!(semctl(id, 0, 17, [5u16, 0, 7].as_ptr() as i64), 0); // SETALL
    let mut all = [9u16; 3];
    assert_eq!(semctl(id, 0, 13, all.as_mut_ptr() as i64), 0); // GETALL
    assert_eq!(all, [5, 0, 7]);
    assert_eq!(semctl(id, 1, 16, 40000), -ERANGE); // SETVAL
    assert_eq!(semctl(id, 3, 12, 0), -EINVAL);
    let mut ds = [0u64; 13];
    assert_eq!(semctl(id, 0, STAT, ds.as_mut_ptr() as i64), 0);
    // SEM_STAT, SEM_STAT_ANY take an index, and an id works as one
    let at = ds.as_mut_ptr() as i64;
    assert_eq!((semctl(id, 0, 18, at), semctl(id, 0, 20, at)), (id, id));
    assert_eq!((ds[0] as u32, ds[10]), (0x51, 3), "{ds:?}");
    assert_eq!(ds[2] >> 32 & 0o777, 0o600, "{ds:x?}");

    // all or nothing, one semaphore twice in one call
    let nb = NOWAIT as i16;
    assert_eq!(semop(id, &[(0, -2, 0), (1, -1, nb)]), -EAGAIN);
    assert_eq!(semop(id, &[(0, -2, 0), (0, -4, nb)]), -EAGAIN);
    assert_eq!(val(id, 0), 5);
    assert_eq!(
        semop(id, &[(0, -2, 0), (0, -3, 0), (0, 0, 0), (1, 1, 0)]),
        0
    );
    assert_eq!((val(id, 0), val(id, 1)), (0, 1));
    assert_eq!(semop(id, &[(3, 1, 0)]), -EFBIG);
    assert_eq!(semop(id, &[(2, 32767, 0)]), -ERANGE);

    // timeout
    let (t, ts, op) = (Instant::now(), [0i64, 50_000_000], [0i16, -1, 0]);
    let r = sys(220, [id, op.as_ptr() as i64, 1, ts.as_ptr() as i64, 0]);
    assert_eq!(r, -EAGAIN);
    assert!(
        t.elapsed() >= Duration::from_millis(45),
        "{:?}",
        t.elapsed()
    );

    // a child waits until we post; another one until the value is zero
    let c = child(|| assert_eq!(semop(id, &[(0, -1, 0)]), 0));
    until("GETNCNT", || semctl(id, 0, 14, 0) == 1);
    assert_eq!(semop(id, &[(0, 1, 0)]), 0);
    assert_eq!(join(c), 0);
    let c = child(|| assert_eq!(semop(id, &[(1, 0, 0)]), 0));
    until("GETZCNT", || semctl(id, 1, 15, 0) == 1);
    assert_eq!(semop(id, &[(1, -1, 0)]), 0);
    assert_eq!(join(c), 0);

    // SEM_UNDO: at exit, and when the holder is killed while another process waits
    assert_eq!(semctl(id, 0, 16, 1), 0);
    assert_eq!(
        join(child(|| assert_eq!(semop(id, &[(0, -1, UNDO)]), 0))),
        0
    );
    assert_eq!(val(id, 0), 1, "undo at exit");
    let holder = child(|| {
        assert_eq!(semop(id, &[(0, -1, UNDO)]), 0);
        // SAFETY: waits for the signal.
        unsafe { pause() };
    });
    until("holder", || val(id, 0) == 0);
    let c = child(|| assert_eq!(semop(id, &[(0, -1, 0)]), 0));
    until("waiter", || semctl(id, 0, 14, 0) == 1);
    // SAFETY: our child.
    unsafe { kill(holder, 9) };
    assert_eq!(join(holder), 9);
    assert_eq!(join(c), 0);

    // many processes, one lock
    assert_eq!(semctl(id, 0, 17, [1u16, 0, 0].as_ptr() as i64), 0);
    let all: Vec<i32> = (0..4)
        .map(|_| {
            child(|| {
                for _ in 0..200 {
                    assert_eq!(semop(id, &[(0, -1, UNDO)]), 0);
                    let v = val(id, 2);
                    assert_eq!(semctl(id, 2, 16, v + 1), 0);
                    assert_eq!(semop(id, &[(0, 1, UNDO)]), 0);
                }
            })
        })
        .collect();
    all.into_iter().for_each(|c| assert_eq!(join(c), 0));
    assert_eq!((val(id, 0), val(id, 2)), (1, 800));

    // removal wakes who waits
    let c = child(|| assert_eq!(semop(id, &[(1, -1, 0)]), -EIDRM));
    until("waiter", || semctl(id, 1, 14, 0) == 1);
    assert_eq!(semctl(id, 0, RMID, 0), 0);
    assert_eq!(join(c), 0);
    assert_eq!(semop(id, &[(0, 1, 0)]), -EINVAL);
    assert_eq!(semget(0x51, 0, 0), -ENOENT);
}

/// Far more queues at once than the 128 there were: stress-ng's msg holds over a thousand.
fn many_queues() {
    let ids: Vec<i64> = (0..1100).map(|_| sys(68, [0, 0o600, 0, 0, 0])).collect();
    assert!(ids.iter().all(|&id| id >= 0), "msgget: {:?}", ids.iter().find(|&&id| id < 0));
    let last = ids[ids.len() - 1];
    assert_eq!(snd(last, 1, b"far", 0), 0);
    assert_eq!(rcv(last, 64, 0, NOWAIT), Ok((1, b"far".to_vec())));
    // struct msginfo: msgmni is its fifth int, and what /proc says
    let mut info = [0i32; 8];
    assert!(sys(71, [0, 3, info.as_mut_ptr() as i64, 0, 0]) >= 0);
    let msgmni = std::fs::read_to_string("/proc/sys/kernel/msgmni").unwrap();
    assert_eq!(info[4].to_string(), msgmni.trim());
    for id in ids {
        assert_eq!(sys(71, [id, RMID, 0, 0, 0]), 0);
    }
}

fn messages() {
    let id = sys(68, [0x61, CREAT | 0o600, 0, 0, 0]);
    assert!(id >= 0, "msgget {id}");
    assert_eq!(sys(68, [0x61, CREAT | EXCL | 0o600, 0, 0, 0]), -EEXIST);
    assert_eq!(snd(id, 0, b"x", 0), -EINVAL);
    for (kind, text) in [(3, &b"three"[..]), (1, b"one"), (2, b""), (1, b"uno")] {
        assert_eq!(snd(id, kind, text, 0), 0);
    }
    assert_eq!(rcv(id, 64, 9, NOWAIT), Err(-ENOMSG));
    assert_eq!(rcv(id, 2, 1, 0), Err(-E2BIG));
    assert_eq!(rcv(id, 2, 1, 0o10000), Ok((1, b"on".to_vec()))); // MSG_NOERROR
    assert_eq!(rcv(id, 64, -2, 0), Ok((1, b"uno".to_vec())));
    assert_eq!(rcv(id, 64, 3, 0o20000), Ok((2, vec![]))); // MSG_EXCEPT
    assert_eq!(rcv(id, 64, 0, 0), Ok((3, b"three".to_vec())));

    // a receiver that waits, then a sender that waits for room
    let c = sleeper(|| assert_eq!(rcv(id, 64, 5, 0), Ok((5, b"late".to_vec()))));
    assert_eq!(snd(id, 4, b"other", 0), 0);
    assert_eq!(snd(id, 5, b"late", 0), 0);
    assert_eq!(join(c), 0);
    let big = [7u8; 8000];
    assert_eq!(snd(id, 1, &big, 0), 0);
    assert_eq!(snd(id, 1, &big, 0), 0);
    assert_eq!(snd(id, 1, &big, NOWAIT), -EAGAIN);
    assert_eq!(snd(id, 1, &[0; 9000], 0), -EINVAL);
    let c = sleeper(|| assert_eq!(snd(id, 6, &big, 0), 0));
    let mut ds = [0u64; 15];
    assert_eq!(sys(71, [id, STAT, ds.as_mut_ptr() as i64, 0, 0]), 0);
    let mut stat = |cmd| sys(71, [id, cmd, ds.as_mut_ptr() as i64, 0, 0]);
    assert_eq!((stat(11), stat(13)), (id, id)); // MSG_STAT, MSG_STAT_ANY
    assert_eq!((ds[9], ds[10], ds[11]), (16005, 3, 16384), "{ds:?}");
    assert_eq!(rcv(id, 8192, 1, 0), Ok((1, big.to_vec())));
    assert_eq!(join(c), 0);
    assert_eq!(rcv(id, 8192, 6, 0), Ok((6, big.to_vec())));

    let c = sleeper(|| assert_eq!(rcv(id, 64, 99, 0), Err(-EIDRM)));
    assert_eq!(sys(71, [id, RMID, 0, 0, 0]), 0);
    assert_eq!(join(c), 0);
    assert_eq!(snd(id, 1, b"x", 0), -EINVAL);
}

fn outlive() {
    let c = child(|| {
        let id = sys(29, [0x71, 8192, CREAT | 0o600, 0, 0]);
        let at = sys(30, [id, 0, 0, 0, 0]);
        assert!(at > 0, "shmat {at}");
        // SAFETY: the segment just attached.
        unsafe { *(at as *mut u64) = 4711 };
        assert!(semget(0x72, 1, CREAT | 0o600) >= 0);
    });
    assert_eq!(join(c), 0);
    let id = sys(29, [0x71, 0, 0, 0, 0]);
    assert!(id >= 0, "shmget {id}");
    let at = sys(30, [id, 0, 0, 0, 0]);
    assert!(at > 0, "shmat {at}");
    // SAFETY: the segment just attached.
    assert_eq!(unsafe { *(at as *const u64) }, 4711);
    assert_eq!(sys(67, [at, 0, 0, 0, 0]), 0);
    assert_eq!(sys(31, [id, RMID, 0, 0, 0]), 0);
    assert_eq!(sys(29, [0x71, 0, 0, 0, 0]), -ENOENT);
    assert_eq!(semctl(semget(0x72, 1, 0), 0, RMID, 0), 0);
}

/// (mode, segsz, lpid, nattch) of IPC_STAT.
fn shm_stat(id: i64) -> Result<(u32, u64, u32, u64), i64> {
    let mut d = [0u64; 14];
    match sys(31, [id, STAT, d.as_mut_ptr() as i64, 0, 0]) {
        0 => Ok(((d[2] >> 32) as u32, d[6], (d[10] >> 32) as u32, d[11])),
        e => Err(e),
    }
}

fn nattch(id: i64) -> u64 {
    shm_stat(id).expect("IPC_STAT").3
}

fn shared_memory() {
    const PAGE: i64 = 4096;
    const RDONLY: i64 = 0o10000;
    const RND: i64 = 0o20000;
    const REMAP: i64 = 0o40000;
    let id = sys(29, [0, 5000, CREAT | 0o600, 0, 0]);
    assert!(id >= 0, "shmget {id}");
    let at = |addr: i64, flags: i64| sys(30, [id, addr, flags, 0, 0]);
    let dt = |addr: i64| sys(67, [addr, 0, 0, 0, 0]);
    assert_eq!(shm_stat(id), Ok((0o600, 5000, 0, 0)));
    let mut d = [0u64; 14];
    let mut stat = |cmd| sys(31, [id, cmd, d.as_mut_ptr() as i64, 0, 0]);
    assert_eq!((stat(13), stat(15)), (id, id)); // SHM_STAT, SHM_STAT_ANY
    let a = at(0, 0);
    assert!(a > 0, "shmat {a}");
    // SAFETY: the segment just attached (two pages).
    let word = |a: i64| unsafe { &mut *(a as *mut u64) };
    *word(a + PAGE) = 77;
    // where the caller says
    assert_eq!(at(a, 0), -EINVAL);
    assert_eq!(at(a + 1, 0), -EINVAL);
    assert_eq!(at(0, REMAP), -EINVAL);
    assert_eq!(nattch(id), 1);
    let b = at(0, RDONLY);
    assert!(b > 0 && b != a, "second shmat {b}");
    assert_eq!((nattch(id), *word(b + PAGE)), (2, 77));
    assert_eq!(dt(b), 0);
    assert_eq!(dt(b), -EINVAL);
    assert_eq!(at(b + 123, RND), b);
    assert_eq!(at(b, REMAP), b);
    assert_eq!(nattch(id), 2);
    // munmap(2) counts too
    assert_eq!(sys(11, [b, 2 * PAGE, 0, 0, 0]), 0);
    assert_eq!(nattch(id), 1);

    // a child has it attached until it detaches or ends
    let c = child(|| {
        assert_eq!(nattch(id), 2);
        *word(a) = 5;
        assert_eq!(dt(a), 0);
        assert_eq!(nattch(id), 1);
        assert_eq!(dt(a), -EINVAL);
        assert!(at(0, 0) > 0);
        assert_eq!(nattch(id), 2);
    });
    let pid = c;
    assert_eq!(join(c), 0);
    assert_eq!(*word(a), 5);
    assert_eq!(shm_stat(id), Ok((0o600, 5000, pid as u32, 1)));
    // SAFETY: a child that waits for its signal.
    let c = child(|| unsafe {
        pause();
    });
    assert_eq!(nattch(id), 2);
    // SAFETY: our own child.
    unsafe { kill(c, 9) };
    join(c);
    assert_eq!(nattch(id), 1);
    // exec detaches
    let me = std::env::current_exe().unwrap();
    let s = std::process::Command::new(me).arg(id.to_string()).status();
    assert_eq!(s.unwrap().code(), Some(1));

    let list = std::fs::read_to_string("/proc/sysvipc/shm").unwrap();
    let id_text = id.to_string();
    let row = (list.lines())
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|r| r[1] == id_text)
        .expect("a line in /proc/sysvipc/shm");
    assert_eq!((row[2], row[3], row[6]), ("600", "5000", "1"));

    // other users: no
    let c = child(|| {
        assert_eq!(sys(105, [1000, 0, 0, 0, 0]), 0);
        assert_eq!(at(0, 0), -EACCES);
        assert_eq!(shm_stat(id), Err(-EACCES));
        assert_eq!(sys(31, [id, RMID, 0, 0, 0]), -EPERM);
    });
    assert_eq!(join(c), 0);

    // a removed segment stays until the last process has detached it
    assert_eq!(sys(31, [id, RMID, 0, 0, 0]), 0);
    assert_eq!(shm_stat(id).unwrap().0, 0o1600);
    let c = child(|| {
        let b = at(0, 0);
        assert!(b > 0, "shmat after IPC_RMID {b}");
        assert_eq!((*word(b + PAGE), nattch(id)), (77, 3));
    });
    assert_eq!(join(c), 0);
    assert_eq!(dt(a), 0);
    assert_eq!(shm_stat(id), Err(-EINVAL));
}

extern "C" fn nothing(_: i32) {}

/// A process is not shown asleep between kill() and the end of what the signal makes it do.
fn wakes() {
    const N: usize = 20;
    let id = sys(29, [0, 4096, CREAT | 0o600, 0, 0]);
    let asleep = |pid: i32| {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        s.rsplit_once(") ").unwrap().1.starts_with('S')
    };
    let kids: Vec<i32> = (0..N)
        .map(|_| {
            child(|| {
                // SAFETY: the handler does nothing.
                unsafe {
                    signal(10, nothing);
                    pause();
                }
                assert!(sys(30, [id, 0, 0, 0, 0]) > 0);
                // SAFETY: as before.
                unsafe { pause() };
            })
        })
        .collect();
    for want in [N as u64, 0] {
        for &k in &kids {
            until("asleep", || asleep(k));
        }
        for &k in &kids {
            // SAFETY: a child that waits for it.
            assert_eq!(unsafe { kill(k, 10) }, 0);
            if want > 0 {
                until("asleep again", || asleep(k));
            } else {
                assert_eq!(join(k), 0);
            }
        }
        assert_eq!(nattch(id), want);
    }
    assert_eq!(sys(31, [id, RMID, 0, 0, 0]), 0);
}

fn main() {
    if let Some(id) = std::env::args().nth(1) {
        std::process::exit(nattch(id.parse().unwrap()) as i32);
    }
    shared_memory();
    // in a child too: the objects then belong to a process that is not init
    semaphores();
    messages();
    many_queues();
    outlive();
    wakes();
    let c = child(|| {
        semaphores();
        messages();
        outlive();
        shared_memory();
    });
    assert_eq!(join(c), 0);
    println!("sysvipc OK");
}
