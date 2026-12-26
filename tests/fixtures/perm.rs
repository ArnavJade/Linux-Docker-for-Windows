// DAC permission checks (C1): as root build files/dirs with modes, drop to uid
// 1000 and check open/create/unlink/rename/sticky/chmod/chown/utimes/access/
// truncate/link/chdir/path-search results; then exec a set-uid-root copy of this binary.
// Also what /proc/PID/status and capget say of another process.
// Prints "perm OK".
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

unsafe extern "C" {
    fn setuid(u: u32) -> i32;
    fn setgid(g: u32) -> i32;
    fn setgroups(n: usize, g: *const u32) -> i32;
    fn fork() -> i32;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn chown(p: *const i8, u: u32, g: u32) -> i32;
    fn access(p: *const i8, m: i32) -> i32;
    fn utimensat(d: i32, p: *const i8, t: *const [i64; 4], f: i32) -> i32;
    fn truncate(p: *const i8, l: i64) -> i32;
    fn link(a: *const i8, b: *const i8) -> i32;
    fn chdir(p: *const i8) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn execv(p: *const i8, argv: *const *const i8) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn raise(sig: i32) -> i32;
}

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

const EPERM: i32 = 1;
const EACCES: i32 = 13;

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// errno of a libc call returning -1, or 0.
fn e(r: i32) -> i32 {
    if r == 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap()
    }
}

fn io<T>(r: std::io::Result<T>) -> i32 {
    r.map(|_| 0).unwrap_or_else(|e| e.raw_os_error().unwrap())
}

fn mode(p: &str, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

/// Credentials belong to the thread: a raw system call changes the caller only, the C
/// library's setuid changes all.
fn per_thread() {
    use std::sync::mpsc::channel;
    // SAFETY: raw calls on ids and one capability header.
    let euid = || unsafe { syscall(107) };
    let seteuid = |u: i64| unsafe { syscall(117, -1i64, u, -1i64) };
    let cap_eff = || unsafe {
        let (hdr, mut caps) = ([0x2008_0522u32, 0], [0u32; 6]);
        assert_eq!(syscall(125, &hdr, &mut caps), 0);
        caps[0]
    };
    // the file system ids too, and /proc/thread-self/status shows the thread's own
    std::thread::spawn(|| {
        // SAFETY: setfsuid and setfsgid with numbers only.
        unsafe {
            syscall(122, 65534);
            syscall(123, 65534);
        }
        assert_eq!(status("thread-self", &["Uid", "Gid"]), [
            "Uid:\t0\t0\t0\t65534",
            "Gid:\t0\t0\t0\t65534"
        ]);
        assert_eq!(status("self", &["Uid", "Gid"]), ["Uid:\t0\t0\t0\t0", "Gid:\t0\t0\t0\t0"]);
    })
    .join()
    .unwrap();
    let (go, gone) = channel::<()>();
    let (report, reports) = channel::<(i64, bool)>();
    // there before the change: it keeps its own
    let bystander = std::thread::spawn(move || {
        while gone.recv().is_ok() {
            report.send((euid(), fs::read("/tmp/p/secret").is_ok())).unwrap();
        }
    });
    let ask = || {
        go.send(()).unwrap();
        reports.recv().unwrap()
    };
    let (changed, wait_changed) = channel::<()>();
    let (checked, wait_checked) = channel::<()>();
    let other = std::thread::spawn(move || {
        assert_eq!(seteuid(1000), 0);
        assert_eq!((euid(), cap_eff()), (1000, 0));
        assert_eq!(io(fs::read("/tmp/p/secret")), EACCES);
        // the process's ids are the main thread's
        let status = fs::read_to_string("/proc/self/status").unwrap();
        assert!(status.contains("Uid:\t0\t0\t0\t0"), "{status}");
        // a thread and a process started from here take after this thread
        std::thread::spawn(move || {
            assert_eq!(euid(), 1000);
            fs::write("/tmp/sticky/by-thread", b"x").unwrap();
        })
        .join()
        .unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata("/tmp/sticky/by-thread").unwrap().uid(), 1000);
        // SAFETY: the child only reads its id and exits.
        unsafe {
            let pid = syscall(57);
            if pid == 0 {
                syscall(231, (euid() != 1000) as i64);
            }
            let mut st = -1i32;
            assert_eq!((syscall(61, pid, &mut st, 0, 0), st), (pid, 0));
        }
        changed.send(()).unwrap();
        wait_checked.recv().unwrap();
        assert_eq!(seteuid(0), 0);
        assert_eq!(io(fs::read("/tmp/p/secret")), 0);
    });
    wait_changed.recv().unwrap();
    assert_eq!(euid(), 0);
    assert_ne!(cap_eff(), 0);
    assert_eq!(io(fs::read("/tmp/p/secret")), 0);
    assert_eq!(ask(), (0, true));
    checked.send(()).unwrap();
    other.join().unwrap();
    fs::remove_file("/tmp/sticky/by-thread").unwrap();
    // SAFETY: the C library's broadcast to every thread.
    assert_eq!(unsafe { setuid(1000) }, 0);
    assert_eq!((euid(), ask()), (1000, (1000, false)));
    drop(go);
    bystander.join().unwrap();
}

/// The lines of /proc/`who`/status that begin with one of `names`.
fn status(who: &str, names: &[&str]) -> Vec<String> {
    let all = fs::read_to_string(format!("/proc/{who}/status")).unwrap();
    let mine = |l: &&str| names.iter().any(|n| l.starts_with(n));
    all.lines().filter(mine).map(|l| l.trim_end().to_string()).collect()
}

/// Runs `f` in a child, then `look` with its pid while it waits.
fn beside(f: impl FnOnce(), look: impl FnOnce(i64)) {
    let (mut to, mut from) = ([0i32; 2], [0i32; 2]);
    let mut b = 0u8;
    // SAFETY: pipes and one byte of our own; the child ends in `exit`.
    unsafe {
        assert_eq!((syscall(22, &mut to), syscall(22, &mut from)), (0, 0));
        let pid = fork() as i64;
        if pid == 0 {
            syscall(3, to[1] as i64);
            f();
            assert_eq!(syscall(1, from[1] as i64, &b, 1i64), 1);
            syscall(0, to[0] as i64, &mut b, 1i64); // until the parent has looked
            std::process::exit(0);
        }
        syscall(3, from[1] as i64);
        assert_eq!(syscall(0, from[0] as i64, &mut b, 1i64), 1, "the child failed");
        look(pid);
        let mut st = 1i32;
        for fd in [to[0], to[1], from[0]] {
            syscall(3, fd as i64);
        }
        assert_eq!((syscall(61, pid, &mut st, 0, 0), st), (pid, 0));
    }
}

extern "C" fn nothing(_: i32) {}

/// Anyone may read the status of a process. `jcmd` and `jstack` do: they send SIGQUIT to a JVM
/// that has a handler for it only.
fn seen_by_others() {
    const QUIT: i32 = 3;
    const USR1: i32 = 10;
    const USR2: i32 = 12;
    const WINCH: i32 = 28;
    const BIND: u32 = 1 << 10;
    const KILL: u32 = 1 << 5;
    let bit = |sig: i32| 1u64 << (sig - 1);
    let on = |sig, handler, flags| {
        let a = SigAction { handler, mask: [0; 16], flags, restorer: 0 };
        // SAFETY: a valid struct, and a handler that does nothing.
        assert_eq!(unsafe { sigaction(sig, &a, std::ptr::null_mut()) }, 0);
    };
    let sigs = |who: &str| {
        let hex = |l: &String| u64::from_str_radix(&l[8..], 16).unwrap();
        status(who, &["SigBlk", "SigIgn", "SigCgt"]).iter().map(hex).collect::<Vec<_>>()
    };
    let some = bit(QUIT) | bit(USR1) | bit(USR2) | bit(WINCH);
    let handler = nothing as extern "C" fn(i32) as usize;
    let inherited = ["Uid", "Gid", "Groups", "SigBlk", "SigIgn", "SigCgt", "Cap", "NoNewPrivs"];

    // a child is as its parent from the first moment on
    on(QUIT, handler, 0);
    on(USR2, 1, 0);
    let me = status("self", &inherited);
    beside(|| {}, |pid| assert_eq!(status(&pid.to_string(), &inherited), me));

    let bounds = status("self", &["CapBnd"]);
    let change = || {
        on(QUIT, 0, 0);
        on(USR1, handler, 0);
        on(WINCH, handler, 0x8000_0000u32 as i32); // SA_RESETHAND
        let set = bit(USR1);
        let (hdr, mut caps) = ([0x2008_0522u32, 0], [0u32; 6]);
        // SAFETY: raw calls on this process's own ids, capabilities and signals.
        unsafe {
            assert_eq!(raise(WINCH), 0);
            assert_eq!(syscall(14, 0, &set, 0, 8), 0);
            assert_eq!(syscall(116, 2, &[7u32, 8]), 0);
            assert_eq!(syscall(119, 11, 12, 13), 0);
            assert_eq!(syscall(157, 8 /* PR_SET_KEEPCAPS */, 1, 0, 0, 0), 0);
            assert_eq!(syscall(117, 1001, 1002, 1003), 0);
            caps[..3].copy_from_slice(&[BIND | 1 << 7, BIND | KILL | 1 << 7, BIND]);
            assert_eq!(syscall(126, &hdr, &caps), 0);
            assert_eq!(syscall(157, 47, 2 /* RAISE */, 10, 0, 0), 0);
            assert_eq!(syscall(122, 1004), 1002); // setfsuid, with CAP_SETUID
            caps[..2].copy_from_slice(&[BIND, BIND | KILL]);
            assert_eq!(syscall(126, &hdr, &caps), 0);
        }
    };
    beside(change, |pid| {
        let who = pid.to_string();
        assert_eq!(status(&who, &["Uid", "Gid", "Groups"]), [
            "Uid:\t1001\t1002\t1003\t1004",
            "Gid:\t11\t12\t13\t12",
            "Groups:\t7 8"
        ]);
        assert_eq!(status(&who, &["CapInh", "CapPrm", "CapEff", "CapAmb"]), [
            "CapInh:\t0000000000000400",
            "CapPrm:\t0000000000000420",
            "CapEff:\t0000000000000400",
            "CapAmb:\t0000000000000400"
        ]);
        assert_eq!(status(&who, &["CapBnd"]), bounds);
        let shown: Vec<u64> = sigs(&who).iter().map(|s| s & some).collect();
        assert_eq!(shown, [bit(USR1), bit(USR2), bit(USR1)]);
        let (hdr, mut caps) = ([0x2008_0522u32, pid as u32], [0u32; 6]);
        // SAFETY: a header and room for what it asks for.
        assert_eq!(unsafe { syscall(125, &hdr, &mut caps) }, 0);
        assert_eq!(caps, [BIND, BIND | KILL, BIND, 0, 0, 0]);
    });
    on(QUIT, 0, 0);
    on(USR2, 0, 0);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("suid") {
        // exec'd as uid 1000 from a set-uid-root file
        assert_eq!(unsafe { (getuid(), geteuid()) }, (1000, 0));
        println!("perm OK");
        return;
    }
    // --- as root ---
    let _ = fs::remove_dir_all("/tmp/p");
    let _ = fs::remove_dir_all("/tmp/sticky");
    fs::create_dir_all("/tmp/p/noexec").unwrap();
    fs::create_dir_all("/tmp/sticky").unwrap();
    for (f, m) in [("/tmp/p/secret", 0o600), ("/tmp/p/pub", 0o644), ("/tmp/p/own", 0o600)] {
        fs::write(f, b"x").unwrap();
        mode(f, m);
    }
    fs::write("/tmp/sticky/rootfile", b"x").unwrap();
    mode("/tmp/sticky/rootfile", 0o666);
    fs::write("/tmp/p/noexec/f", b"x").unwrap();
    mode("/tmp/p/noexec/f", 0o644);
    mode("/tmp/sticky", 0o1777);
    mode("/tmp/p", 0o755);
    mode("/tmp/p/noexec", 0o700);
    assert_eq!(unsafe { chown(c("/tmp/p/own").as_ptr(), 1000, 1000) }, 0);
    // C7: set-gid directory: new entries get its group, new dirs inherit S_ISGID
    use std::os::unix::fs::MetadataExt;
    fs::create_dir_all("/tmp/p/sg").unwrap();
    assert_eq!(unsafe { chown(c("/tmp/p/sg").as_ptr(), 0, 50) }, 0);
    mode("/tmp/p/sg", 0o2775);
    fs::write("/tmp/p/sg/f", b"x").unwrap();
    fs::create_dir("/tmp/p/sg/d").unwrap();
    assert_eq!(fs::metadata("/tmp/p/sg/f").unwrap().gid(), 50);
    let d = fs::metadata("/tmp/p/sg/d").unwrap();
    assert_eq!((d.gid(), d.mode() & 0o2000), (50, 0o2000));
    // root: reads anything, but X_OK needs some x bit
    assert_eq!(io(fs::read("/tmp/p/secret")), 0);
    assert_eq!(e(unsafe { access(c("/tmp/p/pub").as_ptr(), 1) }), EACCES);
    // set-uid-root copy of this binary for the exec test
    let me = fs::read_link("/proc/self/exe").unwrap();
    fs::copy(&me, "/tmp/suid").unwrap();
    mode("/tmp/suid", 0o4755);

    // setpriv (redis, couchdb images): uid first, kept capabilities raised again, then gid
    unsafe {
        let pid = syscall(57);
        if pid == 0 {
            assert_eq!(syscall(157, 27 /* PR_GET_SECUREBITS */, 0, 0, 0, 0), 0);
            assert_eq!(syscall(157, 8 /* PR_SET_KEEPCAPS */, 1, 0, 0, 0), 0);
            let (hdr, mut caps) = ([0x2008_0522u32, 0], [0u32; 6]);
            assert_eq!(syscall(125, &hdr, &mut caps), 0);
            assert_eq!(syscall(117, 999, 999, 999), 0);
            assert_eq!(syscall(119, 999, 999, 999), -1, "effective set must be empty now");
            assert_eq!(syscall(126, &hdr, &caps), 0);
            assert_eq!(syscall(119, 999, 999, 999), 0);
            assert_eq!(syscall(116, 0, 0), 0);
            std::process::exit(0);
        }
        let mut st = 1i32;
        assert_eq!((syscall(61, pid, &mut st, 0, 0), st), (pid, 0));
    }

    // in a child, which keeps its changes of ids to itself (fork, not the raw call: the C
    // library has to know that it is another thread)
    unsafe {
        let pid = fork();
        if pid == 0 {
            per_thread();
            std::process::exit(0);
        }
        let mut st = 1i32;
        assert_eq!((syscall(61, pid, &mut st, 0, 0), st as i64), (pid as i64, 0));
    }

    seen_by_others();

    // --- drop to uid/gid 1000 ---
    unsafe {
        assert_eq!(setgroups(0, std::ptr::null()), 0);
        assert_eq!(setgid(1000), 0);
        assert_eq!(setuid(1000), 0);
    }
    assert_eq!(io(fs::read("/tmp/p/secret")), EACCES);
    assert_eq!(io(fs::read("/tmp/p/pub")), 0);
    assert_eq!(io(fs::OpenOptions::new().write(true).open("/tmp/p/pub")), EACCES);
    assert_eq!(io(fs::write("/tmp/p/new", b"x")), EACCES); // dir 0755 root
    assert_eq!(io(fs::create_dir("/tmp/p/d")), EACCES);
    assert_eq!(io(fs::remove_file("/tmp/p/pub")), EACCES);
    assert_eq!(io(fs::rename("/tmp/p/own", "/tmp/sticky/own")), EACCES); // source dir
    // sticky /tmp-like dir: create and rename own files, not delete others'
    let mine = fs::OpenOptions::new().write(true).create(true).mode(0o644).open("/tmp/sticky/mine");
    assert_eq!(io(mine), 0);
    assert_eq!(io(fs::rename("/tmp/sticky/mine", "/tmp/sticky/mine2")), 0);
    assert_eq!(io(fs::remove_file("/tmp/sticky/rootfile")), EPERM);
    assert_eq!(io(fs::rename("/tmp/sticky/mine2", "/tmp/sticky/rootfile")), EPERM);
    assert_eq!(io(fs::remove_file("/tmp/sticky/mine2")), 0);
    // ownership
    assert_eq!(io(fs::set_permissions("/tmp/p/pub", fs::Permissions::from_mode(0o666))), EPERM);
    assert_eq!(io(fs::set_permissions("/tmp/p/own", fs::Permissions::from_mode(0o640))), 0);
    assert_eq!(e(unsafe { chown(c("/tmp/p/own").as_ptr(), 0, u32::MAX) }), EPERM);
    assert_eq!(e(unsafe { chown(c("/tmp/p/own").as_ptr(), u32::MAX, 1000) }), 0);
    assert_eq!(e(unsafe { chown(c("/tmp/p/own").as_ptr(), u32::MAX, 0) }), EPERM);
    let now = [0i64, (1 << 30) - 1, 0, (1 << 30) - 1]; // UTIME_NOW x2
    let explicit = [5i64, 0, 5, 0];
    assert_eq!(e(unsafe { utimensat(-100, c("/tmp/p/pub").as_ptr(), &now, 0) }), EACCES);
    assert_eq!(e(unsafe { utimensat(-100, c("/tmp/p/own").as_ptr(), &explicit, 0) }), 0);
    assert_eq!(e(unsafe { utimensat(-100, c("/tmp/sticky/rootfile").as_ptr(), &now, 0) }), 0);
    assert_eq!(e(unsafe { utimensat(-100, c("/tmp/sticky/rootfile").as_ptr(), &explicit, 0) }), EPERM);
    // access / truncate / link / chdir
    assert_eq!(e(unsafe { access(c("/tmp/p/secret").as_ptr(), 4) }), EACCES);
    assert_eq!(e(unsafe { access(c("/tmp/p/pub").as_ptr(), 4) }), 0);
    assert_eq!(e(unsafe { access(c("/tmp/p/pub").as_ptr(), 2) }), EACCES);
    assert_eq!(e(unsafe { truncate(c("/tmp/p/pub").as_ptr(), 0) }), EACCES);
    let l = unsafe { link(c("/tmp/p/secret").as_ptr(), c("/tmp/sticky/l").as_ptr()) };
    assert_eq!(e(l), EPERM); // fs.protected_hardlinks
    assert_eq!(e(unsafe { chdir(c("/tmp/p/noexec").as_ptr()) }), EACCES);
    // search (x) on every directory walked: a 0644 file in a 0700 root dir
    assert_eq!(io(fs::read("/tmp/p/noexec/f")), EACCES);
    assert_eq!(io(fs::metadata("/tmp/p/noexec/f")), EACCES);
    assert_eq!(io(fs::read("/tmp/p/../p/pub")), 0);
    // virtual /dev and /proc lookups as non-root (once deadlocked: cred lock held
    // across the walk while proc_info() locked it again)
    assert_eq!(io(fs::write("/dev/null", b"x")), 0);
    assert_eq!(io(fs::read("/proc/self/status")), 0);
    // set-uid exec: euid 0 again, real uid stays 1000
    let (p, a) = (c("/tmp/suid"), c("suid"));
    let argv = [p.as_ptr(), a.as_ptr(), std::ptr::null()];
    unsafe { execv(p.as_ptr(), argv.as_ptr()) };
    panic!("execv: {}", std::io::Error::last_os_error());
}
