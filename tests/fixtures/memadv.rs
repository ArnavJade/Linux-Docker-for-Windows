// Memory-syscall semantics fixture: madvise (DONTNEED zeroes anon pages without
// needing PROT_WRITE, re-reads private file pages, keeps shared contents, EINVAL /
// ENOMEM), mprotect(PROT_EXEC) on data, mincore, mlock*, msync, and what /proc says of the
// memory (smaps, smaps_rollup, for this process and another).
// Prints "memadv OK" (exit 0).
use std::ffi::c_char;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

const PROT_R: i32 = 1;
const PROT_RW: i32 = 3;
const PROT_RX: i32 = 5;
const MAP_PRIVATE: i32 = 2;
const MAP_SHARED: i32 = 1;
const MAP_ANON: i32 = 0x20;
const MADV_DONTNEED: i32 = 4;
const MADV_FREE: i32 = 8;
const PG: usize = 4096;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn madvise(addr: *mut u8, len: usize, advice: i32) -> i32;
    fn open(path: *const c_char, flags: i32, ...) -> i32;
    fn pwrite(fd: i32, buf: *const u8, n: usize, off: i64) -> isize;
    fn close(fd: i32) -> i32;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
    fn mincore(addr: *mut u8, len: usize, vec: *mut u8) -> i32;
    fn mlock(addr: *mut u8, len: usize) -> i32;
    fn munlock(addr: *mut u8, len: usize) -> i32;
    fn mlockall(flags: i32) -> i32;
    fn munlockall() -> i32;
    fn access(path: *const c_char, mode: i32) -> i32;
    fn msync(addr: *mut u8, len: usize, flags: i32) -> i32;
    fn syscall(nr: i64, ...) -> i64;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn getpid() -> i32;
    fn _exit(code: i32) -> !;
    fn __errno_location() -> *mut i32;
}

fn errno() -> i32 {
    // SAFETY: musl's per-thread errno.
    unsafe { *__errno_location() }
}

fn map(len: usize, prot: i32, flags: i32, fd: i32) -> *mut u8 {
    // SAFETY: fresh mapping chosen by the kernel.
    let p = unsafe { mmap(std::ptr::null_mut(), len, prot, flags, fd, 0) };
    assert!(p as isize != -1, "mmap errno {}", errno());
    p
}

fn at(p: *mut u8, off: usize) -> u8 {
    // SAFETY: callers pass offsets inside readable mappings.
    unsafe { p.add(off).read_volatile() }
}

fn fill(p: *mut u8, n: usize, v: u8) {
    // SAFETY: callers pass writable mappings of at least n bytes.
    unsafe { std::ptr::write_bytes(p, v, n) }
}

fn madv(p: *mut u8, n: usize, a: i32) -> Result<(), i32> {
    // SAFETY: madvise only inspects the range.
    if unsafe { madvise(p, n, a) } == 0 { Ok(()) } else { Err(errno()) }
}

fn madvise_checks() {
    // anon private: zeroed, also when read-only; neighbours untouched
    let a = map(4 * PG, PROT_RW, MAP_PRIVATE | MAP_ANON, -1);
    fill(a, 4 * PG, 0x5A);
    // SAFETY: own mapping.
    assert_eq!(unsafe { mprotect(a, 4 * PG, PROT_R) }, 0);
    madv(unsafe { a.add(PG) }, 2 * PG, MADV_DONTNEED).unwrap();
    assert_eq!((at(a, 0), at(a, PG), at(a, 3 * PG - 1), at(a, 3 * PG)), (0x5A, 0, 0, 0x5A));
    // a length that is not a page multiple covers the whole last page
    // SAFETY: own mapping.
    assert_eq!(unsafe { mprotect(a, 4 * PG, PROT_RW) }, 0);
    fill(a, 4 * PG, 0x5A);
    madv(a, 10, MADV_DONTNEED).unwrap();
    assert_eq!((at(a, PG - 1), at(a, PG)), (0, 0x5A));
    madv(a, 4 * PG, MADV_FREE).unwrap();
    // unknown advice / misaligned / unmapped
    assert_eq!(madv(a, PG, 77), Err(22));
    assert_eq!(madv(unsafe { a.add(1) }, PG, MADV_DONTNEED), Err(22));
    // SAFETY: own mapping.
    assert_eq!(unsafe { munmap(a.add(3 * PG), PG) }, 0);
    assert_eq!(madv(a, 4 * PG, MADV_DONTNEED), Err(12));
    assert_eq!(madv(a, 4 * PG, 0), Err(12));

    // private file mapping: DONTNEED drops private changes, re-reads the file
    // SAFETY: plain libc calls with valid arguments.
    let fd = unsafe { open(c"/tmp/memadv".as_ptr(), 0o102, 0o644) }; // O_RDWR|O_CREAT
    assert!(fd >= 0);
    let data: Vec<u8> = (0..2 * PG).map(|i| (i % 251) as u8).collect();
    // SAFETY: as above.
    assert_eq!(unsafe { pwrite(fd, data.as_ptr(), data.len(), 0) }, data.len() as isize);
    let f = map(2 * PG, PROT_RW, MAP_PRIVATE, fd);
    fill(f, 2 * PG, 0xEE);
    madv(unsafe { f.add(PG) }, PG, MADV_DONTNEED).unwrap();
    assert_eq!((at(f, 0), at(f, PG + 7), at(f, PG + 300)), (0xEE, data[PG + 7], data[PG + 300]));

    // shared mapping: contents survive DONTNEED
    let s = map(PG, PROT_RW, MAP_SHARED, fd);
    fill(s, 16, 0x33);
    madv(s, PG, MADV_DONTNEED).unwrap();
    assert_eq!(at(s, 15), 0x33);
    // SAFETY: as above.
    unsafe { close(fd) };
}

fn mprotect_checks() {
    // data that decodes as `syscall` is not patched by mprotect(PROT_EXEC) (D-G4)
    let d = map(PG, PROT_RW, MAP_PRIVATE | MAP_ANON, -1);
    for i in 0..PG {
        // SAFETY: inside the fresh page.
        unsafe { d.add(i).write([0x0F, 0x05][i % 2]) };
    }
    // SAFETY: own mapping.
    assert_eq!(unsafe { mprotect(d, PG, PROT_RX) }, 0);
    assert!((0..PG).all(|i| at(d, i) == [0x0F, 0x05][i % 2]), "data patched");

    // a thread keeps calling code in an executable page while the range around it is
    // made executable again and again: it must never lose X (D-G5)
    let c = map(2 * PG, PROT_RW, MAP_PRIVATE | MAP_ANON, -1);
    let code = [0xB8, 42, 0, 0, 0, 0xC3]; // mov eax, 42; ret
    // SAFETY: inside the fresh mapping.
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), c, code.len()) };
    // SAFETY: own mapping.
    assert_eq!(unsafe { mprotect(c, PG, PROT_RX) }, 0);
    static STOP: AtomicBool = AtomicBool::new(false);
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let addr = c as usize;
    let t = std::thread::spawn(move || {
        // SAFETY: the page holds the function above and stays executable.
        let f: extern "C" fn() -> i32 = unsafe { std::mem::transmute(addr) };
        while !STOP.load(SeqCst) {
            assert_eq!(f(), 42);
            CALLS.fetch_add(1, SeqCst);
        }
    });
    while CALLS.load(SeqCst) == 0 {
        std::thread::yield_now();
    }
    for _ in 0..2000 {
        // SAFETY: own mapping.
        unsafe {
            assert_eq!(mprotect(c, 2 * PG, 7), 0); // RWX over an executing page
            assert_eq!(mprotect(c.add(PG), PG, PROT_RW), 0);
            assert_eq!(mprotect(c, PG, PROT_RX), 0);
        }
    }
    STOP.store(true, SeqCst);
    t.join().unwrap();
    // unmapped part of the range: ENOMEM
    // SAFETY: own mappings.
    unsafe {
        assert_eq!(munmap(c.add(PG), PG), 0);
        assert_eq!(mprotect(c, 2 * PG, PROT_R), -1);
    }
    assert_eq!(errno(), 12);
}

fn rc(r: i32) -> Result<(), i32> {
    if r == 0 { Ok(()) } else { Err(errno()) }
}

fn mincore_mlock_msync_checks() {
    let a = map(4 * PG, PROT_RW, MAP_PRIVATE | MAP_ANON, -1);
    fill(a, 4 * PG, 1);
    let mut v = [9u8; 4];
    // SAFETY (whole block): libc calls on our own mappings and buffers.
    unsafe {
        rc(mincore(a, 4 * PG, v.as_mut_ptr())).unwrap();
        assert_eq!(v, [1; 4], "mincore vector");
        assert_eq!(rc(mincore(a.add(1), PG, v.as_mut_ptr())), Err(22));
        rc(mlock(a.add(5), PG)).unwrap(); // unaligned start is fine for mlock
        rc(munlock(a, 4 * PG)).unwrap();
        rc(mlockall(3)).unwrap(); // MCL_CURRENT | MCL_FUTURE
        assert_eq!(rc(mlockall(0)), Err(22));
        rc(munlockall()).unwrap();
        // msync of a shared file mapping reaches the file
        let fd = open(c"/tmp/msync".as_ptr(), 0o102, 0o644);
        assert!(fd >= 0);
        assert_eq!(pwrite(fd, [0u8; 4096].as_ptr(), 4096, 0), 4096);
        let s = map(PG, PROT_RW, MAP_SHARED, fd);
        fill(s, 8, 0x77);
        rc(msync(s, PG, 4)).unwrap(); // MS_SYNC
        rc(msync(s, PG, 2)).unwrap(); // MS_INVALIDATE
        let mut b = [0u8; 8];
        assert_eq!(pread(fd, b.as_mut_ptr(), 8, 0), 8);
        assert_eq!(b, [0x77; 8]);
        assert_eq!(rc(msync(s, PG, 5)), Err(22)); // MS_ASYNC | MS_SYNC
        assert_eq!(rc(msync(s, PG, 8)), Err(22));
        rc(msync(a, PG, 4)).unwrap(); // private: nothing to do
        // unmapped parts: ENOMEM
        assert_eq!(munmap(a.add(2 * PG), PG), 0);
        assert_eq!(rc(mincore(a, 4 * PG, v.as_mut_ptr())), Err(12));
        assert_eq!(rc(mlock(a, 4 * PG)), Err(12));
        assert_eq!(rc(msync(a, 4 * PG, 4)), Err(12));
        close(fd);
    }
}

/// A syscall reading a path from a page another thread unmaps and remaps meanwhile
/// gets EFAULT/ENOENT; the process must not die (D-G13).
fn unmap_race_checks() {
    static STOP: AtomicBool = AtomicBool::new(false);
    let p = map(PG, PROT_RW, MAP_PRIVATE | MAP_ANON, -1) as usize;
    let t = std::thread::spawn(move || {
        while !STOP.load(SeqCst) {
            // SAFETY: toggles our own page; MAP_FIXED re-creates it in place.
            unsafe {
                munmap(p as *mut u8, PG);
                let q = mmap(p as *mut u8, PG, PROT_RW, MAP_PRIVATE | MAP_ANON | 0x10, -1, 0);
                assert_eq!(q as usize, p);
                std::ptr::write_bytes(q, b'x', PG - 1);
            }
        }
    });
    // Host code fills these buffers (a /proc file, getrandom, getdents64): it must
    // copy fault-tolerantly, not through a borrow of guest memory.
    // SAFETY: NUL-terminated literal paths.
    let (pf, df) = unsafe {
        (
            open(c"/proc/self/status".as_ptr(), 0),
            open(c"/".as_ptr(), 0o200000), // O_DIRECTORY
        )
    };
    assert!(pf >= 0 && df >= 0);
    let mut efault = 0;
    for i in 0..20000 {
        // SAFETY: the buffer may be unmapped: the call must return EFAULT, not crash.
        let r = unsafe {
            match i % 4 {
                0 => access(p as *const c_char, 0) as i64,
                1 => pread(pf, p as *mut u8, PG, 0) as i64,
                2 => syscall(318, p as i64, PG as i64, 0i64), // getrandom
                _ => {
                    syscall(8, df as i64, 0i64, 0i64); // lseek(df, 0, SEEK_SET)
                    syscall(217, df as i64, p as i64, PG as i64) // getdents64
                }
            }
        };
        if r < 0 && errno() == 14 {
            efault += 1;
        }
    }
    // SAFETY: our own fds.
    unsafe {
        close(pf);
        close(df);
    }
    STOP.store(true, SeqCst);
    t.join().unwrap();
    let _ = efault;
}

/// F48: the heap can grow by a large step (no stub pages right above the break).
fn brk_growth() {
    // SAFETY: brk(0) queries; growth/shrink of our own heap; the new range is RW.
    unsafe {
        let cur = syscall(12, 0i64);
        let want = cur + (64 << 20);
        assert_eq!(syscall(12, want), want, "brk +64 MiB failed");
        std::ptr::write_bytes((want - 4096) as *mut u8, 7, 4096);
        assert_eq!(syscall(12, cur), cur);
    }
}

/// The names of a part of smaps and their numbers in kB.
fn kib(part: &str) -> Vec<(&str, u64)> {
    part.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let name = w.next()?.strip_suffix(':')?;
            // ProtectionKey is only there on processors that have keys
            (name != "ProtectionKey").then(|| (name, w.next().and_then(|n| n.parse().ok()).unwrap_or(0)))
        })
        .collect()
}

const SMAPS: &str = "Size KernelPageSize MMUPageSize Rss Pss Pss_Dirty Shared_Clean Shared_Dirty Private_Clean \
    Private_Dirty Referenced Anonymous KSM LazyFree AnonHugePages ShmemPmdMapped FilePmdMapped Shared_Hugetlb \
    Private_Hugetlb Swap SwapPss Locked THPeligible VmFlags";
const ROLLUP: &str = "Rss Pss Pss_Dirty Pss_Anon Pss_File Pss_Shmem Shared_Clean Shared_Dirty Private_Clean \
    Private_Dirty Referenced Anonymous KSM LazyFree AnonHugePages ShmemPmdMapped FilePmdMapped Shared_Hugetlb \
    Private_Hugetlb Swap SwapPss Locked";

/// smaps and smaps_rollup of a process: Linux's lines, and sums that fit. Its rollup.
fn memory_of(who: &str) -> std::collections::HashMap<String, u64> {
    let text = |f: &str| std::fs::read_to_string(format!("/proc/{who}/{f}")).unwrap();
    let smaps = text("smaps");
    let mut parts = 0;
    // each mapping: its line, as in maps, and then the numbers
    for part in smaps.split_inclusive("VmFlags:") {
        let names: Vec<&str> = kib(part).iter().map(|n| n.0).filter(|&n| n != "VmFlags").collect();
        if !names.is_empty() {
            assert_eq!(names.join(" ") + " VmFlags", SMAPS, "{who}");
            parts += 1;
        }
    }
    assert!(parts > 3 && smaps.contains("[stack]"), "{who}: {parts}");

    let rollup = text("smaps_rollup");
    let (head, rest) = rollup.split_once('\n').unwrap();
    assert!(head.contains(" ---p 00000000 00:00 0 ") && head.ends_with(" [rollup]"), "{head}");
    let lines = kib(rest);
    assert_eq!(lines.iter().map(|n| n.0).collect::<Vec<_>>().join(" "), ROLLUP, "{who}");
    let n: std::collections::HashMap<String, u64> = lines.iter().map(|&(k, v)| (k.into(), v)).collect();
    let of = |names: &[&str]| names.iter().map(|k| n[*k]).sum::<u64>();
    assert_eq!(of(&["Rss"]), of(&["Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty"]), "{rollup}");
    assert!(n["Pss"] > 0 && n["Pss"] <= n["Rss"], "{rollup}");
    assert!(of(&["Pss_Anon", "Pss_File", "Pss_Shmem"]).abs_diff(n["Pss"]) <= 3, "{rollup}");
    n
}

/// What ps, redis and monitoring agents read of a process; every process shows the network
/// of the container; filebeat asks /proc/sys for the machine.
fn proc_files() {
    let before = memory_of("self");
    let dirt = map(4 << 20, PROT_RW, MAP_PRIVATE | MAP_ANON, -1);
    fill(dirt, 4 << 20, 1);
    let after = memory_of("self");
    for k in ["Rss", "Private_Dirty", "Anonymous"] {
        assert!(after[k] >= before[k] + 3900, "{k}: {} then {}", before[k], after[k]);
    }
    // SAFETY: the mapping above, not used afterwards.
    assert_eq!(unsafe { munmap(dirt, 4 << 20) }, 0);

    let (mut go, mut status, me) = ([0; 2], 0, unsafe { getpid() });
    // SAFETY: room for two descriptors; the children only use what is theirs and leave.
    unsafe {
        assert_eq!(pipe(go.as_mut_ptr()), 0);
        let child = fork();
        if child == 0 {
            let mut b = 0;
            read(go[0], &mut b, 1);
            _exit(0);
        }
        memory_of(&child.to_string());
        let listed: Vec<String> = std::fs::read_dir(format!("/proc/{child}"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        for f in ["smaps", "smaps_rollup", "net"] {
            assert!(listed.iter().any(|l| l == f), "{f}: {listed:?}");
        }
        let net = |who: &str, f: &str| std::fs::read_to_string(format!("/proc/{who}/net/{f}")).unwrap();
        for f in ["dev", "tcp", "unix", "snmp"] {
            let theirs = net(&child.to_string(), f);
            assert_eq!(theirs.lines().next(), net("self", f).lines().next(), "{f}");
        }
        assert!(net(&child.to_string(), "dev").contains(" lo:"));
        // another user sees the network, not the memory
        let stranger = fork();
        if stranger == 0 {
            // setresuid to an unprivileged id
            let ok = syscall(117, 1000i64, 1000i64, 1000i64) == 0
                && std::fs::read(format!("/proc/{me}/net/dev")).is_ok()
                && ["smaps", "smaps_rollup"].iter().all(|f| {
                    let r = std::fs::read(format!("/proc/{me}/{f}"));
                    r.err().and_then(|e| e.raw_os_error()) == Some(13)
                });
            _exit(!ok as i32);
        }
        assert_eq!((waitpid(stranger, &mut status, 0), status), (stranger, 0), "another user");
        assert_eq!(write(go[1], &1, 1), 1);
        assert_eq!((waitpid(child, &mut status, 0), status), (child, 0));
        close(go[0]);
        close(go[1]);
    }

    // struct utsname: the fifth of six names of 65 bytes
    let mut name = [0u8; 390];
    // SAFETY: uname fills it.
    assert_eq!(unsafe { syscall(63, name.as_mut_ptr()) }, 0);
    let machine = name[260..].split(|&b| b == 0).next().unwrap();
    assert_eq!(std::fs::read("/proc/sys/kernel/arch").unwrap(), [machine, b"\n"].concat());
}

fn main() {
    brk_growth();
    madvise_checks();
    mprotect_checks();
    mincore_mlock_msync_checks();
    proc_files();
    unmap_race_checks();
    println!("memadv OK");
}
