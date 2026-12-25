// Mappings as Linux does them: shared memory at any page (MAP_FIXED, split, moved, grown,
// inherited by fork), files that change size under a mapping, protection over several
// mappings, fork and lock advice, mseal, and what /proc says about it all. Run with
// `winlinux run --host-elf target/fixtures/mapping alpine:3.20`.
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn syscall(nr: i64, ...) -> i64;
    fn __errno_location() -> *mut i32;
}

const PG: i64 = 4096;
const R: i64 = 1;
const RW: i64 = 3;
const RWX: i64 = 7;
const SHARED: i64 = 1;
const PRIVATE: i64 = 2;
const FIXED: i64 = 0x10;
const ANON: i64 = 0x20;
const EPERM: i64 = 1;
const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const EBUSY: i64 = 16;
const EEXIST: i64 = 17;
const EINVAL: i64 = 22;
const EOPNOTSUPP: i64 = 95;
const SIGBUS: i32 = 7;
const SIGSEGV: i32 = 11;

/// The result, or -errno.
fn sys(nr: i64, a: [i64; 6]) -> i64 {
    // SAFETY: every caller passes valid arguments, or wrong ones the kernel refuses.
    unsafe {
        let r = syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
        if r == -1 {
            -(*__errno_location() as i64)
        } else {
            r
        }
    }
}
fn mmap(at: i64, pages: i64, prot: i64, flags: i64, fd: i32, off: i64) -> i64 {
    sys(9, [at, pages * PG, prot, flags, fd as i64, off * PG])
}
fn anon(pages: i64, flags: i64) -> i64 {
    let a = mmap(0, pages, RW, flags | ANON, -1, 0);
    assert!(a > 0, "mmap {a}");
    a
}
fn munmap(at: i64, pages: i64) -> i64 {
    sys(11, [at, pages * PG, 0, 0, 0, 0])
}
fn mprotect(at: i64, pages: i64, prot: i64) -> i64 {
    sys(10, [at, pages * PG, prot, 0, 0, 0])
}
fn mremap(old: i64, n: i64, new: i64, flags: i64, to: i64) -> i64 {
    sys(25, [old, n * PG, new * PG, flags, to, 0])
}
fn madvise(at: i64, pages: i64, advice: i64) -> i64 {
    sys(28, [at, pages * PG, advice, 0, 0, 0])
}
fn get(at: i64) -> u8 {
    // SAFETY: callers pass readable addresses, or expect the signal.
    unsafe { (at as *const u8).read_volatile() }
}
fn put(at: i64, v: u8) {
    // SAFETY: callers pass writable addresses, or expect the signal.
    unsafe { (at as *mut u8).write_volatile(v) }
}
/// Page i starts with the byte i + 1.
fn number(at: i64, pages: i64) {
    (0..pages).for_each(|i| put(at + i * PG, i as u8 + 1));
}
fn pages(at: i64, n: i64) -> Vec<u8> {
    (0..n).map(|i| get(at + i * PG)).collect()
}
/// Runs `f` in a child: the signal that ended it, or 0. A panic in it fails here too.
fn child(f: impl FnOnce()) -> i32 {
    // SAFETY: single-threaded; the child only runs `f`.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok();
            _exit(!ok as i32);
        }
        let mut st = 0;
        waitpid(pid, &mut st, 0);
        assert_eq!(st >> 8, 0, "the child failed");
        st & 0x7f
    }
}
fn file(name: &str, len: u64) -> File {
    let mut o = OpenOptions::new();
    let f = o.read(true).write(true).create(true).truncate(true);
    let f = f.open(format!("/tmp/{name}")).unwrap();
    f.set_len(len).unwrap();
    f
}
fn text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap()
}
/// The line of /proc/self/maps with this start.
fn line(at: i64) -> String {
    let all = text("/proc/self/maps");
    let l = all.lines().find(|l| l.starts_with(&format!("{at:x}-")));
    l.unwrap_or_default().to_string()
}

fn shared_at_any_page() {
    let f = file("map-fixed", 8 * PG as u64);
    let a = anon(8, PRIVATE);
    number(a, 8);
    // file page 5 over page 2 of private memory, shared memory over page 4
    assert_eq!(
        mmap(a + 2 * PG, 1, RW, SHARED | FIXED, f.as_raw_fd(), 5),
        a + 2 * PG
    );
    assert_eq!(
        mmap(a + 4 * PG, 1, RW, SHARED | FIXED | ANON, -1, 0),
        a + 4 * PG
    );
    put(a + 2 * PG, 77);
    put(a + 4 * PG, 55);
    assert_eq!(pages(a, 8), [1, 2, 77, 4, 55, 6, 7, 8]);
    let mut b = [0u8; 1];
    std::os::unix::fs::FileExt::read_exact_at(&f, &mut b, 5 * PG as u64).unwrap();
    assert_eq!(b[0], 77, "the write reached the file");
    // a child shares exactly those two pages
    child(|| {
        assert_eq!(pages(a, 8), [1, 2, 77, 4, 55, 6, 7, 8]);
        (0..8).for_each(|i| put(a + i * PG, 9));
    });
    assert_eq!(pages(a, 8), [1, 2, 9, 4, 9, 6, 7, 8]);
    assert!(line(a + 4 * PG).contains(" rw-s "), "{}", line(a + 4 * PG));
    // one mprotect over all of it, then private memory in the place of both
    assert_eq!(mprotect(a, 8, R), 0);
    assert_eq!(child(|| put(a + 2 * PG, 1)), SIGSEGV);
    assert_eq!(mprotect(a, 8, RW), 0);
    assert_eq!(mmap(a + PG, 4, RW, PRIVATE | FIXED | ANON, -1, 0), a + PG);
    assert_eq!(pages(a, 8), [1, 0, 0, 0, 0, 6, 7, 8]);
    assert_eq!(mmap(a, 1, RW, PRIVATE | ANON | 0x100000, -1, 0), -EEXIST); // FIXED_NOREPLACE
    assert_eq!(munmap(a, 8), 0);
}

fn split_and_move() {
    let a = anon(8, SHARED);
    number(a, 8);
    assert_eq!(munmap(a + 2 * PG, 1), 0);
    assert_eq!(child(|| drop(get(a + 2 * PG))), SIGSEGV);
    // MREMAP_MAYMOVE = 1, FIXED = 2, DONTUNMAP = 4
    assert_eq!(mremap(a + 5 * PG, 1, 1, 3, a + 2 * PG), a + 2 * PG);
    assert_eq!(pages(a, 5), [1, 2, 6, 4, 5]);
    assert_eq!(child(|| drop(get(a + 5 * PG))), SIGSEGV);
    // a second mapping of the same pages
    let b = mremap(a, 0, 2, 1, 0);
    put(b, 99);
    child(|| put(a + PG, 98));
    assert_eq!((pages(a, 2), pages(b, 2)), (vec![99, 98], vec![99, 98]));
    // what mremap refuses
    assert_eq!(mremap(a, 1, 1, 2, b), -EINVAL);
    assert_eq!(mremap(a, 1, 1, 3, b + 1), -EINVAL);
    assert_eq!(mremap(a, 2, 2, 3, a + PG), -EINVAL);
    assert_eq!(mremap(a + 1, 1, 1, 1, 0), -EINVAL);
    assert_eq!(mremap(a, 1, 0, 1, 0), -EINVAL);
    assert_eq!(mremap(a, 1, 1, 8, 0), -EINVAL);
    assert_eq!(mremap(a + 5 * PG, 1, 2, 1, 0), -EFAULT);
    // private memory: moved without access, and left empty
    let p = anon(4, PRIVATE);
    number(p, 4);
    assert_eq!(mprotect(p, 4, 0), 0);
    let q = mmap(0, 16, 0, PRIVATE | ANON, -1, 0);
    assert_eq!(mremap(p, 4, 4, 3, q + PG), q + PG);
    assert_eq!(mprotect(q + PG, 4, RW), 0);
    assert_eq!(pages(q + PG, 4), [1, 2, 3, 4]);
    let r = mremap(q + PG, 4, 4, 5, 0);
    assert_eq!(
        (pages(r, 4), pages(q + PG, 4)),
        (vec![1, 2, 3, 4], vec![0; 4])
    );
}

fn file_changes_size() {
    let f = file("map-size", 3 * PG as u64);
    let a = mmap(0, 3, RW, SHARED, f.as_raw_fd(), 0);
    number(a, 3);
    let ro = File::open("/tmp/map-size").unwrap();
    let r = mmap(0, 8, R, SHARED, ro.as_raw_fd(), 0);
    assert_eq!(pages(r, 3), [1, 2, 3]);
    assert_eq!(child(|| drop(get(r + 3 * PG))), SIGBUS);
    // shorter: the pages behind the end are gone, also from the middle of one
    f.set_len(PG as u64 + 1).unwrap();
    assert_eq!((pages(a, 2), pages(r, 2)), (vec![1, 2], vec![1, 2]));
    assert_eq!(child(|| put(a + 2 * PG, 1)), SIGBUS);
    f.set_len(0).unwrap();
    assert_eq!(child(|| drop(get(a))), SIGBUS);
    // longer again, and the mapping with it
    f.set_len(8 * PG as u64).unwrap();
    assert_eq!((pages(a, 3), pages(r, 8)), (vec![0; 3], vec![0; 8]));
    let b = mremap(a, 3, 8, 1, 0);
    put(b + 7 * PG, 42);
    assert_eq!(get(r + 7 * PG), 42);
    // open(O_TRUNC) shortens it as well
    drop(file("map-size", PG as u64));
    assert_eq!((get(b), get(r)), (0, 0));
    assert_eq!(child(|| drop(get(b + PG))), SIGBUS);
    // a private mapping that grows shows more of its file
    std::fs::write("/tmp/map-size", vec![7u8; 4 * PG as usize]).unwrap();
    let c = mmap(0, 1, RW, PRIVATE, f.as_raw_fd(), 0);
    put(c, 1);
    let c = mremap(c, 1, 4, 1, 0);
    assert_eq!(pages(c, 4), [1, 7, 7, 7]);
}

fn executable() {
    let code = [0xb8u8, 42, 0, 0, 0, 0xc3]; // mov eax, 42; ret
    let run = |at: i64| {
        // SAFETY: the page holds that function.
        unsafe { std::mem::transmute::<i64, extern "C" fn() -> i32>(at)() }
    };
    let f = file("map-exec", PG as u64);
    for (at, fd) in [(SHARED, f.as_raw_fd()), (SHARED | ANON, -1)] {
        let w = mmap(0, 1, RWX, at, fd, 0);
        assert!(w > 0, "{w}");
        code.iter()
            .enumerate()
            .for_each(|(i, c)| put(w + i as i64, *c));
        assert_eq!(run(w), 42);
    }
    // a second view of a memfd, first without the right to execute (a JIT's double mapping)
    let m = sys(319, [c"jit".as_ptr() as i64, 0, 0, 0, 0, 0]) as i32;
    assert_eq!(sys(77, [m as i64, PG, 0, 0, 0, 0]), 0);
    let (w, x) = (mmap(0, 1, RW, SHARED, m, 0), mmap(0, 1, R, SHARED, m, 0));
    code.iter()
        .enumerate()
        .for_each(|(i, c)| put(w + i as i64, *c));
    assert_eq!(mprotect(x, 1, 5), 0);
    assert_eq!(run(x), 42);
    child(|| assert_eq!(run(x), 42));
    let ro = File::open("/tmp/map-exec").unwrap();
    let r = mmap(0, 1, 5, SHARED, ro.as_raw_fd(), 0);
    assert_eq!(run(r), 42);
}

fn mmap_errors() {
    let f = file("map-err", PG as u64);
    let fd = f.as_raw_fd();
    let ro = File::open("/tmp/map-err").unwrap();
    let wo = OpenOptions::new().write(true).open("/tmp/map-err").unwrap();
    assert_eq!(mmap(0, 1, R, PRIVATE, 99, 0), -EBADF);
    assert_eq!(mmap(0, 0, R, PRIVATE, fd, 0), -EINVAL);
    assert_eq!(mmap(0, 1, R, 0, fd, 0), -EINVAL);
    for flags in [SHARED, PRIVATE] {
        assert_eq!(mmap(0, 1, R, flags, wo.as_raw_fd(), 0), -EACCES);
    }
    assert_eq!(mmap(0, 1, RW, SHARED, ro.as_raw_fd(), 0), -EACCES);
    // MAP_SHARED_VALIDATE looks at the flags
    assert_eq!(mmap(0, 1, R, 3 | 1 << 10, fd, 0), -EOPNOTSUPP);
    assert!(mmap(0, 1, R, 3, fd, 0) > 0);
    // a mapping of a file opened for reading stays read-only
    let r = mmap(0, 1, R, SHARED, ro.as_raw_fd(), 0);
    assert_eq!(mprotect(r, 1, RW), -EACCES);
    let zero = File::open("/dev/zero").unwrap();
    let z = mmap(0, 1, R, SHARED, zero.as_raw_fd(), 0);
    assert_eq!(mprotect(z, 1, RW), -EACCES);
    // MAP_32BIT
    let low = mmap(0, 4, RW, PRIVATE | ANON | 0x40, -1, 0);
    assert!(low > 0 && low < 1 << 31, "{low:#x}");
    number(low, 4);
    assert_eq!(munmap(1 << 60, 1), -EINVAL); // 1 << 47 is valid with 5-level page tables
}

fn advice() {
    let a = anon(4, PRIVATE);
    number(a, 4);
    // what a child gets
    assert_eq!((madvise(a, 1, 18), madvise(a + PG, 1, 10)), (0, 0)); // WIPEONFORK, DONTFORK
    assert_eq!(child(|| assert_eq!(pages(a, 1), [0])), 0);
    assert_eq!(child(|| assert_eq!(pages(a + 2 * PG, 2), [3, 4])), 0);
    assert_eq!(child(|| drop(get(a + PG))), SIGSEGV);
    assert_eq!((madvise(a, 1, 19), madvise(a + PG, 1, 11)), (0, 0));
    assert_eq!(child(|| assert_eq!(pages(a, 4), [1, 2, 3, 4])), 0);
    assert_eq!(madvise(anon(1, SHARED), 1, 18), -EINVAL);
    // guard pages (Linux 6.13)
    let g = madvise(a + PG, 1, 102);
    if g != -EINVAL {
        assert_eq!(g, 0);
        assert_eq!(child(|| drop(get(a + PG))), SIGSEGV);
        assert_eq!(madvise(a + PG, 1, 103), 0);
        assert_eq!(pages(a, 4), [1, 0, 3, 4]);
    }
    // MREMAP_DONTUNMAP of a private file mapping (refused before Linux 5.13)
    std::fs::write("/tmp/map-keep", [7u8; 9]).unwrap();
    let f = File::open("/tmp/map-keep").unwrap();
    let c = mmap(0, 1, R, PRIVATE, f.as_raw_fd(), 0);
    let d = mremap(c, 1, 1, 5, 0);
    assert!(d == -EINVAL || (get(c), get(d)) == (7, 7), "{d}");
}

fn locks() {
    let lock = |nr, at: i64, n: i64, flags| sys(nr, [at, n * PG, flags, 0, 0, 0]);
    let locked = || {
        let s = text("/proc/self/status");
        let l = s.lines().find(|l| l.starts_with("VmLck:")).unwrap();
        l.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap()
    };
    let a = anon(4, PRIVATE);
    let core = |at, n: i64| {
        let mut v = [9u8; 8];
        let r = sys(27, [at, n * PG, v.as_mut_ptr() as i64, 0, 0, 0]);
        (r, v[..n as usize].iter().map(|x| x & 1).collect::<Vec<_>>())
    };
    number(a, 2);
    assert_eq!(core(a, 4), (0, vec![1, 1, 0, 0]));
    assert_eq!(core(a + 1, 1).0, -EINVAL);
    assert_eq!(sys(27, [a, PG, 8, 0, 0, 0]), -EFAULT);
    assert_eq!(lock(149, a, 2, 0), 0);
    assert_eq!(locked(), 8);
    assert_eq!(madvise(a, 1, 4), -EINVAL);
    assert_eq!(sys(26, [a, PG, 3, 0, 0, 0]), -EBUSY); // ASYNC | INVALIDATE
    assert_eq!(child(|| assert_eq!(locked(), 0)), 0);
    assert_eq!(lock(150, a, 1, 0), 0);
    assert_eq!(locked(), 4);
    assert_eq!(lock(325, a, 1, 2), -EINVAL);
    assert_eq!(sys(151, [0; 6]), -EINVAL);
    assert_eq!(sys(152, [0; 6]), 0);
    assert_eq!(locked(), 0);
    let b = sys(9, [0, 2 * PG, 3, PRIVATE | 0x20 | 0x2000, -1, 0]); // MAP_LOCKED
    assert_eq!((core(b, 2), locked()), ((0, vec![1, 1]), 8));
    assert_eq!(munmap(b, 2), 0);
    assert_eq!(munmap(a + 2 * PG, 1), 0);
    assert_eq!(core(a, 4).0, -ENOMEM);
    assert_eq!(lock(149, a, 4, 0), -ENOMEM);
    assert_eq!(sys(152, [0; 6]), 0);
}

fn sealed() {
    let a = anon(3, PRIVATE);
    let seal = |at, n: i64, flags| sys(462, [at, n * PG, flags, 0, 0, 0]);
    if seal(a, 0, 0) == -38 {
        return; // before Linux 6.10
    }
    assert_eq!((seal(a + 1, 1, 0), seal(a, 1, 1)), (-EINVAL, -EINVAL));
    assert_eq!(seal(a + PG, 1, 0), 0);
    put(a + PG, 5);
    assert_eq!(munmap(a, 3), -EPERM);
    assert_eq!(mprotect(a + PG, 1, R), -EPERM);
    assert_eq!(mremap(a + PG, 1, 1, 3, a), -EPERM);
    assert_eq!(mmap(a, 2, R, PRIVATE | ANON | FIXED, -1, 0), -EPERM);
    assert_eq!(get(a + PG), 5);
    assert_eq!((munmap(a, 1), munmap(a + 2 * PG, 1)), (0, 0));
}

fn barrier() {
    let call = |cmd, flags| sys(324, [cmd, flags, 0, 0, 0, 0]);
    assert_eq!(call(0, 0) & 31, 31);
    // GLOBAL, REGISTER_GLOBAL_EXPEDITED, GLOBAL_EXPEDITED
    assert_eq!((call(1, 0), call(4, 0), call(2, 0)), (0, 0, 0));
    assert_eq!((call(0, 1), call(1 << 20, 0)), (-EINVAL, -EINVAL));
    assert_eq!((call(8, 0), call(16, 0), call(8, 0)), (-EPERM, 0, 0));
}

fn protection_up_to_a_hole() {
    let a = anon(5, PRIVATE);
    assert_eq!(munmap(a + 3 * PG, 1), 0);
    assert_eq!(mprotect(a + PG, 4, R), -ENOMEM);
    assert_eq!(child(|| put(a, 1)), 0);
    assert_eq!(child(|| put(a + 2 * PG, 1)), SIGSEGV);
    assert_eq!(child(|| put(a + 4 * PG, 1)), 0);
    assert_eq!(mprotect(a + 1, 1, R), -EINVAL);
    assert_eq!(mprotect(a + 3 * PG, 1, R), -ENOMEM);
}

/// A hint is taken wherever it is free, so what is mapped without one stays out of it
/// (Go's TestMemmoveOverflow unmaps a hinted range and maps into it again).
fn hints() {
    for at in [0xa0_i64 << 32, 0x31 << 32] {
        assert_eq!(mmap(at, 16, RW, PRIVATE | ANON, -1, 0), at, "hint");
        let other = anon(16, PRIVATE);
        assert!(!(at..at + 16 * PG).contains(&other), "{other:#x} at a hint");
        assert_ne!(mmap(at, 1, RW, PRIVATE | ANON, -1, 0), at, "a taken hint");
        assert_eq!(munmap(at, 16), 0);
        let next = anon(16, PRIVATE);
        assert!(!(at..at + 16 * PG).contains(&next), "{next:#x} in the hole");
        assert_eq!(mmap(at, 16, RW, SHARED | ANON, -1, 0), at, "shared hint");
        assert_eq!(munmap(at, 16), 0);
    }
}

/// Far more memory than there is, of which little is used (V8, Java, databases).
fn huge() {
    const NORESERVE: i64 = 0x4000;
    let pages = 1 << 28; // 1 TiB
    let a = mmap(0, pages, RW, PRIVATE | ANON | NORESERVE, -1, 0);
    assert!(a > 0, "mmap of 1 TiB: {a}");
    let at = |page: i64| (a + page * PG) as *mut u8;
    let mid = pages / 2 + 77;
    let zero = File::open("/proc/self/exe").unwrap();
    // SAFETY: pages of our mapping.
    unsafe {
        assert_eq!(at(5).read(), 0);
        at(mid).write(9);
        // a system call is the first to touch its buffer, which is at no page's border
        let n = sys(0, [zero.as_raw_fd() as i64, a + 3000 * PG - 2, 4, 0, 0, 0]);
        assert_eq!((n, *at(3000)), (4, b'L'));
        assert_eq!(
            sys(4, [a + 9000 * PG, a + 9001 * PG, 0, 0, 0, 0]),
            -2,
            "an empty path: ENOENT"
        );
        let st = child(|| {
            assert_eq!(
                (at(mid).read(), at(3000).read(), at(20000).read()),
                (9, b'L', 0)
            );
            at(mid + 1).write(1);
        });
        assert_eq!((st, at(mid + 1).read()), (0, 0));
        assert_eq!(mprotect(a, pages, R), 0);
        assert_eq!((at(mid).read(), at(40000).read()), (9, 0));
        // with a core dump handler in core_pattern, Linux would look at every page of it
        assert_eq!(madvise(a, pages, 16), 0); // MADV_DONTDUMP
        assert_eq!(child(|| at(50000).write(1)), SIGSEGV);
        assert_eq!(mprotect(a, pages, RW), 0);
        assert_eq!(sys(28, [a, pages * PG, 4, 0, 0, 0]), 0); // MADV_DONTNEED
        assert_eq!(at(mid).read(), 0);
    }
    assert_eq!(munmap(a, pages), 0);
}

/// A private mapping that is longer than its file.
fn behind_the_file() {
    use std::os::unix::fs::FileExt;
    let f = file("mapping-short", 0);
    let fd = f.as_raw_fd();
    f.write_all_at(&[7; PG as usize + 100], 0).unwrap();
    let a = mmap(0, 6, RW, PRIVATE, fd, 0);
    assert_eq!([PG + 99, PG + 100, 2 * PG - 1].map(|o| get(a + o)), [7, 0, 0]);
    put(a + PG + 200, 1);
    assert_eq!(child(|| drop(get(a + 2 * PG))), SIGBUS);
    assert_eq!(child(|| put(a + 5 * PG, 1)), SIGBUS);
    assert_eq!(sys(17, [fd as i64, a + 2 * PG, 8, 0, 0, 0]), -EFAULT);
    assert_eq!(mprotect(a + 2 * PG, 1, R), 0);
    assert_eq!(child(|| drop(get(a + 2 * PG))), SIGBUS);
    // the file grows
    f.write_all_at(&[8; 2 * PG as usize], 2 * PG as u64).unwrap();
    assert_eq!([2 * PG, 4 * PG - 1, PG + 200].map(|o| get(a + o)), [8, 8, 1]);
    put(a + 3 * PG, 9);
    assert_eq!(child(|| drop(get(a + 4 * PG))), SIGBUS);
    // a length that ends inside a page: the rest of the page is there too
    let b = sys(9, [0, 10, R, PRIVATE, fd as i64, 0]);
    assert_eq!(get(b + 4000), 7);
    assert_eq!((munmap(a, 6), munmap(b, 1)), (0, 0));
    // etcd's database: MAP_POPULATE goes only as far as the file does, which then grows
    let big = 10 << 18;
    let since = std::time::Instant::now();
    let a = mmap(0, big, R, SHARED | 0x8000, fd, 0);
    assert!(a > 0 && since.elapsed().as_secs() < 5, "{a} {:?}", since.elapsed());
    assert_eq!((madvise(a, big, 1), get(a), get(a + 3 * PG)), (0, 7, 8));
    f.write_all_at(&[6; PG as usize], 50 * PG as u64).unwrap();
    assert_eq!((get(a + 50 * PG), munmap(a, big)), (6, 0));
}

/// pkey_alloc says ENOSPC without the CPU's keys, not ENOSYS; key -1 is mprotect.
fn pkeys() {
    unsafe extern "C" {
        fn syscall(nr: i64, ...) -> i64;
    }
    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap();
    // SAFETY: plain calls; the page is our own.
    unsafe {
        let key = syscall(330, 0u64, 0u64);
        assert!(key > 0 || errno() == 28, "pkey_alloc: {key}, errno {}", errno());
        assert!(syscall(330, 1u64, 0u64) == -1 && errno() == 22);
        assert!(syscall(331, 77u64) == -1 && errno() == 22);
        let page = syscall(9, 0u64, 4096u64, 0u64, 0x22u64, -1i64, 0u64);
        assert!(page > 0);
        assert_eq!(syscall(329, page, 4096u64, 3u64, -1i64), 0);
        *(page as *mut u8) = 1;
    }
}

/// Below 0x4000_0000_0000 is only what asked for it: SQL Server keeps its own Windows there, and
/// refuses to start if anything else is.
fn low_half_is_free() {
    const LOW: i64 = 0x4000_0000_0000;
    let f = file("low", 4 * PG as u64);
    let local = 0u8;
    assert!(&raw const local as i64 > LOW, "the stack");
    for (what, at) in [
        ("private", anon(1, PRIVATE)),
        ("shared", anon(1, SHARED)),
        ("large", mmap(0, 1 << 18, 0, PRIVATE | ANON | 0x4000, -1, 0)),
        ("file", mmap(0, 4, R, PRIVATE, f.as_raw_fd(), 0)),
        ("shared file", mmap(0, 4, RW, SHARED, f.as_raw_fd(), 0)),
    ] {
        assert!(at > LOW, "{what} at {at:#x}");
    }
    // a wish with MAP_32BIT (SBCL ends without it)
    let low = mmap(0x5000_0000, 256, RWX, PRIVATE | ANON | 0x4040, -1, 0);
    assert_eq!(low, 0x5000_0000);
    let next = mmap(0x5000_0000, 256, RWX, PRIVATE | ANON | 0x4040, -1, 0);
    assert!(next != low && (0x1_0000..0x8000_0000).contains(&next), "{next:#x}");
    assert_eq!((munmap(low, 256), munmap(next, 256)), (0, 0));
    const NOREPLACE: i64 = 0x10_0000;
    let place = |at, n| assert_eq!(mmap(at, n, RW, PRIVATE | ANON | NOREPLACE, -1, 0), at);
    let (heap, image) = (0x3000_0000_0000, 0x3fff_8540_0000);
    place(LOW, 1);
    place(heap, 1090);
    place(heap + 1090 * PG, 2);
    place(image, 4096);
    number(heap, 1092);
    number(image, 4096);
    let over = mmap(image + 512 * PG, 2, RW, PRIVATE | FIXED, f.as_raw_fd(), 1);
    assert_eq!(over, image + 512 * PG);
    put(over + PG, 7);
    let look = || {
        assert_eq!((get(image + 511 * PG), get(over), get(over + PG)), (0, 0, 7));
        assert_eq!(get(image + 514 * PG), 3);
        assert_eq!(get(heap + 1091 * PG), (1092 % 256) as u8);
    };
    look();
    assert_eq!(child(look), 0);
    assert_eq!(munmap(image, 4096), 0);
    assert_eq!(munmap(heap, 1092), 0);
    assert_eq!(munmap(LOW, 1), 0);
}

#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(".globl own_getpid", "own_getpid:", "mov eax, 39", "syscall", "ret");

/// A program that loads others by itself may translate their code instead of running it, as
/// Valgrind does: it must find there what the file has.
#[cfg(target_arch = "x86_64")]
fn code_as_in_the_file() {
    unsafe extern "C" {
        fn own_getpid() -> i32;
    }
    let me = own_getpid as unsafe extern "C" fn() -> i32 as usize;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let hex = |s: &str| usize::from_str_radix(s, 16).unwrap();
    let (from, len, off) = maps
        .lines()
        .find_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let (a, b) = w[0].split_once('-')?;
            (hex(a)..hex(b)).contains(&me).then(|| (hex(a), hex(b) - hex(a), hex(w[2])))
        })
        .unwrap();
    let file = std::fs::read("/proc/self/exe").unwrap();
    let f = File::open("/proc/self/exe").unwrap();
    let fd = f.as_raw_fd() as i64;
    let have = len.min(file.len() - off);
    // mapped to run, or made so afterwards
    for prot in [5, R] {
        let at = sys(9, [0, len as i64, prot, PRIVATE, fd, off as i64]);
        assert!(at > 0, "{at}");
        assert_eq!(sys(10, [at, len as i64, 5, 0, 0, 0]), 0);
        // SAFETY: mapped above, up to the end of the file.
        let code = unsafe { std::slice::from_raw_parts(at as *const u8, have) };
        let same = || code == &file[off..off + have];
        assert!(same(), "changed code");
        // SAFETY: the function needs nothing but its own bytes.
        let run = || unsafe {
            std::mem::transmute::<usize, extern "C" fn() -> i32>(at as usize + me - from)()
        };
        // SAFETY: the child uses what it inherits and ends.
        unsafe {
            let pid = fork();
            if pid == 0 {
                let ok = same() && run() == std::process::id() as i32;
                _exit(!ok as i32);
            }
            let mut st = 0;
            assert_eq!(waitpid(pid, &mut st, 0), pid);
            assert_eq!(st, 0, "in a child: {st:#x}");
        }
        assert!(same(), "changed code after a fork");
        // several threads run it first
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| assert_eq!(run(), std::process::id() as i32));
            }
        });
        assert_eq!(sys(11, [at, len as i64, 0, 0, 0, 0]), 0);
    }
}

fn main() {
    #[cfg(target_arch = "x86_64")]
    code_as_in_the_file();
    low_half_is_free();
    pkeys();
    behind_the_file();
    hints();
    huge();
    shared_at_any_page();
    split_and_move();
    file_changes_size();
    executable();
    mmap_errors();
    protection_up_to_a_hole();
    advice();
    locks();
    sealed();
    barrier();
    println!("mapping OK");
}
