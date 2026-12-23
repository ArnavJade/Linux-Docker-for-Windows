// A large file of an image, mapped private and run: looks the same whether its pages are
// copies or shown from the file (D151). Run with a large program of the image, which must
// know `--version`: `winlinux run --host-elf target/fixtures/bigfile node:22-alpine /usr/local/bin/node`.
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn syscall(nr: i64, ...) -> i64;
    fn mmap(at: usize, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    fn munmap(at: usize, len: usize) -> i32;
    fn mprotect(at: usize, len: usize, prot: i32) -> i32;
    fn madvise(at: usize, len: usize, advice: i32) -> i32;
    fn mremap(at: usize, len: usize, new: usize, flags: i32) -> usize;
    fn execv(path: *const i8, argv: *const *const i8) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

const PG: usize = 4096;
const PRIVATE: i32 = 2;
const FIXED: i32 = 0x10;

fn page(at: usize) -> &'static mut [u8] {
    // SAFETY: a mapped page; the test is alone with it.
    unsafe { std::slice::from_raw_parts_mut(at as *mut u8, PG) }
}

fn join(pid: i32) -> i32 {
    let mut st = 0;
    // SAFETY: a child of ours and a local.
    assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
    st
}

fn mapped(path: &str) {
    let f = File::open(path).unwrap();
    let size = f.metadata().unwrap().len() as usize;
    let pages = size.div_ceil(PG);
    let want = |k: usize| {
        let mut b = [0; PG];
        let n = PG.min(size - k * PG);
        f.read_exact_at(&mut b[..n], (k * PG) as u64).unwrap();
        b
    };
    let same = |at: usize, from: usize, n: usize| {
        for k in (0..n).step_by((n / 50).max(1)).chain([n - 1]) {
            assert!(page(at + k * PG)[..] == want(from + k)[..], "page {k} of {path}");
        }
    };
    // SAFETY: mappings and advice on ranges of our own.
    unsafe {
        let m = mmap(0, size, 1, PRIVATE, f.as_raw_fd(), 0);
        assert!(m != usize::MAX);
        same(m, 0, pages);
        // the way a loader puts the parts of a library over its first mapping
        let q = pages / 4;
        let part = mmap(m + q * PG, 9 * PG, 3, PRIVATE | FIXED, f.as_raw_fd(), (3 * PG) as i64);
        assert_eq!(part, m + q * PG);
        same(part, 3, 9);
        same(m, 0, q);
        same(part + 9 * PG, q + 9, pages - q - 9);

        // written pages are ours, their neighbours and the file stay
        let w = m + 2 * q * PG;
        assert_eq!(mprotect(w, 2 * PG, 3), 0);
        page(w).fill(0xAB);
        assert_eq!(mprotect(w, 2 * PG, 1), 0);
        same(w - PG, 2 * q - 1, 1);
        same(w + PG, 2 * q + 1, 3);
        assert_ne!(want(2 * q)[..], [0xAB; PG]);
        let child = fork();
        if child == 0 {
            same(m, 0, q);
            same(part, 3, 9);
            let ok = page(w)[..] == [0xAB; PG];
            assert_eq!(mprotect(m, PG, 3), 0);
            page(m)[0] ^= 1;
            _exit(!ok as i32);
        }
        assert_eq!(join(child), 0);
        same(m, 0, 1);
        assert_eq!(madvise(w - PG, 4 * PG, 4), 0); // MADV_DONTNEED
        same(w - PG, 2 * q - 1, 4);

        // a system call reads and refuses to write
        let mut to = [0u8; 8];
        let null = File::open("/dev/zero").unwrap();
        let n = syscall(0, null.as_raw_fd() as i64, m + 5 * PG, 8i64);
        assert_eq!(n, -1, "read() into a read-only page");
        std::ptr::copy_nonoverlapping((m + 5 * PG) as *const u8, to.as_mut_ptr(), 8);
        assert_eq!(to, want(5)[..8]);

        // moved, with a hole; the hole is one
        let at = part + 9 * PG;
        let n = 100.min(pages - q - 9);
        let moved = mremap(at, n * PG, n * PG, 1 | 4); // MAYMOVE | DONTUNMAP
        if moved != usize::MAX {
            same(moved, q + 9, n);
            munmap(moved, n * PG);
        }
        assert_eq!(munmap(m + 3 * PG, 2 * PG), 0);
        let vec = [0u8; 1];
        assert_eq!(syscall(27, m + 3 * PG, PG, vec.as_ptr()), -1, "mincore of a hole");
        same(m, 0, 3);
        same(m + 5 * PG, 5, 2);
        munmap(m, size);
    }
}

/// Children that run it, one of them under a debugger that writes to its code.
fn run(path: &str) {
    let own = path == "/proc/self/exe";
    let c = format!("{path}\0");
    let argv = [c.as_ptr().cast(), c"--version".as_ptr().cast(), std::ptr::null()];
    let start = |traced: bool| {
        // SAFETY: the child calls execv with NUL-terminated strings or ends.
        unsafe {
            let pid = fork();
            if pid == 0 {
                if traced {
                    assert_eq!(syscall(101, 0i64, 0i64, 0i64, 0i64), 0); // TRACEME
                }
                execv(c.as_ptr().cast(), argv.as_ptr());
                _exit(99);
            }
            pid
        }
    };
    assert_eq!(join(start(false)), 0);
    let pid = start(true);
    assert_eq!(join(pid), 0x057f, "stopped by execv");
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let code = maps.lines().filter(|l| l.contains(" r-xp ") && (l.contains(path) || own));
    let mem = File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut written = 0;
    for l in code.take(3) {
        let (a, b) = l.split_whitespace().next().unwrap().split_once('-').unwrap();
        let n = |s| usize::from_str_radix(s, 16).unwrap();
        let (a, b) = (n(a), n(b));
        for at in (a..b).step_by(((b - a) / 40).max(PG) & !7) {
            let peek = || {
                let mut v = [0; 8];
                mem.read_exact_at(&mut v, at as u64).unwrap();
                u64::from_le_bytes(v)
            };
            let was = peek();
            // SAFETY: ptrace on a stopped child of ours.
            unsafe {
                assert_eq!(syscall(101, 4i64, pid as i64, at, !was), 0, "poke {at:#x}");
                assert_eq!(peek(), !was);
                assert_eq!(syscall(101, 4i64, pid as i64, at, was), 0);
            }
            assert_eq!(peek(), was);
            written += 1;
        }
    }
    assert!(written > 0, "{maps}");
    // SAFETY: continues, then waits for our child.
    unsafe {
        assert_eq!(syscall(101, 7i64, pid as i64, 0i64, 0i64), 0); // CONT
        let st = join(pid);
        if st != 0 {
            kill(pid, 9);
        }
        assert_eq!(st, 0, "runs on as it was");
    }
}

fn main() {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--version") {
        return;
    }
    let path = arg.unwrap_or("/proc/self/exe".into());
    mapped(&path);
    run(&path);
    println!("bigfile OK");
}
