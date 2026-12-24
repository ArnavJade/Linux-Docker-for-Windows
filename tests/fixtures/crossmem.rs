// Memory of other processes: a big one that forks, process_vm_readv/writev and /proc/N/mem,
// with holes, read-only pages and a stopped owner. Prints "crossmem OK".
use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;

unsafe extern "C" {
    fn fork() -> i32;
    fn _exit(c: i32) -> !;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn mmap(a: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn mprotect(a: *mut c_void, len: usize, prot: i32) -> i32;
    fn munmap(a: *mut c_void, len: usize) -> i32;
    fn __errno_location() -> *mut i32;
}

const PG: usize = 4096;
const READV: i64 = 310;
const WRITEV: i64 = 311;
const UNTRACED: i32 = 2;

fn map(len: usize) -> usize {
    // SAFETY: a new private mapping, checked.
    let p = unsafe { mmap(std::ptr::null_mut(), len, 3, 0x22, -1, 0) };
    assert!(p as isize > 0);
    p as usize
}

fn wait(pid: i32) -> i32 {
    let mut st = -1;
    // SAFETY: a child of ours and a local.
    assert_eq!(unsafe { waitpid(pid, &mut st, UNTRACED) }, pid);
    st
}

/// Pieces (address, length) as iovecs.
type Io<'a> = &'a [(usize, usize)];

fn vm(call: i64, pid: i32, own: Io, its: Io) -> Result<i64, i32> {
    // SAFETY: the kernel checks both lists; `own` are buffers of the caller.
    unsafe {
        let (o, i) = (own.as_ptr(), its.as_ptr());
        let r = syscall(call, pid as i64, o, own.len(), i, its.len(), 0i64);
        if r < 0 { Err(*__errno_location()) } else { Ok(r) }
    }
}

fn pattern(at: usize) -> u64 {
    (at as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1
}

/// A process of `len` bytes, all of them touched but for every 1000th page, forks; so does its
/// child, which has changed some of them. Each has its own memory in the end.
fn big_fork(len: usize) {
    let m = map(len);
    // SAFETY: inside the mapping, one thread.
    let word = |p: usize| unsafe { &mut *((m + p * PG + p % 500 * 8) as *mut u64) };
    let pages = || (0..len / PG).filter(|p| p % 1000 != 7);
    pages().for_each(|p| *word(p) = pattern(p));
    let check = |changed: u64| {
        for p in 0..len / PG {
            let want = match p {
                _ if p % 1000 == 7 => 0,
                _ if p % 3 == 0 => pattern(p) + changed,
                _ => pattern(p),
            };
            if *word(p) != want {
                println!("page {p}: {:#x}, not {want:#x}", *word(p));
                return false;
            }
        }
        true
    };
    // SAFETY: children that only look at memory, print, wait and exit.
    unsafe {
        let c = fork();
        if c == 0 {
            if !check(0) {
                _exit(1);
            }
            pages().filter(|p| p % 3 == 0).for_each(|p| *word(p) += 2);
            let g = fork();
            if g == 0 {
                _exit(if check(2) { 0 } else { 2 });
            }
            _exit(if wait(g) == 0 && check(2) { 0 } else { 3 });
        }
        assert_eq!(wait(c), 0, "fork with {} MB", len >> 20);
        assert!(check(0), "the child changed its parent");
        munmap(m as _, len);
    }
}

/// `f` with a child whose memory at `m` is as `prepare` left it, and that waits. The child then
/// ends with what `check` says of its memory.
fn with_child(prepare: impl Fn(), check: impl Fn() -> i32, f: impl Fn(i32)) {
    let (mut r, mut w) = std::io::pipe().unwrap();
    let (mut r2, w2) = std::io::pipe().unwrap();
    // SAFETY: the child runs our closures and exits.
    let c = unsafe { fork() };
    if c == 0 {
        drop(w2);
        prepare();
        w.write_all(b"x").unwrap();
        r2.read_to_end(&mut vec![]).unwrap();
        // SAFETY: ends the child.
        unsafe { _exit(check()) };
    }
    drop((w, r2));
    r.read_exact(&mut [0]).unwrap();
    f(c);
    drop(w2);
    assert_eq!(wait(c), 0);
}

/// Four pages of the child: 'a'; read-only 'b'; none at all; 'd'.
fn vm_calls() {
    let m = map(4 * PG);
    let fill = |p: usize, b: u8| {
        // SAFETY: our own page.
        unsafe { std::ptr::write_bytes((m + p * PG) as *mut u8, b, PG) }
    };
    let prepare = || {
        fill(0, b'a');
        fill(1, b'b');
        fill(3, b'd');
        // SAFETY: our own pages.
        unsafe {
            assert_eq!(mprotect((m + PG) as _, PG, 1), 0);
            assert_eq!(munmap((m + 2 * PG) as _, PG), 0);
        }
    };
    let check = || {
        // SAFETY: mapped pages.
        let at = |o: usize| unsafe { ((m + o) as *const u8).read_volatile() };
        let ok = at(0) == b'a'
            && at(PG - 2) == b'1'
            && at(PG - 1) == b'2'
            && at(PG) == b'b'
            && at(3 * PG) == b'5'
            && at(4 * PG - 1) == b'd'
            && at(100) == b'M'
            && at(PG + 100) == b'R';
        !ok as i32
    };
    with_child(prepare, check, |c| {
        let mut b = vec![0u8; 4 * PG];
        let own = b.as_mut_ptr() as usize;
        let read = |its: Io| vm(READV, c, &[(own, 4 * PG)], its);
        assert_eq!(read(&[(m, 2 * PG)]), Ok(2 * PG as i64));
        assert!(b[..PG].iter().all(|&x| x == b'a') && b[PG..2 * PG].iter().all(|&x| x == b'b'));
        // up to the hole; from a hole nothing
        assert_eq!(read(&[(m + PG, 2 * PG)]), Ok(PG as i64));
        assert_eq!(read(&[(m + 2 * PG, 1)]), Err(14));
        assert_eq!(read(&[(m, 3), (m + 3 * PG, 5), (m + 2 * PG, 1)]), Ok(8));
        assert_eq!(&b[..8], b"aaaddddd");
        // several buffers on both sides
        let two = [(own, 2), (own + 10, 4)];
        assert_eq!(vm(READV, c, &two, &[(m + PG - 3, 6)]), Ok(6));
        assert_eq!((&b[..2], &b[10..14]), (&b"aa"[..], &b"abbb"[..]));
        let text = b"12345";
        let t = text.as_ptr() as usize;
        assert_eq!(vm(WRITEV, c, &[(t, 2)], &[(m + PG - 2, 2)]), Ok(2));
        assert_eq!(vm(WRITEV, c, &[(t, 5)], &[(m + PG, 5)]), Err(14)); // read-only
        assert_eq!(vm(WRITEV, c, &[(t + 4, 1)], &[(m + 3 * PG, 1)]), Ok(1));
        assert_eq!(vm(READV, 0x3fff_fff0, &[(own, 1)], &[(m, 1)]), Err(3));
        // a thread's number
        let (tell, told) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            tell.send(unsafe { syscall(186) }).unwrap();
            ended.recv().unwrap_err()
        });
        let tid = told.recv().unwrap();
        assert_eq!(vm(READV, tid as _, &[(own, 5)], &[(t, 5)]), Ok(5));
        assert_eq!(&b[..5], text);
        drop(end);
        thread.join().unwrap();
        // the same through the file, which also writes to read-only pages
        let path = format!("/proc/{c}/mem");
        let f = std::fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        assert_eq!(f.read_at(&mut b, (m + PG - 1) as u64).unwrap(), PG + 1);
        assert_eq!((b[0], b[1], b[PG]), (b'2', b'b', b'b'));
        assert_eq!(f.read_at(&mut b, (m + 2 * PG) as u64).unwrap_err().raw_os_error(), Some(5));
        assert_eq!(f.write_at(b"M", (m + 100) as u64).unwrap(), 1);
        assert_eq!(f.write_at(b"R", (m + PG + 100) as u64).unwrap(), 1);
    });
}

/// More than fits in one question to the owner, of a process that is stopped.
fn much() {
    let len = 9 << 20;
    let m = map(len);
    let words = || (0..len / 8).map(|i| (m + i * 8) as *mut u64);
    // SAFETY: our own mapping.
    let prepare = || words().enumerate().for_each(|(i, w)| unsafe { *w = pattern(i) });
    // SAFETY: as above.
    let check = || !words().enumerate().all(|(i, w)| unsafe { *w } == !pattern(i)) as i32;
    with_child(prepare, check, |c| {
        // SAFETY: signals to our child.
        unsafe { kill(c, 19) };
        assert_eq!(wait(c), 0x137f);
        let mut b = vec![0u64; len / 8];
        let own = [(b.as_mut_ptr() as usize, len)];
        assert_eq!(vm(READV, c, &own, &[(m, len)]), Ok(len as i64));
        assert!(b.iter().enumerate().all(|(i, &w)| w == pattern(i)));
        b.iter_mut().for_each(|w| *w = !*w);
        assert_eq!(vm(WRITEV, c, &own, &[(m, len)]), Ok(len as i64));
        // SAFETY: as above.
        unsafe { kill(c, 18) };
    });
}

fn main() {
    big_fork(3 << 20);
    println!("small ok");
    big_fork(200 << 20); // more than the section between parent and child holds
    println!("big ok");
    vm_calls();
    println!("vm ok");
    much();
    println!("crossmem OK");
}
