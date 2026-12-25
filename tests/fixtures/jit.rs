// Code that the program writes itself, with raw `syscall` instructions in it: into memory that
// is writable and executable all the time (also read() from a pipe, over a page end, by code
// in the same page, in a fork child), and into memory that mprotect makes executable.
// Code of a library that the program copies to another place, and libraries at places that it
// knows from before, with other memory right behind them (Java's CRaC does both).
// Prints "jit OK".
use std::ffi::c_void;
use std::os::fd::AsRawFd;

unsafe extern "C" {
    fn mmap(a: *mut c_void, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(a: *mut u8, n: usize, prot: i32) -> i32;
    fn munmap(a: *mut u8, n: usize) -> i32;
    fn getpid() -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
    fn pipe(fd: *mut i32) -> i32;
    fn read(fd: i32, b: *mut u8, n: usize) -> isize;
    fn write(fd: i32, b: *const u8, n: usize) -> isize;
}

const RW: i32 = 3;
const RX: i32 = 5;
const RWX: i32 = 7;
const PAGE: usize = 4096;

fn map(n: usize, prot: i32) -> *mut u8 {
    // SAFETY: a new private anonymous mapping.
    let p = unsafe { mmap(std::ptr::null_mut(), n, prot, 0x22, -1, 0) };
    assert!(p as isize != -1);
    p
}

/// mov eax, nr; mov edi, arg; syscall; ret
fn code(nr: u32, arg: u32) -> Vec<u8> {
    let mut c = vec![0xb8];
    c.extend(nr.to_le_bytes());
    c.push(0xbf);
    c.extend(arg.to_le_bytes());
    c.extend([0x0f, 0x05, 0xc3]);
    c
}

fn put(at: *mut u8, c: &[u8]) {
    // SAFETY: `at` is writable memory of ours with room for `c`.
    unsafe { std::ptr::copy_nonoverlapping(c.as_ptr(), at, c.len()) }
}

fn call(at: *mut u8) -> i64 {
    // SAFETY: `at` holds a complete function made by `code`.
    unsafe { std::mem::transmute::<*mut u8, extern "C" fn() -> i64>(at)() }
}

const GETPID: u32 = 39;
const UMASK: u32 = 95;

fn moved(me: i64) {
    // SAFETY: a new mapping at `at`, or anywhere; what lies there is ours.
    let place = |at: *mut u8, n: usize, prot: i32, fd: i32, off: i64| unsafe {
        let how = if at.is_null() { 2 } else { 0x12 };
        let p = mmap(at.cast(), n, prot, how | if fd < 0 { 0x20 } else { 0 }, fd, off);
        assert!(p as isize != -1);
        p
    };
    let mut file = vec![0u8; 2 * PAGE];
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    file[18] = 62; // x86-64
    file[PAGE..PAGE + 13].copy_from_slice(&code(GETPID, 0));
    std::fs::write("/tmp/moved.so", &file).unwrap();
    let f = std::fs::File::open("/tmp/moved.so").unwrap();
    let fd = f.as_raw_fd();
    let lib = place(std::ptr::null_mut(), 2 * PAGE, 1, fd, 0);
    let text = place(lib.wrapping_add(PAGE), PAGE, RX, fd, PAGE as i64);
    assert_eq!(call(text), me);

    // the copy; then all memory for 64 MiB behind it is used for something else
    let room = 64 << 20;
    let copy = place(std::ptr::null_mut(), room, 0, -1, 0);
    // SAFETY: inside `copy`; `lib` has two pages.
    unsafe {
        assert_eq!(munmap(copy, room), 0);
        place(copy, 2 * PAGE, RW, -1, 0);
        std::ptr::copy_nonoverlapping(lib, copy, 2 * PAGE);
        assert_eq!(mprotect(copy, PAGE, 1), 0);
        assert_eq!(mprotect(copy.add(PAGE), PAGE, RX), 0);
        assert_eq!(munmap(lib, 2 * PAGE), 0);
    }
    place(copy.wrapping_add(2 * PAGE), room - 2 * PAGE, 0, -1, 0);
    assert_eq!(call(copy.wrapping_add(PAGE)), me);

    // files at fixed places, one behind the other, then memory between them
    let step = 1 << 20;
    // SAFETY: as above.
    unsafe { assert_eq!(munmap(copy, room), 0) };
    for i in 0..4 {
        let at = copy.wrapping_add(i * step);
        place(at, PAGE, RX, fd, PAGE as i64);
    }
    for i in 0..4 {
        let at = copy.wrapping_add(i * step + PAGE);
        place(at, step - PAGE, RW, -1, 0);
    }
    for i in 0..4 {
        assert_eq!(call(copy.wrapping_add(i * step)), me, "{i}");
    }
    // SAFETY: nobody runs there any more.
    unsafe { assert_eq!(munmap(copy, 4 * step), 0) };
}

fn main() {
    // SAFETY: plain call.
    let me = unsafe { getpid() } as i64;
    let p = map(4 * PAGE, RWX);
    // the same place again and again: umask gives back what the call before has set
    put(p, &code(UMASK, 0));
    call(p);
    for i in 1..200u32 {
        put(p, &code(UMASK, i));
        assert_eq!(call(p), i as i64 - 1);
        assert_eq!(call(p), i as i64);
    }
    put(p, &code(UMASK, 0o22));
    call(p);
    // over the end of a page, and a neighbour in a page that has already run
    for at in [PAGE - 1, PAGE - 5, PAGE - 11, PAGE - 12, PAGE - 13, 2 * PAGE - 11] {
        put(p.wrapping_add(at), &code(GETPID, 0));
        assert_eq!(call(p.wrapping_add(at)), me, "at {at}");
        put(p.wrapping_add(at + 40), &code(GETPID, 0));
        assert_eq!(call(p.wrapping_add(at + 40)), me, "at {at} + 40");
    }
    // the bytes read back as written while nothing has run since
    let c = code(GETPID, 7);
    put(p, &c);
    // SAFETY: our own mapping.
    assert_eq!(unsafe { std::slice::from_raw_parts(p, c.len()) }, &c[..]);

    // code that counts in its own page: lock inc dword [rip + 0x100]; then getpid
    let q = map(PAGE, RWX);
    let mut own = vec![0xf0, 0xff, 0x05];
    own.extend(0x100u32.to_le_bytes());
    own.extend(code(GETPID, 0));
    put(q, &own);
    for _ in 0..300 {
        assert_eq!(call(q), me);
    }
    // SAFETY: the counter, inside our mapping.
    assert_eq!(unsafe { q.add(7 + 0x100).cast::<u32>().read_unaligned() }, 300);

    // the kernel writes the code, into a page that has run
    let mut fd = [0i32; 2];
    let c = code(GETPID, 0);
    // SAFETY: a pipe of our own; the buffers have the sizes given.
    unsafe {
        assert_eq!(pipe(fd.as_mut_ptr()), 0);
        put(p, &code(UMASK, 0o22));
        assert_eq!(call(p), 0o22);
        assert_eq!(write(fd[1], c.as_ptr(), c.len()), c.len() as isize);
        assert_eq!(read(fd[0], p, 64), c.len() as isize);
    }
    assert_eq!(call(p), me);

    // a child runs what the parent has run, and writes its own
    // SAFETY: the child only runs our code and exits.
    unsafe {
        let pid = fork();
        if pid == 0 {
            let kid = getpid() as i64;
            let old = call(p);
            put(p.add(64), &code(GETPID, 0));
            let new = call(p.add(64));
            put(p, &code(UMASK, 0o22));
            _exit(if old == kid && new == kid && call(p) == 0o22 { 0 } else { 1 });
        }
        let mut st = -1;
        assert_eq!((waitpid(pid, &mut st, 0), st), (pid, 0));
    }
    assert_eq!(call(p), me);

    // written first, made executable then, and once more; two functions in one page
    let x = map(2 * PAGE, RW);
    for round in 0..3u32 {
        // SAFETY: our own mapping.
        unsafe {
            assert_eq!(mprotect(x, 2 * PAGE, RW), 0);
            put(x, &code(UMASK, round));
            put(x.add(100), &code(GETPID, 0));
            put(x.add(PAGE - 11), &code(GETPID, 0));
            assert_eq!(mprotect(x, 2 * PAGE, RX), 0);
        }
        assert_eq!(call(x.wrapping_add(PAGE - 11)), me);
        assert_eq!(call(x.wrapping_add(100)), me);
        call(x);
        assert_eq!(call(x), round as i64);
    }
    // SAFETY: nobody runs in it any more.
    unsafe { assert_eq!(munmap(x, 2 * PAGE), 0) };
    moved(me);
    println!("jit OK");
}
