// The GS base is the program's own (arch_prctl): programs that bring a Windows userland along
// (SQL Server, Wine) keep their thread block there, and map a page at 0x7ffe0000, where every
// process of Windows has one that cannot go away. Prints "gs OK".
use std::arch::asm;

unsafe extern "C" {
    fn syscall(nr: i64, a: u64, b: u64) -> i64;
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    fn munmap(a: usize, n: usize) -> i32;
    fn mprotect(a: *mut u8, n: usize, prot: i32) -> i32;
    fn getppid() -> i32;
    fn fork() -> i32;
    fn open(path: *const u8, flags: i32) -> i32;
    fn read(fd: i32, to: *mut u8, n: usize) -> isize;
    fn clock_gettime(id: i32, to: *mut u8) -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const ARCH_PRCTL: i64 = 158;
const SET_GS: u64 = 0x1001;
const GET_GS: u64 = 0x1004;

/// gs:[0x30], gs:[0x48] and, with the offset in a register, gs:[0x30] again
fn look() -> [u64; 3] {
    let (a, b, c);
    // SAFETY: reads the block that `own` has set.
    unsafe {
        asm!("mov {}, gs:[0x30]", "mov {}, gs:[0x48]", "mov {2}, gs:[{3}]",
             out(reg) a, out(reg) b, out(reg) c, in(reg) 0x30u64);
    }
    [a, b, c]
}

/// A block like a TEB: its own address at 0x30, a number at 0x48.
fn own(n: u64) -> &'static mut [u64; 512] {
    let t = Box::leak(Box::new([0u64; 512]));
    t[6] = t.as_ptr() as u64;
    t[9] = n;
    // SAFETY: sets this thread's GS base to memory that stays.
    assert_eq!(unsafe { syscall(ARCH_PRCTL, SET_GS, t[6]) }, 0);
    t
}

fn main() {
    let t = own(7);
    let me = t.as_ptr() as u64;
    let mut got = 0u64;
    // SAFETY: writes the base to a local.
    assert_eq!(unsafe { syscall(ARCH_PRCTL, GET_GS, &mut got as *mut u64 as u64) }, 0);
    assert_eq!(got, me);
    assert_eq!(look(), [me, 7, me]);
    // SAFETY: writes to our own block, in the two forms that compilers use.
    unsafe {
        asm!("mov dword ptr gs:[0x50], 5", "mov gs:[0x58], {}", "lock inc dword ptr gs:[0x50]", in(reg) 9u64);
    }
    assert_eq!((t[10], t[11]), (6, 9));

    // each thread has its own, also when they take turns
    let threads: Vec<_> = (100..104u64)
        .map(|n| {
            std::thread::spawn(move || {
                let me = own(n).as_ptr() as u64;
                for i in 0..20_000 {
                    assert_eq!(look(), [me, n, me]);
                    if i % 64 == 0 {
                        // SAFETY: plain call.
                        unsafe { getppid() };
                    }
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    assert_eq!(look(), [me, 7, me]);

    // a DLL that was copied into memory of no file, then made executable
    // SAFETY: memory of our own; the code only loads rax and returns.
    unsafe {
        let p = mmap(0, 8192, 3, 0x22, -1, 0) as *mut u8;
        p.copy_from_nonoverlapping(b"MZ".as_ptr(), 2);
        p.add(0x3C).cast::<u32>().write(0x80);
        p.add(0x80).copy_from_nonoverlapping(b"PE\0\0".as_ptr(), 4);
        // mov eax, 9; mov rax, gs:[rax*8]; add rax, gs:[0x48]; ret
        let code = [
            0xB8, 9, 0, 0, 0, 0x65, 0x48, 0x8B, 0x04, 0xC5, 0, 0, 0, 0,
            0x65, 0x48, 0x03, 0x04, 0x25, 0x48, 0, 0, 0, 0xC3,
        ];
        p.add(4096).copy_from_nonoverlapping(code.as_ptr(), code.len());
        assert_eq!(mprotect(p, 4096, 1), 0);
        assert_eq!(mprotect(p.add(4096), 4096, 5), 0);
        let f: extern "C" fn() -> u64 = std::mem::transmute(p.add(4096));
        assert_eq!(f(), 14);
    }

    const PAGE: usize = 0x7ffe_0000;
    // SAFETY: a page of our own as far as Linux is concerned; the child only looks and ends.
    unsafe {
        assert_eq!(mmap(PAGE, 4096, 3, 0x32, -1, 0), PAGE);
        let p = PAGE as *mut u8;
        p.cast::<u64>().write_volatile(1);
        p.add(0x30).write_bytes(0, 64);
        std::ptr::copy_nonoverlapping(b"C:\\Windows".as_ptr(), p.add(0x30), 10);
        std::hint::black_box(p.cast::<u64>().read_volatile());
        // system calls write there as well
        let fd = open(c"/dev/urandom".as_ptr().cast(), 0);
        assert_eq!(read(fd, p.add(0x330), 4), 4);
        assert_eq!(clock_gettime(0, p.add(0x100)), 0);
        assert_eq!(syscall(228, 0, p.add(0x100) as u64), 0);
        let pid = fork();
        if pid == 0 {
            p.add(8).write_volatile(1);
            _exit(if look() == [me, 7, me] { 0 } else { 1 });
        }
        let mut st = -1;
        assert_eq!((waitpid(pid, &mut st, 0), st), (pid, 0));
        assert_eq!(munmap(PAGE, 4096), 0);
        assert_eq!(mmap(PAGE, 4096, 1, 0x32, -1, 0), PAGE);
    }
    println!("gs OK");
}
