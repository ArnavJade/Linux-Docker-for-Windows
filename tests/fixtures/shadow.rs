// The memory of programs built with a sanitizer (gcc -fsanitize=address|thread, go build -race):
// terabytes at fixed places, also where Windows has something of its own, of which they use only
// what describes the program's own memory; and the places where the program itself may be.
// Prints "shadow OK".
unsafe extern "C" {
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    fn munmap(a: usize, n: usize) -> i32;
    fn madvise(a: usize, n: usize, what: i32) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const T: usize = 1 << 40;
const RW: i32 = 3;

/// MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | MAP_NORESERVE
fn fixed(at: usize, len: usize, prot: i32) {
    // SAFETY: nothing of ours is at the places below.
    assert_eq!(unsafe { mmap(at, len, prot, 0x4032, -1, 0) }, at, "{at:#x}+{len:#x}");
}

/// Where AddressSanitizer keeps what it knows of the 8 bytes at `a`.
fn shadow(a: usize) -> *mut u8 {
    ((a >> 3) + 0x7fff_8000) as *mut u8
}

fn main() {
    let local = 0u8;
    let (stack, heap) = (&raw const local as usize, Box::leak(Box::new(5u8)) as *const u8 as usize);
    let code = main as fn() as usize;
    // what ThreadSanitizer accepts
    assert!(stack >= 0x7a00_0000_0000, "{stack:#x}");
    for a in [heap, code] {
        let ok = a < T || (0x5500_0000_0000..0x5680_0000_0000).contains(&a) || a >= 0x7a00_0000_0000;
        assert!(ok, "{a:#x}");
    }

    // AddressSanitizer: low shadow, high shadow, the gap between them, its heap (now and before 2023)
    fixed(0x7fff_7000, 0x1000_0000, RW);
    fixed(0x200_8fff_7000, 0x1000_7fff_8000 - 0x200_8fff_7000, RW);
    fixed(0x8fff_7000, 2 * T, 0);
    for space in [0x5000_0000_0000, 0x6000_0000_0000] {
        fixed(space, 4 * T, 0);
        fixed(space + 0x20_0000_0000, 0x1_0000, RW);
    }
    let block = 0x5020_0000_0010;
    let all = [stack, heap, code, block, 0x6020_0000_0010, 0x40_1000];
    // SAFETY: the shadow of memory that we have, mapped above.
    unsafe {
        for (i, a) in all.into_iter().enumerate() {
            assert_eq!(shadow(a).read_volatile(), 0, "{a:#x}");
            shadow(a).write_volatile(i as u8 + 1);
        }
        (block as *mut u64).write_volatile(77);
        let same = || (0..all.len()).all(|i| shadow(all[i]).read_volatile() == i as u8 + 1);
        assert!(same());
        let pid = fork();
        if pid == 0 {
            let ok = same() && (block as *const u64).read_volatile() == 77;
            shadow(block).write_volatile(99);
            let elsewhere = shadow(0x5030_0000_0000);
            _exit(if ok && elsewhere.read_volatile() == 0 { 0 } else { 1 });
        }
        let mut st = -1;
        assert_eq!((waitpid(pid, &mut st, 0), st), (pid, 0));
        assert!(same());
        // MADV_DONTNEED on a part, and the rest stays
        let page = shadow(block) as usize & !0xfff;
        assert_eq!(madvise(page, 4096, 4), 0);
        assert_eq!((shadow(block).read(), shadow(stack).read()), (0, 1));
        assert_eq!(munmap(0x200_8fff_7000, 0x1000_7fff_8000 - 0x200_8fff_7000), 0);
        // ThreadSanitizer: everything between the parts that the program may use
        fixed(0x200_0000_0000, 14 * T, 0);
        fixed(0x3800_0000_0000, 29 * T, 0);
        fixed(0x5a00_0000_0000, 32 * T, 0);
        fixed(0x1000_0000_0000, 32 * T, RW);
        let s = 0x2abc_def0_0000 as *mut u64;
        s.write_volatile(3);
        assert_eq!((s.read_volatile(), s.add(1 << 20).read_volatile()), (3, 0));
        let shared = mmap(0, 8192, RW, 0x21, -1, 0);
        assert!(shared != usize::MAX);
        (shared as *mut u64).write_volatile(4);
    }
    println!("shadow OK");
}
