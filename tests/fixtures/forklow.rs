// fork with 3.7 GiB reserved at 0x7_1400_0000, where HotSpot puts its heap. The host places
// its own memory at random, so a child can find the range taken (F79): no fork may fail.
// Prints "forklow OK".
unsafe extern "C" {
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> isize;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
}

fn main() {
    let n = std::env::var("FORKS").map_or(20, |a| a.parse().unwrap());
    // more forks (FORKS) or a larger range (GIB) make a collision likelier
    let size = std::env::var("GIB").map_or(0xebe0_0000, |g| g.parse::<usize>().unwrap() << 30);
    // like HotSpot, take another place if the host already sits in this one
    let took = |at: &usize| {
        // SAFETY: PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE.
        unsafe { mmap(*at, size, 0, 0x10_4022, -1, 0) == *at as isize }
    };
    assert!([0x7_1400_0000, 0x6_1400_0000, 0x4_1400_0000].iter().any(took));
    let mut bad = 0;
    for _ in 0..n {
        let mut st = -1;
        // SAFETY: the child only exits.
        unsafe {
            let pid = fork();
            if pid == 0 {
                _exit(7);
            }
            if pid < 0 || waitpid(pid, &mut st, 0) != pid || st != 7 << 8 {
                bad += 1;
            }
        }
    }
    assert_eq!(bad, 0, "failed forks of {n}");
    println!("forklow OK");
}
