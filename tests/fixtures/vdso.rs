//! The vDSO: clocks without a system call. Linux semantics only, also right on real Linux.
use std::arch::asm;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

unsafe extern "C" {
    fn getauxval(kind: u64) -> u64;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn ptrace(request: u64, pid: i32, addr: u64, data: u64) -> i64;
    fn raise(sig: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn signal(sig: i32, handler: usize) -> usize;
    fn setitimer(which: i32, new: *const [i64; 4], old: *mut [i64; 4]) -> i32;
}

fn syscall2(nr: u64, a: u64, b: u64) -> i64 {
    let r: i64;
    unsafe {
        asm!("syscall", inlateout("rax") nr => r, in("rdi") a, in("rsi") b,
            out("rcx") _, out("r11") _)
    };
    r
}

type F2 = extern "C" fn(u64, u64) -> i64;

/// Reads a value of the library at `at`.
fn get<T: Copy>(at: u64) -> T {
    unsafe { (at as *const T).read_unaligned() }
}

fn text(at: u64) -> String {
    let s = unsafe { std::ffi::CStr::from_ptr(at as *const _) };
    s.to_str().unwrap().into()
}

/// Finds a symbol as musl and Go do: through PT_DYNAMIC and the hash table's count.
fn symbol(base: u64, name: &str) -> Option<u64> {
    let (phoff, phnum) = (get::<u64>(base + 32), get::<u16>(base + 56));
    let ph = |k: u64| base + phoff + 56 * k;
    let find = |kind| (0..phnum as u64).map(ph).find(|&p| get::<u32>(p) == kind);
    let load = find(1).expect("PT_LOAD");
    let bias = base + get::<u64>(load + 8) - get::<u64>(load + 16);
    let dynamic = base + get::<u64>(find(2).expect("PT_DYNAMIC") + 8);
    let tag = |t: u64| {
        (0..)
            .map(|k| dynamic + 16 * k)
            .take_while(|&d| get::<u64>(d) != 0)
            .find(|&d| get::<u64>(d) == t)
            .map(|d| bias + get::<u64>(d + 8))
    };
    let (strings, symbols) = (tag(5).expect("STRTAB"), tag(6).expect("SYMTAB"));
    let versions = tag(0x6fff_fff0).expect("VERSYM");
    // newer kernels have only DT_GNU_HASH: then try some
    let n = tag(4).map_or(12, |h| get::<u32>(h + 4) as u64);
    let k = (1..n).find(|k| text(strings + get::<u32>(symbols + 24 * k) as u64) == name)?;
    assert!(
        get::<u16>(versions + 2 * k) & 0x7fff > 1,
        "{name} has a version"
    );
    Some(bias + get::<u64>(symbols + 24 * k + 8))
}

static TICKS: AtomicU64 = AtomicU64::new(0);

extern "C" fn tick(_: i32) {
    TICKS.fetch_add(1, SeqCst);
}

fn main() {
    let base = unsafe { getauxval(33) };
    assert!(base != 0 && base % 4096 == 0, "AT_SYSINFO_EHDR");
    assert_eq!(get::<[u8; 4]>(base), *b"\x7fELF");
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let line = maps
        .lines()
        .find(|l| l.ends_with("[vdso]"))
        .expect("in maps");
    assert!(
        line.starts_with(&format!("{base:x}-")) && line.contains(" r-xp "),
        "{line}"
    );

    // the calls at fixed addresses before it, which some kernels are built without
    if maps.contains("[vsyscall]") {
        // SAFETY: a function with this C prototype.
        let time: F2 = unsafe { std::mem::transmute(0xffff_ffff_ff60_0400u64) };
        let day: F2 = unsafe { std::mem::transmute(0xffff_ffff_ff60_0000u64) };
        let (mut t, mut d) = (0i64, [0i64; 2]);
        let r = time(&raw mut t as u64, 0);
        assert!(r > 1_600_000_000 && r == t, "{r} {t}");
        assert_eq!(day(&raw mut d as u64, 0), 0);
        assert!((0..2).contains(&(d[0] - r)), "{d:?} {r}");
    }

    let f = |name: &str| symbol(base, name).unwrap_or_else(|| panic!("no {name}"));
    // SAFETY: functions with these C prototypes.
    let gettime: F2 = unsafe { std::mem::transmute(f("__vdso_clock_gettime")) };
    let day: F2 = unsafe { std::mem::transmute(f("__vdso_gettimeofday")) };
    let time: F2 = unsafe { std::mem::transmute(f("__vdso_time")) };

    let ns = |t: [i64; 2]| t[0] * 1_000_000_000 + t[1];
    let fast = |id: u64| {
        let mut t = [-1i64; 2];
        assert_eq!(gettime(id, &raw mut t as u64), 0, "clock {id}");
        assert!((0..1_000_000_000).contains(&t[1]));
        ns(t)
    };
    let slow = |id: u64| {
        let mut t = [-1i64; 2];
        assert_eq!(syscall2(228, id, &raw mut t as u64), 0);
        ns(t)
    };
    // the same clocks as the system call's, in the order they were read
    for id in [0, 1, 4, 7] {
        for _ in 0..200 {
            let (a, b, c) = (fast(id), slow(id), fast(id));
            assert!(a <= b && b <= c, "clock {id}: {a} {b} {c}");
        }
    }
    // coarse ones, and those that are system calls inside: CPU time, bad ones
    for id in [5, 6] {
        assert!((fast(id) - slow(id)).abs() < 1_000_000_000);
    }
    assert!(fast(2) > 0 && fast(3) > 0);
    let mut t = [0i64; 2];
    assert_eq!(gettime(99, &raw mut t as u64), -22);
    assert_eq!(gettime(u64::MAX, &raw mut t as u64), -22);

    let (before, mut tv) = (fast(0) / 1000, [0i64; 2]);
    assert_eq!(day(&raw mut tv as u64, 0), 0);
    let now = tv[0] * 1_000_000 + tv[1];
    assert!(before <= now && now - before < 1_000_000 && tv[1] < 1_000_000);
    let mut zone = [1i32; 2];
    assert_eq!(day(0, &raw mut zone as u64), 0);
    let mut s = 0i64;
    let r = time(&raw mut s as u64, 0);
    assert!(r == s && (r - tv[0]).abs() <= 1 && (time(0, 0) - r).abs() <= 1);

    // signals that arrive meanwhile
    unsafe {
        signal(14, tick as extern "C" fn(i32) as usize);
        assert_eq!(setitimer(0, &[0, 2000, 0, 2000], std::ptr::null_mut()), 0);
    }
    let (start, mut last) = (fast(1), 0);
    while last < start + 500_000_000 || TICKS.load(SeqCst) < 20 {
        let t = fast(1);
        assert!(t >= last);
        last = t;
        assert!(t < start + 20_000_000_000, "{} signals", TICKS.load(SeqCst));
    }
    unsafe { setitimer(0, &[0; 4], std::ptr::null_mut()) };

    // in a child, one instruction at a time
    let mut st = 0;
    unsafe {
        let pid = fork();
        if pid == 0 {
            ptrace(0, 0, 0, 0); // TRACEME
            raise(19);
            let a = fast(1);
            _exit(if fast(1) >= a { 7 } else { 8 });
        }
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        let mut steps = 0;
        while st & 0xff == 0x7f {
            steps += 1;
            assert_eq!(ptrace(9, pid, 0, 0), 0); // SINGLESTEP
            assert_eq!(waitpid(pid, &mut st, 0), pid);
        }
        assert_eq!(st, 7 << 8, "after {steps} steps");
        assert!(steps > 40, "{steps} steps");
    }
    println!("vdso OK");
}
