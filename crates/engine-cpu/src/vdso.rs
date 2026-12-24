//! The vDSO (D158): a shared library that the kernel puts into each x86-64 program, so that C
//! libraries, Go and the JVM read clocks without a system call. Ours calls the
//! engine on the guest's stack.
//!
//! This works because Windows' clocks are read in user mode, and a thread that is found in
//! host code is asked again by `cpu::interrupt`: no signal handler ever sees this code.
//! shortcut: no unwind information, so a profiler's stack ends here; no getcpu, which would
//! have to know the affinity (`sched.rs`).
use crate::cpu;
use crate::mem::{GuestMemory, PAGE};
use engine_abi::flags::*;
use std::arch::global_asm;
use windows_sys::Win32::System::Performance::*;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

/// Offset in the syscall entry page of the address of `clock`: that page is at the same place
/// in a fork child, winlinux.exe need not be.
pub(crate) const CLOCK_AT: usize = 0x40;

/// Nanoseconds since the machine started; the same in all processes.
pub fn monotonic() -> u64 {
    const SECOND: u64 = 1_000_000_000;
    let (mut c, mut f) = (0i64, 0i64);
    // SAFETY: plain Win32 queries into locals.
    unsafe {
        QueryPerformanceCounter(&mut c);
        QueryPerformanceFrequency(&mut f);
    }
    let (c, f) = (c as u64, (f as u64).max(1));
    match SECOND % f {
        0 => c * (SECOND / f), // 10 MHz almost everywhere
        _ => (c as u128 * SECOND as u128 / f as u128) as u64,
    }
}

/// Nanoseconds since 1970.
pub fn realtime() -> u64 {
    // SAFETY: a plain Win32 query into a local of integers.
    let t = unsafe {
        let mut t = std::mem::zeroed();
        GetSystemTimePreciseAsFileTime(&mut t);
        t
    };
    let t = (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64;
    t.saturating_sub(116_444_736_000_000_000) * 100 // from 1601
}

/// Of the clocks that the code below lets through.
pub(crate) extern "sysv64" fn clock(id: u64) -> u64 {
    match id {
        0 | 5 => realtime(),
        _ => monotonic(),
    }
}

// Copied into the guest's memory: position-independent, and nothing refers to the outside but
// through the first word, which becomes the address of the syscall entry page.
global_asm!(
    ".globl winlinux_vdso", ".globl winlinux_vdso_end",
    ".globl winlinux_vdso_clock_gettime", ".globl winlinux_vdso_gettimeofday",
    ".globl winlinux_vdso_time",
    "winlinux_vdso:",
    ".quad 0",

    "winlinux_vdso_clock_gettime:", // (edi = clock, rsi = timespec)
    "cmp edi, 7",
    "ja 2f",
    "mov eax, 0xF3", // REALTIME, MONOTONIC, _RAW, both _COARSE, BOOTTIME
    "bt eax, edi",
    "jnc 2f",
    "push rsi", // and the stack is aligned
    "mov rax, [rip + winlinux_vdso]",
    "call [rax + {clock}]",
    "pop rsi",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "mov [rsi], rax",
    "mov [rsi + 8], rdx",
    "xor eax, eax",
    "ret",
    "2:",
    "mov eax, 228",
    "jmp 9f",

    "winlinux_vdso_gettimeofday:", // (rdi = timeval, rsi = timezone)
    "test rdi, rdi",
    "jz 2f",
    "test rsi, rsi",
    "jnz 2f",
    "push rdi",
    "xor edi, edi",
    "mov rax, [rip + winlinux_vdso]",
    "call [rax + {clock}]",
    "pop rdi",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "mov [rdi], rax",
    "mov eax, edx",
    "xor edx, edx",
    "mov ecx, 1000",
    "div ecx",
    "mov [rdi + 8], rax",
    "xor eax, eax",
    "ret",
    "2:",
    "mov eax, 96",
    "jmp 9f",

    "winlinux_vdso_time:", // (rdi = time_t or null)
    "push rdi",
    "xor edi, edi",
    "mov rax, [rip + winlinux_vdso]",
    "call [rax + {clock}]",
    "pop rdi",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "test rdi, rdi",
    "jz 2f",
    "mov [rdi], rax",
    "2:",
    "ret",

    // system call eax, as the stubs of `rewrite.rs` do it
    "9:",
    "lea rcx, [rip + 2f]",
    "mov r11, [rip + winlinux_vdso]",
    "jmp r11",
    "2:",
    "ret",
    "winlinux_vdso_end:",
    clock = const CLOCK_AT,
);

unsafe extern "C" {
    static winlinux_vdso: u8;
    static winlinux_vdso_end: u8;
    static winlinux_vdso_clock_gettime: u8;
    static winlinux_vdso_gettimeofday: u8;
    static winlinux_vdso_time: u8;
}

/// The hash of DT_HASH and of versions.
fn elf_hash(name: &str) -> u32 {
    name.bytes().fold(0, |h: u32, b| {
        let h = (h << 4).wrapping_add(b as u32);
        let top = h & 0xf000_0000;
        (h ^ top >> 24) & !top
    })
}

/// The library as one page: headers, tables, code. `entry`: the syscall entry page.
fn image(entry: u64) -> Vec<u8> {
    let start = &raw const winlinux_vdso as usize;
    let end = &raw const winlinux_vdso_end as usize;
    // SAFETY: the two labels enclose the code above.
    let text = unsafe { std::slice::from_raw_parts(start as *const u8, end - start) };
    let functions = [
        (
            "__vdso_clock_gettime",
            &raw const winlinux_vdso_clock_gettime,
        ),
        ("__vdso_gettimeofday", &raw const winlinux_vdso_gettimeofday),
        ("__vdso_time", &raw const winlinux_vdso_time),
    ];
    const SONAME: &str = "linux-vdso.so.1";
    const VERSION: &str = "LINUX_2.6";
    let mut names = vec![0u8];
    let mut name = |s: &str| {
        let at = names.len() as u64;
        names.extend(s.bytes().chain([0]));
        at
    };
    let (soname, version) = (name(SONAME), name(VERSION));
    let symbols: Vec<u64> = functions.iter().map(|f| name(f.0)).collect();
    let n = functions.len() as u64 + 1; // with the null symbol
    // where things are
    let dynamic = 64 + 2 * 56;
    let symtab = dynamic + 10 * 16;
    let hash = symtab + n * 24;
    let versym = hash + (3 + n) * 4;
    let verdef = (versym + n * 2).next_multiple_of(8);
    let strtab = verdef + 2 * (20 + 8);
    let code = (strtab + names.len() as u64).next_multiple_of(16);
    let size = code + text.len() as u64;
    assert!(size <= PAGE);

    let mut v = Vec::with_capacity(PAGE as usize);
    let mut put = |x: u64, bytes: usize| v.extend_from_slice(&x.to_le_bytes()[..bytes]);
    // ELF header: 64 bits, little endian; ET_DYN, x86-64
    put(0x0001_0102_464c_457f, 8);
    put(0, 8);
    for (x, bytes) in [
        (3, 2),
        (62, 2),
        (1, 4),
        (0, 8),
        (64, 8),
        (0, 8),
        (0, 4),
        (64, 2),
        (56, 2),
        (2, 2),
        (0, 2),
        (0, 2),
        (0, 2),
    ] {
        put(x, bytes);
    }
    // PT_LOAD (R+X), PT_DYNAMIC (R)
    for (kind, flags, at, len, align) in [(1, 5, 0, size, PAGE), (2, 4, dynamic, 160, 8)] {
        put(kind | flags << 32, 8);
        [at, at, at, len, len, align]
            .into_iter()
            .for_each(|x| put(x, 8));
    }
    for (tag, value) in [
        (4, hash),
        (14, soname),
        (5, strtab),
        (6, symtab),
        (10, names.len() as u64),
        (11, 24),
        (0x6fff_fff0, versym),
        (0x6fff_fffc, verdef),
        (0x6fff_fffd, 2),
        (0, 0),
    ] {
        put(tag, 8);
        put(value, 8);
    }
    [0; 3].into_iter().for_each(|x| put(x, 8));
    for (name, (_, at)) in symbols.iter().zip(&functions) {
        put(name | 0x12 << 32 | 1 << 48, 8); // global function, in some section
        put(code + (*at as usize - start) as u64, 8);
        put(0, 8);
    }
    // one bucket, a chain through all symbols
    [1, n, 1, 0].into_iter().for_each(|x| put(x, 4));
    (1..n).for_each(|k| put((k + 1) % n, 4));
    put(0, 2);
    (1..n).for_each(|_| put(2, 2)); // versions
    put(0, (verdef - versym - n * 2) as usize);
    // the library itself (VER_FLG_BASE), then the version of the symbols
    for (flags, index, text, at, next) in [(1, 1, SONAME, soname, 28), (0, 2, VERSION, version, 0)]
    {
        [1, flags, index, 1].into_iter().for_each(|x| put(x, 2));
        [elf_hash(text) as u64, 20, next, at, 0]
            .into_iter()
            .for_each(|x| put(x, 4));
    }
    v.extend_from_slice(&names);
    v.resize(code as usize, 0);
    v.extend_from_slice(text);
    v[code as usize..][..8].copy_from_slice(&entry.to_le_bytes());
    v
}

/// Maps the library; its address, for AT_SYSINFO_EHDR.
pub fn map(mem: &GuestMemory) -> Result<u64, i32> {
    let v = image(cpu::syscall_entry_stub());
    let at = mem.map(0, PAGE, PROT_READ | PROT_WRITE, false, false, "[vdso]")?;
    // SAFETY: a page we just mapped, writable; `image` is no longer than that.
    unsafe { std::ptr::copy_nonoverlapping(v.as_ptr(), at as *mut u8, v.len()) };
    mem.protect(at, PAGE, PROT_READ | PROT_EXEC)?;
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_a_library_with_versions() {
        let v = image(0x1234);
        let e = goblin::elf::Elf::parse(&v).unwrap();
        assert_eq!(e.soname, Some("linux-vdso.so.1"));
        let names: Vec<_> = (e.dynsyms.iter().skip(1))
            .map(|s| (e.dynstrtab.get_at(s.st_name).unwrap(), s.is_function()))
            .collect();
        assert_eq!(names.len(), 3);
        assert!(names.iter().all(|(n, f)| n.starts_with("__vdso_") && *f));
        // goblin finds the versions only through section headers
        let versions = e.dynamic.unwrap().info.verdef as usize;
        let word = |at: usize| u32::from_le_bytes(v[at..][..4].try_into().unwrap());
        let of = |at: usize| (word(at + 8), e.dynstrtab.get_at(word(at + 20) as usize));
        assert_eq!(of(versions).1, Some("linux-vdso.so.1"));
        let second = versions + word(versions + 16) as usize;
        assert_eq!(of(second), (0x03ae_75f6, Some("LINUX_2.6"))); // Go knows this number
        let last = e.dynsyms.iter().last().unwrap().st_value as usize;
        assert_eq!(v[last..][..2], [0x57, 0x31], "time: push rdi, xor edi, edi");
    }

    #[test]
    fn clocks_run() {
        let unix = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
        assert!((clock(0) / 1_000_000_000).abs_diff(unix.as_secs()) <= 1);
        let (a, b) = (clock(1), monotonic());
        assert!(a <= b && b - a < 1_000_000_000);
    }
}
