//! ELF64 loader + initial System V stack / auxv (design doc §2.1).
use crate::backend::CpuBackend;
use crate::mem::{GuestMemory, PAGE, page_down, page_up};
use engine_abi::errno::*;
use engine_abi::flags::*;
use goblin::elf::{Elf, header, program_header as ph};
use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
pub struct LoadedElf {
    pub entry: u64,
    pub bias: u64,
    /// Lowest / highest mapped address of the image.
    pub lo: u64,
    pub hi: u64,
    pub phdr: u64,
    pub phnum: u64,
    pub interp: Option<String>,
}

/// ENOEXEC for what is no program of ours, while execve can still fail. Bad segments are
/// found too late for that on Linux too (`load_elf`). Returns the interpreter's path.
pub fn check(data: &[u8]) -> Result<Option<Vec<u8>>, i32> {
    let elf = Elf::parse(data).map_err(|_| ENOEXEC)?;
    let h = &elf.header;
    let mut loads = (elf.program_headers.iter()).filter(|p| p.p_type == ph::PT_LOAD);
    if !elf.is_64
        || !matches!(h.e_machine, header::EM_X86_64 | header::EM_AARCH64)
        || !matches!(h.e_type, header::ET_DYN | header::ET_EXEC)
        || loads.next().is_none()
    {
        return Err(ENOEXEC);
    }
    let path = elf.interpreter.and_then(|s| s.split('\0').next());
    Ok(path.map(|s| s.as_bytes().to_vec()))
}

/// For linux/arm64? (`check` accepts that and x86-64.)
pub fn is_arm64(data: &[u8]) -> bool {
    data.get(18..20) == Some(&header::EM_AARCH64.to_le_bytes())
}

/// Was it linked by Go's linker? It leaves a note of its own (the build id).
pub fn is_go(data: &[u8]) -> bool {
    Elf::parse(data).is_ok_and(|e| {
        let notes = e.program_headers.iter().filter(|p| p.p_type == ph::PT_NOTE);
        notes.into_iter().any(|p| {
            let at = p.p_offset as usize;
            let n = at
                .checked_add(p.p_filesz as usize)
                .and_then(|e| data.get(at..e));
            n.is_some_and(|n| n.windows(8).any(|w| w == b"\x04\0\0\0Go\0\0"))
        })
    })
}

/// The PT_LOAD segments by address; EINVAL for one that would lead out of its own memory or
/// the address space.
fn segments<'a>(elf: &'a Elf) -> Result<Vec<&'a goblin::elf::ProgramHeader>, i32> {
    let mut loads: Vec<_> = elf
        .program_headers
        .iter()
        .filter(|p| p.p_type == ph::PT_LOAD)
        .collect();
    if loads.iter().any(|p| {
        p.p_filesz > p.p_memsz
            || p.p_offset.checked_add(p.p_filesz).is_none()
            || (p.p_vaddr.checked_add(p.p_memsz)).is_none_or(|e| e >= 1 << 47)
            || p.p_vaddr.wrapping_sub(p.p_offset) & 0xfff != 0
    }) {
        return Err(EINVAL);
    }
    loads.sort_by_key(|p| p.p_vaddr);
    Ok(loads)
}

/// Maps an ELF64 image that `check` accepted. `main` = PIE main executable (placed bottom-up so the
/// brk heap can follow it); other ET_DYN images (the interpreter) go top-down. What the file does not have
/// reads as zeroes.
pub fn load_elf(
    mem: &GuestMemory,
    cpu: &dyn CpuBackend,
    data: &[u8],
    main: bool,
) -> Result<LoadedElf, i32> {
    let elf = Elf::parse(data).map_err(|_| ENOEXEC)?;
    let is_dyn = elf.header.e_type == header::ET_DYN;
    let loads = segments(&elf)?;
    let min = page_down(loads.iter().map(|p| p.p_vaddr).min().ok_or(ENOEXEC)?);
    let max = page_up(
        loads
            .iter()
            .map(|p| p.p_vaddr + p.p_memsz)
            .max()
            .ok_or(ENOEXEC)?,
    );
    let span = max - min;
    let bias = if !is_dyn {
        mem.map(min, span, PROT_NONE, true, false, "[image]")?;
        0
    } else {
        let base = if main {
            mem.find_free_bottom_up(span)?
        } else {
            mem.map(0, span, PROT_NONE, false, false, "[image]")?
        };
        if main {
            mem.map(base, span, PROT_NONE, true, false, "[image]")?;
        }
        base - min
    };
    // Map RW and copy; pages shared by two segments are mapped once.
    let mut mapped_to = 0u64;
    for p in &loads {
        let (s, e) = (
            page_down(bias + p.p_vaddr),
            page_up(bias + p.p_vaddr + p.p_memsz),
        );
        let from = s.max(mapped_to);
        if e > from {
            mem.map(
                from,
                e - from,
                PROT_READ | PROT_WRITE,
                true,
                false,
                "[image]",
            )?;
            mapped_to = e;
        }
        let (off, n) = (p.p_offset as usize, p.p_filesz as usize);
        let src = &data[off.min(data.len())..(off + n).min(data.len())];
        let to = (bias + p.p_vaddr) as *mut u8;
        // SAFETY: [bias+vaddr, +filesz) lies inside the RW pages mapped just above.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), to, src.len()) };
    }
    // Known function entry points stay patch-window boundaries for the rewriter.
    let mut funcs = HashSet::new();
    for s in elf.syms.iter().chain(elf.dynsyms.iter()) {
        if s.st_type() == goblin::elf::sym::STT_FUNC && s.st_value != 0 {
            funcs.insert(bias + s.st_value);
        }
    }
    // Sweep only the code sections of an executable segment: a single R+X LOAD
    // (lld --no-rosegment: Rust's musl cargo) also holds .dynstr/.rela/.rodata,
    // whose bytes decode as fs:/syscall sites and got "patched" (corrupted symbol
    // names). Without section headers the whole segment is swept.
    let code: Vec<(u64, u64)> = elf
        .section_headers
        .iter()
        .filter(|h| {
            h.sh_flags & goblin::elf::section_header::SHF_EXECINSTR as u64 != 0
                && h.sh_type != goblin::elf::section_header::SHT_NOBITS
                && h.sh_addr != 0
        })
        .map(|h| (h.sh_addr, h.sh_addr + h.sh_size))
        .collect();
    let interpreted = elf.header.e_machine == header::EM_AARCH64; // nothing to rewrite
    for p in (loads.iter()).filter(|p| p.p_flags & ph::PF_X != 0 && !interpreted) {
        let (lo, hi) = (p.p_vaddr, p.p_vaddr + p.p_filesz);
        let mut parts: Vec<(u64, u64)> = code
            .iter()
            .map(|&(a, b)| (a.max(lo), b.min(hi)))
            .filter(|(a, b)| a < b)
            .collect();
        if code.is_empty() {
            parts.push((lo, hi));
        }
        for (a, b) in parts {
            crate::rewrite::rewrite_region_with(mem, bias + a, b - a, &funcs).map_err(|e| {
                eprintln!("winlinux: rewrite failed: {e}");
                ENOEXEC
            })?;
        }
        cpu.on_code_invalidate(0, 0);
    }
    // Final protections; a page shared by adjacent segments gets the union.
    let mut ranges: Vec<(u64, u64, u32)> = Vec::new();
    for p in &loads {
        let prot = [
            (ph::PF_R, PROT_READ),
            (ph::PF_W, PROT_WRITE),
            (ph::PF_X, PROT_EXEC),
        ]
        .iter()
        .filter(|(f, _)| p.p_flags & f != 0)
        .fold(0, |a, (_, v)| a | v);
        let (s, e) = (
            page_down(bias + p.p_vaddr),
            page_up(bias + p.p_vaddr + p.p_memsz),
        );
        match ranges.last_mut() {
            Some(last) if s < last.1 => {
                let (ov_end, lp) = (last.1.min(e), last.2);
                last.1 = s;
                ranges.push((s, ov_end, lp | prot));
                if e > ov_end {
                    ranges.push((ov_end, e, prot));
                }
            }
            _ => ranges.push((s, e, prot)),
        }
    }
    for (s, e, p) in ranges.into_iter().filter(|r| r.1 > r.0) {
        mem.protect(s, e - s, p)?;
    }
    let phdr = match elf.program_headers.iter().find(|p| p.p_type == ph::PT_PHDR) {
        Some(p) => bias + p.p_vaddr,
        None => loads
            .iter()
            .find(|p| {
                p.p_offset <= elf.header.e_phoff && elf.header.e_phoff < p.p_offset + p.p_filesz
            })
            .map(|p| bias + p.p_vaddr + (elf.header.e_phoff - p.p_offset))
            .unwrap_or(0),
    };
    Ok(LoadedElf {
        entry: bias + elf.header.e_entry,
        bias,
        lo: bias + min,
        hi: bias + max,
        phdr,
        phnum: elf.header.e_phnum as u64,
        interp: elf.interpreter.map(str::to_string),
    })
}

/// Code (SHF_EXECINSTR) parts of a file mapping [off, off+len), as offsets into the
/// mapping, read from the file's section headers via `read(file_off, buf)` (true =
/// filled). None = not ELF64 or no section headers: sweep the whole mapping. Data
/// in an executable segment must not be swept (see `load_elf`).
pub fn code_ranges(
    read: &dyn Fn(u64, &mut [u8]) -> bool,
    off: u64,
    len: u64,
) -> Option<Vec<(u64, u64)>> {
    let mut eh = [0u8; 64];
    if !read(0, &mut eh) || eh[..5] != *b"\x7fELF\x02" {
        return None;
    }
    let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as u64;
    let u64_at = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let (shoff, shentsize, shnum) = (u64_at(&eh, 0x28), u16_at(&eh, 0x3a), u16_at(&eh, 0x3c));
    if shoff == 0 || shnum == 0 || shentsize < 64 {
        return None;
    }
    let mut sh = vec![0u8; (shentsize * shnum) as usize];
    if !read(shoff, &mut sh) {
        return None;
    }
    const SHF_EXECINSTR: u64 = 4;
    const SHT_NOBITS: u32 = 8;
    let mut out = Vec::new();
    for h in sh.chunks_exact(shentsize as usize) {
        let ty = u32::from_le_bytes(h[4..8].try_into().unwrap());
        if u64_at(h, 8) & SHF_EXECINSTR == 0 || ty == SHT_NOBITS {
            continue;
        }
        let (a, b) = (u64_at(h, 24), u64_at(h, 24).saturating_add(u64_at(h, 32)));
        let (a, b) = (a.max(off), b.min(off + len));
        if a < b {
            out.push((a - off, b - off));
        }
    }
    Some(out)
}

pub const STACK_SIZE: u64 = 8 << 20;
/// Mapped below the RLIMIT_STACK-sized part: programs size their stack from the
/// rlimit (glibc pthread_getattr_np reports `top - RLIMIT_STACK`) and may touch
/// down that far; Linux grows the stack VMA there. A fault on the guard page
/// with RSP there cannot even be dispatched by Windows (no room for the exception
/// frame on the guest stack, B4), so the process would die silently.
const STACK_SLACK: u64 = 1 << 20;

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    // SAFETY: BCryptGenRandom with the system RNG writes exactly b.len() bytes.
    unsafe {
        windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            16,
            windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    b
}

/// Maps an 8 MiB (+ slack) stack (lowest page PROT_NONE guard) and writes argc/argv/envp/auxv.
/// Returns the initial RSP (16-byte aligned, pointing at argc).
pub fn build_stack(
    mem: &GuestMemory,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    execfn: &[u8],
    main: &LoadedElf,
    interp: Option<&LoadedElf>,
) -> Result<u64, i32> {
    let base = mem.map(
        0,
        STACK_SIZE + STACK_SLACK,
        PROT_READ | PROT_WRITE,
        false,
        false,
        "[stack]",
    )?;
    mem.protect(base, PAGE, PROT_NONE)?;
    let mut sp = base + STACK_SIZE + STACK_SLACK;
    let mut push = |b: &[u8]| -> u64 {
        sp -= b.len() as u64 + 1;
        // SAFETY: sp stays within the freshly mapped stack (strings are bounded by E2BIG checks upstream).
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr(), sp as *mut u8, b.len());
            *((sp + b.len() as u64) as *mut u8) = 0;
        }
        sp
    };
    let execfn_p = push(execfn);
    // Ascending and contiguous, argv before envp: setproctitle code (libuv, nginx, redis,
    // postgres) overwrites the strings as one buffer.
    let mut strs = |v: &[Vec<u8>]| {
        let mut p: Vec<u64> = v.iter().rev().map(|a| push(a)).collect();
        p.reverse();
        p
    };
    let envp_p = strs(envp);
    let argv_p = strs(argv);
    let arm = crate::a64::active();
    let plat_p = push(if arm { b"aarch64" } else { b"x86_64" });
    let rnd_p = push(&random16()[..]); // 17 bytes incl. trailing NUL; first 16 are AT_RANDOM
    let (hwcap, min_sigstack) = if arm {
        (crate::a64::HWCAP, 5120)
    } else {
        (
            std::arch::x86_64::__cpuid(1).edx as u64,
            1024 + crate::cpu::frame_xsave_size() as u64,
        )
    };
    let auxv: Vec<(u64, u64)> = vec![
        (AT_HWCAP, hwcap),
        (AT_PAGESZ, PAGE),
        (AT_CLKTCK, 100),
        (AT_PHDR, main.phdr),
        (AT_PHENT, 56),
        (AT_PHNUM, main.phnum),
        (AT_BASE, interp.map_or(0, |i| i.lo)),
        (AT_FLAGS, 0),
        (AT_ENTRY, main.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, rnd_p),
        (AT_HWCAP2, 0),
        (AT_EXECFN, execfn_p),
        (AT_PLATFORM, plat_p),
        (AT_MINSIGSTKSZ, min_sigstack),
        (AT_NULL, 0),
    ];
    let mut words: Vec<u64> = vec![argv.len() as u64];
    words.extend(&argv_p);
    words.push(0);
    words.extend(&envp_p);
    words.push(0);
    for (k, v) in auxv {
        words.extend([k, v]);
    }
    let rsp = (sp - words.len() as u64 * 8) & !15;
    // SAFETY: rsp..rsp+words*8 is below the strings and inside the stack mapping.
    unsafe { std::ptr::copy_nonoverlapping(words.as_ptr(), rsp as *mut u64, words.len()) };
    Ok(rsp)
}

/// First page after `hi` not covered by any mapping (initial program break).
pub fn brk_base_after(mem: &GuestMemory, hi: u64) -> u64 {
    // Start above anything (load-time syscall stubs) inside the heap's growth window,
    // or brk could not grow past it (F48).
    let lo = page_up(hi);
    let top = lo + crate::mem::BRK_MAX;
    mem.vmas()
        .iter()
        .filter(|(s, v)| v.end > lo && *s < top)
        .map(|(_, v)| v.end)
        .fold(lo, u64::max)
}

#[cfg(test)]
mod stack_tests {
    #[test]
    fn argv_then_envp_strings_are_contiguous() {
        let mem = crate::mem::GuestMemory::new().unwrap();
        let e = super::LoadedElf {
            entry: 0,
            bias: 0,
            lo: 0,
            hi: 0,
            phdr: 0,
            phnum: 0,
            interp: None,
        };
        let v = |s: &[&str]| s.iter().map(|x| x.as_bytes().to_vec()).collect::<Vec<_>>();
        let sp = super::build_stack(&mem, &v(&["ab", "c"]), &v(&["X=1", "Y=2"]), b"f", &e, None);
        let want = b"ab\0c\0X=1\0Y=2\0f\0";
        // SAFETY: argv[0] of the stack just built, followed by all its strings.
        let got = unsafe {
            let argv0 = *((sp.unwrap() + 8) as *const *const u8);
            std::slice::from_raw_parts(argv0, want.len())
        };
        assert_eq!(got, want);
    }
}

#[cfg(test)]
mod code_ranges_tests {
    #[test]
    fn only_exec_sections_inside_the_mapping() {
        let mut f = vec![0u8; 0x400];
        f[..5].copy_from_slice(b"\x7fELF\x02");
        f[0x28..0x30].copy_from_slice(&0x200u64.to_le_bytes()); // e_shoff
        f[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        f[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        // (flags, type, offset, size): .dynstr, .text, .bss-like exec NOBITS
        for (k, (fl, ty, o, n)) in [
            (2u64, 3u32, 0x40u64, 0x40u64),
            (6, 1, 0x1100, 0x300),
            (6, 8, 0x1400, 0x100),
        ]
        .into_iter()
        .enumerate()
        {
            let h = 0x200 + k * 64;
            f[h + 4..h + 8].copy_from_slice(&ty.to_le_bytes());
            f[h + 8..h + 16].copy_from_slice(&fl.to_le_bytes());
            f[h + 24..h + 32].copy_from_slice(&o.to_le_bytes());
            f[h + 32..h + 40].copy_from_slice(&n.to_le_bytes());
        }
        let read = |at: u64, b: &mut [u8]| {
            let at = at as usize;
            f.get(at..at + b.len())
                .map(|s| b.copy_from_slice(s))
                .is_some()
        };
        assert_eq!(
            super::code_ranges(&read, 0x1000, 0x1000),
            Some(vec![(0x100, 0x400)])
        );
        assert_eq!(
            super::code_ranges(&read, 0x1200, 0x1000),
            Some(vec![(0, 0x200)])
        );
        assert_eq!(super::code_ranges(&read, 0, 0x1000), Some(vec![]));
        assert_eq!(super::code_ranges(&|_, _| false, 0, 0x1000), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segments_stay_in_their_memory() {
        // ELF header and one PT_LOAD: (offset, vaddr, filesz, memsz)
        let elf = |off: u64, at: u64, file: u64, mem: u64| {
            let mut d = vec![0u8; 256];
            d[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            for (i, v) in [(16, 3u16), (18, 62), (52, 64), (54, 56), (56, 1), (58, 64)] {
                d[i..i + 2].copy_from_slice(&v.to_le_bytes());
            }
            (d[20], d[32], d[64], d[68]) = (1, 64, 1, 5); // version, phoff, PT_LOAD, r-x
            for (i, v) in [(72, off), (80, at), (96, file), (104, mem)] {
                d[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
            assert_eq!(check(&d), Ok(None));
            segments(&Elf::parse(&d).unwrap()).map(|l| l.len())
        };
        assert_eq!(elf(0, 0x1000, 256, 256), Ok(1));
        assert_eq!(elf(0x7000, 0x1000, 256, 256), Ok(1)); // not in the file: zeroes
        for (off, at, file, mem) in [
            (0, 0x1000, 256, 255),
            (1, 0x1000, 256, 256),
            (u64::MAX - 0xfff, 0x1000, 0x1000, 0x1000),
            (0, u64::MAX - 0xfff, 0x1000, 0x1000),
            (0, 0x1000, 256, 1 << 47),
        ] {
            assert_eq!(elf(off, at, file, mem), Err(EINVAL));
        }
    }
}
