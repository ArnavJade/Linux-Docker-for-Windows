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

/// Maps an ELF64 x86-64 image. `main` = PIE main executable (placed bottom-up so the
/// brk heap can follow it); other ET_DYN images (the interpreter) go top-down.
pub fn load_elf(
    mem: &GuestMemory,
    cpu: &dyn CpuBackend,
    data: &[u8],
    main: bool,
) -> Result<LoadedElf, i32> {
    let elf = Elf::parse(data).map_err(|_| ENOEXEC)?;
    if !elf.is_64 || elf.header.e_machine != header::EM_X86_64 {
        return Err(ENOEXEC);
    }
    let is_dyn = match elf.header.e_type {
        header::ET_DYN => true,
        header::ET_EXEC => false,
        _ => return Err(ENOEXEC),
    };
    let loads: Vec<_> = elf
        .program_headers
        .iter()
        .filter(|p| p.p_type == ph::PT_LOAD)
        .collect();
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
        let src = data
            .get(off..off.checked_add(n).ok_or(ENOEXEC)?)
            .ok_or(ENOEXEC)?;
        // SAFETY: [bias+vaddr, +filesz) lies inside the RW pages mapped just above.
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), (bias + p.p_vaddr) as *mut u8, n) };
    }
    // Known function entry points stay patch-window boundaries for the rewriter.
    let mut funcs = HashSet::new();
    for s in elf.syms.iter().chain(elf.dynsyms.iter()) {
        if s.st_type() == goblin::elf::sym::STT_FUNC && s.st_value != 0 {
            funcs.insert(bias + s.st_value);
        }
    }
    for p in loads.iter().filter(|p| p.p_flags & ph::PF_X != 0) {
        crate::rewrite::rewrite_region_with(mem, bias + p.p_vaddr, p.p_filesz, &funcs).map_err(
            |e| {
                eprintln!("winlinux: rewrite failed: {e}");
                ENOEXEC
            },
        )?;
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
    let argv_p: Vec<u64> = argv.iter().map(|a| push(a)).collect();
    let envp_p: Vec<u64> = envp.iter().map(|e| push(e)).collect();
    let plat_p = push(b"x86_64");
    let rnd_p = push(&random16()[..]); // 17 bytes incl. trailing NUL; first 16 are AT_RANDOM
    let hwcap = std::arch::x86_64::__cpuid(1).edx as u64;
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
        (AT_MINSIGSTKSZ, 2048),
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
