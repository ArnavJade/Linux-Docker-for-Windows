//! ELF64 loader + initial System V stack / auxv (design doc §2.1).
use crate::backend::CpuBackend;
use crate::mem::{At, FileId, GuestMemory, PAGE, page_down, page_up};
use crate::prepared::{Extra, Key};
use crate::section::{Bytes, Object};
use engine_abi::errno::*;
use engine_abi::flags::*;
use goblin::elf::{Elf, header, program_header as ph};
use std::collections::HashSet;
use std::sync::Arc;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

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
            // nothing is mapped from the file then: its offset says nothing
            || p.p_filesz != 0 && p.p_vaddr.wrapping_sub(p.p_offset) & 0xfff != 0
    }) {
        return Err(EINVAL);
    }
    loads.sort_by_key(|p| p.p_vaddr);
    Ok(loads)
}

/// The file of a program or library.
pub struct Source<'a> {
    pub data: &'a [u8],
    /// Its path, for /proc/PID/maps.
    pub name: &'a str,
    pub id: FileId,
    /// The hash of the image's blob it is.
    pub blob: Option<&'a [u8; 32]>,
    /// Of a large one an `Object::image`: what stays as it is there needs no memory of its own.
    pub image: Option<&'a Arc<Object>>,
}

/// Smallest part that is shown from the file instead of copied: each is a view of its own,
/// also in every fork child, and costs about 30 us there.
const MIN_SHOWN: u64 = 128 << 10;

/// The parts of [lo, hi) that are at least `MIN_SHOWN` long and have none of `pages` (sorted).
fn untouched(lo: u64, hi: u64, pages: &[u64]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut from = lo;
    for &p in pages.iter().filter(|p| (lo..hi).contains(p)).chain([&hi]) {
        if p >= from + MIN_SHOWN {
            out.push((from, p));
        }
        from = p + PAGE;
    }
    out
}

/// Maps an ELF64 image that `check` accepted. `main` = PIE main executable (placed bottom-up so the
/// brk heap can follow it); other ET_DYN images (the interpreter) go top-down. What the file does not have
/// reads as zeroes.
pub fn load_elf(
    mem: &GuestMemory,
    cpu: &dyn CpuBackend,
    src: &Source,
    main: bool,
) -> Result<LoadedElf, i32> {
    let (data, name) = (src.data, src.name);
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
        mem.map(min, span, PROT_NONE, true, false, name)?;
        0
    } else {
        let base = if main {
            mem.place_program(span)?
        } else {
            mem.map(0, span, PROT_NONE, false, false, name)?
        };
        if main {
            mem.map(base, span, PROT_NONE, true, false, name)?;
        }
        base - min
    };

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
    let bytes = |at: u64, len: u64| {
        let end = at.saturating_add(len).min(data.len() as u64);
        &data[at.min(end) as usize..end as usize]
    };
    // code that another process has patched already, or that others can have from us
    let range = |p: &ph::ProgramHeader| {
        let at = bias + p.p_vaddr;
        (page_down(at), page_up(at + p.p_memsz))
    };
    let keys: Vec<Option<Key>> = (0..loads.len())
        .map(|k| {
            let (p, (s, e)) = (loads[k], range(loads[k]));
            let alone = (k == 0 || range(loads[k - 1]).1 <= s)
                && loads.get(k + 1).is_none_or(|n| range(n).0 >= e);
            let code = p.p_flags & (ph::PF_X | ph::PF_W) == ph::PF_X && p.p_filesz == p.p_memsz;
            let small = src.image.is_none() && !interpreted;
            let blob = src.blob.filter(|_| alone && code && small)?;
            Some(Key::new(blob, p.p_offset, p.p_filesz, bias + p.p_vaddr, 0))
        })
        .collect();
    let there: Vec<bool> = (keys.iter().zip(&loads))
        .map(|(key, p)| {
            let (s, e) = range(p);
            key.as_ref().is_some_and(|k| k.show(mem, s, e - s, name))
        })
        .collect();
    let mut patches = Vec::new();
    for (k, p) in loads.iter().enumerate() {
        if p.p_flags & ph::PF_X == 0 || interpreted || there[k] {
            continue;
        }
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
            let offset = p.p_offset + (a - lo);
            let code = bytes(offset, b - a);
            let from = src.blob;
            let from = from.map(|blob| crate::plan::part(blob, offset, code.len() as u64));
            let read = |at: u64, out: &mut [u8]| read_from(data, at, out);
            let known = || crate::functions::functions(&read, offset, code.len() as u64);
            let r = crate::rewrite::prepare(mem, code, bias + a, &funcs, &known, from);
            let r = r.map_err(|e| {
                eprintln!("winlinux: rewrite failed: {e}");
                ENOEXEC
            })?;
            patches.push((k, r));
        }
        cpu.on_code_invalidate(0, 0);
    }
    let mut touched: Vec<u64> = patches.iter().flat_map(|(_, p)| p.pages()).collect();
    touched.sort_unstable();
    // Map RW and copy; pages shared by two segments are mapped once.
    let mut mapped_to = 0u64;
    for (k, p) in loads.iter().enumerate() {
        let at = bias + p.p_vaddr;
        let (s, e) = (page_down(at), page_up(at + p.p_memsz));
        let from = s.max(mapped_to);
        if there[k] {
            let offset = page_down(p.p_offset);
            mem.set_file(s, e, FileId { offset, ..src.id });
            mapped_to = e;
            continue;
        }
        let b = bytes(p.p_offset, p.p_filesz);
        // the next segment is copied too, wherever it begins
        let next = loads.get(k + 1).map_or(u64::MAX, |n| bias + n.p_vaddr);
        let have = page_down((at + b.len() as u64).min(next));
        let mut shown = match p.p_flags & ph::PF_W {
            0 if src.image.is_some() => untouched(page_up(at).max(from), have, &touched),
            _ => vec![],
        };
        if e > from {
            let rel: Vec<_> = shown.iter().map(|(a, b)| (a - from, b - from)).collect();
            let to = At::Fixed(from);
            let offset = p.p_offset.wrapping_add(from.wrapping_sub(at));
            // pages behind those of the file are anonymous
            let end = match p.p_filesz {
                0 => from,
                n => page_up(at + n).clamp(from, e),
            };
            let image = src.image.filter(|_| !rel.is_empty());
            let map = |o| mem.map_image(to, end - from, name, o, offset, &rel);
            let rw = PROT_READ | PROT_WRITE;
            if !image.is_some_and(|o| map(o).is_ok()) {
                shown.clear();
                if end > from {
                    mem.map_at(to, end - from, rw, name)?;
                }
            }
            if end > from {
                mem.set_file(from, end, FileId { offset, ..src.id });
            }
            if e > end {
                mem.map_at(At::Fixed(end), e - end, rw, "")?;
            }
            mapped_to = e;
        }
        if !mem.check(at, b.len() as u64, PROT_WRITE) {
            return Err(ENOMEM); // commits all of a large one, too
        }
        let mut cur = at;
        for &(a, next) in shown.iter().chain([&(at + b.len() as u64, 0)]) {
            // SAFETY: the part of [at, + filesz) in front of `a` lies inside the RW pages
            // mapped just above.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    b.as_ptr().add((cur - at) as usize),
                    cur as *mut u8,
                    (a - cur) as usize,
                )
            };
            cur = next;
        }
    }
    let mut extras: Vec<Extra> = loads.iter().map(|_| Extra::default()).collect();
    for (k, p) in patches {
        p.describe(&mut extras[k]);
        p.apply();
    }
    for (k, x) in extras.iter().enumerate().filter(|(k, _)| !there[*k]) {
        if let Some(key) = &keys[k] {
            let (s, e) = range(loads[k]);
            // SAFETY: just made; the guest does not run yet, or not here.
            unsafe { key.publish(s, e - s, x) };
        }
    }
    // SAFETY: flushing our own process's instruction cache for ranges we wrote.
    unsafe { FlushInstructionCache(GetCurrentProcess(), (bias + min) as _, span as usize) };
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

/// Fills `out` from `data`; false if it ends before.
fn read_from(data: &[u8], at: u64, out: &mut [u8]) -> bool {
    let from = data.get(at as usize..).and_then(|d| d.get(..out.len()));
    from.map(|d| out.copy_from_slice(d)).is_some()
}

/// A file of the image that is mapped as a library.
pub struct Library<'a> {
    pub name: &'a str,
    /// All its bytes, and the hash of its blob.
    pub data: &'a Bytes,
    pub blob: &'a [u8; 32],
    /// As in `Source`.
    pub image: Option<&'a Arc<Object>>,
}

/// Maps [offset, offset + len) of a library as `load_elf` does with a program's code, for
/// writing still. None: this does not work, copy it.
pub fn map_library(
    mem: &GuestMemory,
    cpu: &dyn CpuBackend,
    at: At,
    len: u64,
    l: &Library,
    offset: u64,
) -> Option<u64> {
    let len = page_up(len);
    let b = l.data.get(offset as usize..)?;
    let b = &b[..b.len().min(len as usize)];
    let read = |at: u64, out: &mut [u8]| read_from(l.data, at, out);
    let interpreted = is_arm64(l.data);
    // the stubs have to be near, so the place must be known first
    let start = match at {
        At::Fixed(a) => a,
        _ => mem.map_at(at, len, PROT_NONE, l.name).ok()?,
    };
    let to = At::Fixed(start);
    let shared = l.image.is_none() && !interpreted;
    let key = shared.then(|| Key::new(l.blob, offset, len, start, 1));
    if key
        .as_ref()
        .is_some_and(|k| k.show(mem, start, len, l.name))
    {
        return Some(start);
    }
    let done = || {
        let mut patches = Vec::new();
        for (lo, hi) in code_ranges(&read, offset, b.len() as u64)? {
            if interpreted {
                break;
            }
            let code = &b[lo as usize..hi as usize];
            let from = crate::plan::part(l.blob, offset + lo, hi - lo);
            let none = HashSet::new();
            let known = || crate::functions::functions(&read, offset + lo, hi - lo);
            let from = Some(from);
            let p = crate::rewrite::prepare(mem, code, start + lo, &none, &known, from);
            patches.push(p.ok()?);
        }
        let mut touched: Vec<u64> = patches.iter().flat_map(|p| p.pages()).collect();
        touched.sort_unstable();
        let mut shown = Vec::new();
        if let Some(image) = l.image {
            shown = untouched(start, start + page_down(b.len() as u64), &touched);
            shown
                .iter_mut()
                .for_each(|r| *r = (r.0 - start, r.1 - start));
            mem.map_image(to, len, l.name, image, offset, &shown).ok()?;
        } else {
            let rw = PROT_READ | PROT_WRITE;
            mem.map_at(to, len, rw, l.name).ok()?;
        }
        if !mem.check(start, len, PROT_WRITE) {
            return None; // commits all of a large one, too
        }
        let mut cur = 0;
        for &(a, next) in shown.iter().chain([&(b.len() as u64, 0)]) {
            let part = &b[cur as usize..a as usize];
            // SAFETY: the part in front of `a` lies inside the RW pages mapped just above.
            unsafe {
                std::ptr::copy_nonoverlapping(part.as_ptr(), (start + cur) as *mut u8, part.len())
            };
            cur = next;
        }
        let mut extra = Extra::default();
        for p in patches {
            p.describe(&mut extra);
            p.apply();
        }
        if let Some(key) = &key {
            // SAFETY: just made; the guest does not know of it yet.
            unsafe { key.publish(start, len, &extra) };
        }
        // SAFETY: flushing our own process's instruction cache for a range we wrote.
        unsafe { FlushInstructionCache(GetCurrentProcess(), start as _, b.len()) };
        cpu.on_code_invalidate(start, len);
        Some(start)
    };
    let r = done();
    if r.is_none() && !matches!(at, At::Fixed(_)) {
        let _ = mem.unmap(start, len);
    }
    r
}

/// Code (SHF_EXECINSTR) parts of a file mapping [off, off+len), as offsets into the
/// mapping, read from the file's section headers via `read(file_off, buf)` (true =
/// filled). None = not ELF64 or no section headers: sweep the whole mapping. Data
/// in an executable segment must not be swept (see `load_elf`). A PE file, as .NET maps
/// its DLLs, has no Linux code at all.
pub fn code_ranges(
    read: &dyn Fn(u64, &mut [u8]) -> bool,
    off: u64,
    len: u64,
) -> Option<Vec<(u64, u64)>> {
    let mut eh = [0u8; 64];
    if !read(0, &mut eh) {
        return None;
    }
    if eh[..2] == *b"MZ" {
        let (at, mut sign) = (u32::from_le_bytes(eh[60..].try_into().unwrap()), [0; 4]);
        return (read(at.into(), &mut sign) && sign == *b"PE\0\0").then(Vec::new);
    }
    if eh[..5] != *b"\x7fELF\x02" {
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
    let arm = crate::a64::active();
    // shortcut: none for arm64, whose interpreter would need a form of its own
    let vdso = (!arm).then(|| crate::vdso::map(mem)).transpose()?;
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
    let mut auxv: Vec<(u64, u64)> = vec![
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
    auxv.splice(0..0, vdso.map(|at| (AT_SYSINFO_EHDR, at)));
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
        // a .NET DLL has nothing for us, a file that only begins like one may have
        let (mut f, nothing) = (vec![0u8; 0x400], Some(vec![]));
        f[..2].copy_from_slice(b"MZ");
        f[0x3c] = 0x80;
        for (sign, want) in [(b"PE\0\0", nothing), (b"PX\0\0", None)] {
            f[0x80..0x84].copy_from_slice(sign);
            let read = |at: u64, b: &mut [u8]| super::read_from(&f, at, b);
            assert_eq!(super::code_ranges(&read, 0x200, 0x200), want);
        }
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
        assert_eq!(elf(0x123, 0x1000, 0, 256), Ok(1)); // nothing from the file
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
