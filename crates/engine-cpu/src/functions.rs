//! Where a program's functions are, from its `.eh_frame`: the unwind entries (FDEs) of C, C++ and
//! Rust code cover the functions and nothing else. The rewriter takes what it decodes there for
//! code; elsewhere there may be tables (`plan.rs`).
//! A file without section headers (packed, or made by hand) has the code that its entry point leads to.
//! shortcut: 64-bit little-endian files only; others have no known functions.
use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};
use std::collections::HashSet;

/// Reads from a file: true = the buffer was filled.
pub type Read<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

/// A larger table is not read (that of clickhouse, 460000 functions, has 20 MB).
const MAX_FRAMES: u64 = 64 << 20;

fn u16_at(b: &[u8], i: usize) -> Option<u64> {
    let b = b.get(i..i.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?).into())
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    let b = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    let b = b.get(i..i.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

struct Section {
    name: usize,
    ty: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
}

fn sections(read: Read) -> Option<(Vec<Section>, usize)> {
    let mut eh = [0; 64];
    if !read(0, &mut eh) || eh[..6] != *b"\x7fELF\x02\x01" {
        return None;
    }
    let (at, each) = (u64_at(&eh, 0x28)?, u16_at(&eh, 0x3a)?);
    let (count, names) = (u16_at(&eh, 0x3c)?, u16_at(&eh, 0x3e)?);
    if at == 0 || count == 0 || each < 64 {
        return None;
    }
    let mut b = vec![0; Some(each * count).filter(|n| *n <= 16 << 20)? as usize];
    if !read(at, &mut b) {
        return None;
    }
    let section = |h: &[u8]| {
        Some(Section {
            name: u32_at(h, 0)? as usize,
            ty: u32_at(h, 4)?,
            flags: u64_at(h, 8)?,
            addr: u64_at(h, 16)?,
            offset: u64_at(h, 24)?,
            size: u64_at(h, 32)?,
        })
    };
    let all = b.chunks_exact(each as usize).map(section);
    Some((all.collect::<Option<_>>()?, names as usize))
}

/// The functions in [off, off + len) of a file, which lies in one section: (start, end) from
/// `off`, ascending, none in another. Empty: not known.
pub fn functions(read: Read, off: u64, len: u64) -> Vec<(u32, u32)> {
    let mut eh = [0; 64];
    let elf = read(0, &mut eh) && eh[..6] == *b"\x7fELF\x02\x01";
    if elf && u16_at(&eh, 0x3c) == Some(0) {
        return led_to(read, &eh, off, len).unwrap_or_default();
    }
    find(read, off, len).unwrap_or_default()
}

/// The runs of code in [off, off + len) that the entry point leads to by jumps and calls. A run ends
/// where the program need not go on: at a jump or a return, behind a call, which may never
/// return, and at what no compiler writes, as that may be the data behind the last system call.
fn led_to(read: Read, eh: &[u8], off: u64, len: u64) -> Option<Vec<(u32, u32)>> {
    /// Instructions; the supervisor does this for the files of a container.
    const MOST: usize = 1 << 20;
    let (entry, at) = (u64_at(eh, 0x18)?, u64_at(eh, 0x20)?);
    let (each, count) = (u16_at(eh, 0x36)?, u16_at(eh, 0x38)?);
    if entry == 0 || each < 56 {
        return None;
    }
    let from = (0..count).find_map(|k| {
        let mut h = [0; 56];
        if !read(at.checked_add(k * each)?, &mut h) || u32_at(&h, 0)? != 1 {
            return None; // not PT_LOAD
        }
        let (offset, addr, size) = (u64_at(&h, 8)?, u64_at(&h, 16)?, u64_at(&h, 32)?);
        let into = entry.checked_sub(addr).filter(|n| *n < size)?;
        // executable, and the entry is in the part asked about
        let place = offset.checked_add(into)?.checked_sub(off)?;
        (u32_at(&h, 4)? & 1 != 0 && place < len).then_some(place)
    })?;
    let mut code = vec![
        0;
        usize::try_from(len)
            .ok()
            .filter(|n| *n as u64 <= MAX_FRAMES)?
    ];
    if !read(off, &mut code) {
        return None;
    }
    let (mut todo, mut seen, mut out) = (vec![from], HashSet::new(), Vec::new());
    while let Some(from) = todo.pop() {
        let mut d = Decoder::with_ip(64, &code[from as usize..], from, DecoderOptions::NONE);
        let mut end = from;
        while d.can_decode() && seen.len() < MOST && !seen.contains(&d.ip()) {
            let i = d.decode();
            if crate::judge::odd(&i) {
                break;
            }
            seen.insert(i.ip());
            end = i.next_ip();
            if i.op0_kind() == OpKind::NearBranch64 && i.near_branch_target() < len {
                todo.push(i.near_branch_target());
            }
            let call = matches!(
                i.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            );
            if call || crate::judge::ends(&i) {
                break;
            }
        }
        if from < end {
            out.push((from as u32, end as u32));
        }
    }
    Some(in_order(out))
}

/// Ascending, and none in another.
fn in_order(mut all: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    all.sort_unstable();
    let mut end = 0;
    all.retain_mut(|(a, b)| {
        *a = (*a).max(end);
        let any = *a < *b;
        end = end.max(*b);
        any
    });
    all
}

fn find(read: Read, off: u64, len: u64) -> Option<Vec<(u32, u32)>> {
    const SHF_EXECINSTR: u64 = 4;
    const SHT_NOBITS: u32 = 8;
    let (all, names) = sections(read)?;
    let whole = |s: &Section, max: u64| {
        let mut b = vec![0; s.size.min(max + 1) as usize];
        (s.size <= max && read(s.offset, &mut b)).then_some(b)
    };
    let code = all.iter().find(|s| {
        s.flags & SHF_EXECINSTR != 0
            && s.ty != SHT_NOBITS
            && (s.offset..s.offset.saturating_add(s.size)).contains(&off)
    })?;
    // the address of the first byte
    let start = code.addr.checked_add(off - code.offset)?;
    let names = whole(all.get(names)?, 1 << 20)?;
    let named = |s: &&Section| {
        names
            .get(s.name..)
            .is_some_and(|n| n.starts_with(b".eh_frame\0"))
    };
    let frames = all.iter().find(named).filter(|s| s.ty != SHT_NOBITS)?;
    let mut out = Vec::new();
    entries(&whole(frames, MAX_FRAMES)?, frames.addr, |at, n, signal| {
        let early = signal && at >= start && starts_early(read, off + (at - start));
        let from = (at + u64::from(early)).max(start);
        let to = at.saturating_add(n).min(start.saturating_add(len));
        if from < to && at != 0 {
            out.push(((from - start) as u32, (to - start) as u32));
        }
    });
    // the linker may leave the entry of a function it merged with another
    Some(in_order(out))
}

/// glibc's entry for `__restore_rt` begins one byte before the function, as old unwinders look
/// up the address before the one they return to. Others for signal frames (OCaml's) do not.
fn starts_early(read: Read, at: u64) -> bool {
    let mut b = [0; 10];
    // mov rax, 15 (rt_sigreturn); syscall
    read(at, &mut b) && b[1..] == [0x48, 0xC7, 0xC0, 15, 0, 0, 0, 0x0F, 5]
}

/// Calls `f` with the address and length of each function of the table `b`, which is at `addr`,
/// and whether it is where a signal handler returns to.
/// Ends at the first thing it does not understand.
fn entries(b: &[u8], addr: u64, mut f: impl FnMut(u64, u64, bool)) -> Option<()> {
    let (mut at, mut last) = (0, (usize::MAX, (0, false)));
    loop {
        // length, the distance back to the CIE (0 = this is one), start, size
        let mut body = at + 4;
        let mut size = u32_at(b, at)? as usize;
        match size {
            0 => {
                at += 4; // the end of one input file's; crtend.o's is the last
                continue;
            }
            0xffff_ffff => {
                size = usize::try_from(u64_at(b, body)?).ok()?;
                body += 8;
            }
            _ => {}
        }
        let next = body.checked_add(size).filter(|&n| n <= b.len())?;
        let back = u32_at(b, body)? as usize;
        if back != 0 {
            let cie = body.checked_sub(back)?;
            if last.0 != cie {
                last = (cie, encoding(b, cie)?);
            }
            let (how, signal) = last.1;
            let (from, w) = pointer(b, body + 4, how, addr)?;
            let (n, _) = pointer(b, body + 4 + w, how & 7, addr)?;
            f(from, n, signal);
        }
        at = next;
    }
}

/// How the CIE at `at` says that its functions' addresses are written ('R' of its augmentation),
/// and whether they are signal frames ('S').
fn encoding(b: &[u8], at: usize) -> Option<(u8, bool)> {
    let mut i = at + if u32_at(b, at)? == 0xffff_ffff { 12 } else { 4 };
    let version = *b.get(i + 4)?;
    i += 5;
    let n = b.get(i..)?.iter().position(|c| *c == 0)?;
    let what = &b[i..i + n];
    i += n + 1;
    if what.first() != Some(&b'z') {
        return what.is_empty().then_some((0, false));
    }
    let signal = what.contains(&b'S');
    // code and data alignment, the return address register, the length of what follows
    let skip = |i: &mut usize| {
        while b.get(*i)? & 0x80 != 0 {
            *i += 1;
        }
        *i += 1;
        Some(())
    };
    skip(&mut i)?;
    skip(&mut i)?;
    if version == 1 {
        i += 1;
    } else {
        skip(&mut i)?;
    }
    skip(&mut i)?;
    for c in &what[1..] {
        match c {
            b'R' => return Some((*b.get(i)?, signal)),
            b'L' => i += 1,
            b'P' => i += 1 + pointer(b, i + 1, *b.get(i)?, 0)?.1,
            b'S' | b'B' => {}
            _ => return None,
        }
    }
    Some((0, signal))
}

/// The value at `at` in one of DWARF's encodings, and its length. `addr`: of the table.
fn pointer(b: &[u8], at: usize, how: u8, addr: u64) -> Option<(u64, usize)> {
    let (v, n) = match how & 0x0f {
        0 | 4 | 12 => (u64_at(b, at)?, 8),
        2 => (u16_at(b, at)?, 2),
        3 => (u32_at(b, at)?.into(), 4),
        10 => (u16_at(b, at)? as i16 as u64, 2),
        11 => (u32_at(b, at)? as i32 as u64, 4),
        _ => return None,
    };
    let base = match how & 0x70 {
        0 => 0,
        0x10 => addr.wrapping_add(at as u64), // from where it stands
        _ => return None,
    };
    Some((v.wrapping_add(base), n))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with .text at 0x1000 (address 0x401000), and `frames` at 0x800 (0x400800).
    fn file(frames: &[u8]) -> Vec<u8> {
        let mut f = vec![0; 0x2000];
        f[..6].copy_from_slice(b"\x7fELF\x02\x01");
        for (i, v) in [(0x29, 1), (0x3a, 64), (0x3c, 4), (0x3e, 3)] {
            f[i] = v; // section headers at 0x100
        }
        let names = b"\0.eh_frame\0.text\0";
        f[0x400..0x400 + names.len()].copy_from_slice(names);
        f[0x800..0x800 + frames.len()].copy_from_slice(frames);
        for (k, (name, flags, addr, offset, size)) in [
            (11, 6, 0x40_1000, 0x1000, 0x800),
            (1, 2, 0x40_0800, 0x800, frames.len() as u64),
            (0, 0, 0, 0x400, names.len() as u64),
        ]
        .into_iter()
        .enumerate()
        {
            let h = 0x100 + (k + 1) * 64;
            f[h..h + 4].copy_from_slice(&(name as u32).to_le_bytes());
            f[h + 4] = 1;
            for (i, v) in [(8, flags), (16, addr), (24, offset), (32, size)] {
                f[h + i..h + i + 8].copy_from_slice(&u64::to_le_bytes(v));
            }
        }
        f
    }

    /// Without section headers: a program right behind the headers, between zeroes.
    #[test]
    fn code_is_followed_from_the_entry() {
        let mut f = vec![0; 256];
        f[..6].copy_from_slice(b"\x7fELF\x02\x01");
        // the entry; one program header at 64: PT_LOAD r-x of 256 bytes at 0x400000
        for (i, v) in [(0x18, 0x40_0000 + 200), (0x20, 64), (0x36, 56), (0x38, 1)] {
            f[i..i + 4].copy_from_slice(&u32::to_le_bytes(v));
        }
        for (i, v) in [(64, 1), (68, 5), (80, 0x40_0000), (96, 256), (104, 256)] {
            f[i..i + 4].copy_from_slice(&u32::to_le_bytes(v));
        }
        // jmp 1f; two bytes of data that look like a call; 1: mov eax, 60; syscall
        f[200..211].copy_from_slice(&[0xEB, 2, 0x0F, 5, 0xB8, 60, 0, 0, 0, 0x0F, 5]);
        let read = |at: u64, out: &mut [u8]| {
            let from = f.get(at as usize..).and_then(|d| d.get(..out.len()));
            from.map(|d| out.copy_from_slice(d)).is_some()
        };
        let known = functions(&read, 0, 256);
        assert_eq!(known, [(200, 202), (204, 211)]);
        assert_eq!(functions(&read, 0, 200), [], "the entry is elsewhere");
        let p = crate::plan::plan(&f, 0, &Default::default(), &|| known.clone(), None);
        assert_eq!((p.syscalls, p.patches), (1, vec![(204, 7)]));
    }

    #[test]
    fn reads_the_table_of_functions() {
        // a CIE as gcc writes it, "zPLR": personality, LSDA and functions relative
        let mut b = vec![0x1c, 0, 0, 0, 0, 0, 0, 0, 1];
        b.extend(b"zPLR\0");
        b.extend([
            1, 0x78, 16, 7, 0x9b, 1, 2, 3, 4, 0x1b, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
        ]);
        assert_eq!(b.len(), 0x20);
        let mut fde = |at: u64, n: u32| {
            let here = b.len();
            let from = at.wrapping_sub(0x40_0800 + here as u64 + 8) as u32;
            for v in [16, here as u32 + 4, from, n, 0] {
                b.extend(v.to_le_bytes());
            }
        };
        fde(0x40_1100, 0x40);
        fde(0x40_1000, 0x20);
        fde(0x40_1130, 0x20); // overlaps the first
        fde(0x40_9000, 0x20); // elsewhere
        fde(0, 0x20); // the linker removed it
        b.extend([0; 4]);
        let f = file(&b);
        let read = |at: u64, b: &mut [u8]| {
            let part = f.get(at as usize..).and_then(|f| f.get(..b.len()));
            part.map(|p| b.copy_from_slice(p)).is_some()
        };
        let all = [(0, 0x20), (0x100, 0x140), (0x140, 0x150)];
        assert_eq!(functions(&read, 0x1000, 0x800), all);
        assert_eq!(functions(&read, 0x1010, 0x100), [(0, 0x10), (0xf0, 0x100)]);
        assert_eq!(functions(&read, 0x3000, 0x100), []);
        assert_eq!(functions(&|_, _| false, 0x1000, 0x100), []);
        // glibc's __restore_rt at 0x1201, and a signal frame that begins where it says
        let mut b = vec![0x14, 0, 0, 0, 0, 0, 0, 0, 1];
        b.extend(b"zRS\0");
        b.extend([1, 0x78, 16, 1, 0x1b, 0, 0, 0, 0, 0, 0]);
        assert_eq!(b.len(), 0x18);
        for (at, n) in [(0x40_1200u64, 10u32), (0x40_1300, 10)] {
            let here = b.len();
            let from = at.wrapping_sub(0x40_0800 + here as u64 + 8) as u32;
            for v in [16, here as u32 + 4, from, n, 0] {
                b.extend(v.to_le_bytes());
            }
        }
        let mut g = file(&b);
        g[0x1200..0x120a].copy_from_slice(&[0, 0x48, 0xC7, 0xC0, 15, 0, 0, 0, 0x0F, 5]);
        let read = |at: u64, b: &mut [u8]| {
            let part = g.get(at as usize..).and_then(|f| f.get(..b.len()));
            part.map(|p| b.copy_from_slice(p)).is_some()
        };
        let all = [(0x201, 0x20a), (0x300, 0x30a)];
        assert_eq!(functions(&read, 0x1000, 0x800), all);
        // whatever is in the table, it ends
        let mut f = f.clone();
        for i in 0..b.len() {
            for v in [0, 0xff, f[0x800 + i] ^ 0x80] {
                let was = std::mem::replace(&mut f[0x800 + i], v);
                let read = |at: u64, b: &mut [u8]| {
                    let part = f.get(at as usize..).and_then(|f| f.get(..b.len()));
                    part.map(|p| b.copy_from_slice(p)).is_some()
                };
                let got = functions(&read, 0x1000, 0x800);
                assert!(got.iter().all(|(a, b)| a < b && *b <= 0x800));
                assert!(got.windows(2).all(|w| w[0].1 <= w[1].0));
                f[0x800 + i] = was;
            }
        }
    }
}
