//! Code that a program writes itself. The rewriter sees code when it is loaded; a `syscall`
//! written later would enter the Windows kernel with a Linux number. So a private page that
//! is writable and executable for the guest is only one of the two on the host, and we look at
//! it each time it runs after a write. A page that only became executable is looked at when it
//! holds the bytes of a `syscall`. Here a `syscall` becomes `ud2`, as there may be no room for
//! a jump, and becomes a `syscall` again before the guest can write to the page.
//! With a Windows userland (`keep_out`) the same is done to `mov reg, gs:[n]`: the .NET Framework
//! in SQL Server compiles it into its code, and there gs: is our own thread block.
use super::*;
use crate::cpu;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, OpKind};
use std::collections::HashSet;

/// A page that changes so often between the two stays both: code that writes to its own page
/// (which counts as `OWN` changes) would get nowhere, and 500 changes take 5 ms.
/// shortcut: what is written after that is not looked at; a translator has no such limit.
const FLIPS: u16 = 512;
const OWN: u16 = 32;

const SYSCALL: [u8; 2] = [0x0F, 0x05];
const UD2: [u8; 2] = [0x0F, 0x0B];

fn has_syscall(b: &[u8]) -> bool {
    // whole blocks without a branch, which the compiler makes vectors of
    let next = b.get(1..).unwrap_or(&[]);
    let mut blocks = b.chunks(64).zip(next.chunks(64));
    blocks
        .any(|(a, n)| (a.iter().zip(n)).fold(false, |f, (x, y)| f | ((*x == 0x0F) & (*y == 0x05))))
}

/// Where a `mov reg, gs:[n]` starts whose first byte is in the first page of `b`.
fn gs_movs(b: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let is = |w: &[u8]| {
        matches!(*w, [0x65, 0x48 | 0x4C, 0x8B, modrm, 0x25, _, n, 0, 0]
            if modrm & 0xC7 == 4 && n < 0x20)
    };
    let all = b.windows(9).take(PAGE as usize).enumerate();
    all.filter(move |(_, w)| is(w)).map(|(i, _)| i)
}

pub(super) fn host_prot(page: u64) -> u32 {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: querying our own address range into a local struct.
    unsafe { VirtualQuery(page as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) };
    mbi.Protect
}

/// The `syscall` instructions that start in the first page of `code`, for a program that has
/// come to `code[at]`: those it can reach from there without leaving the page, and those
/// right behind a load of a number into eax. Not all the bytes that look like one: HotSpot has
/// tables beside its code, and Mono puts a pointer right behind a `call` that never returns: what
/// follows a call must load the number again (F164).
/// shortcut: one that is entered from another page later and has its number from elsewhere is
/// missed, until the page is written again.
fn sites(code: &[u8], at: usize) -> Vec<usize> {
    // places to go on at, and whether rax may hold a number there
    let (mut todo, mut seen) = (vec![(at, true)], HashSet::new());
    let mut out = Vec::new();
    let decoder =
        |from: usize| Decoder::with_ip(64, &code[from..], from as u64, DecoderOptions::NONE);
    while let Some((from, mut number)) = todo.pop() {
        let mut d = decoder(from);
        while d.can_decode() && d.ip() < PAGE && seen.insert((d.ip(), number)) {
            let ins = d.decode();
            let ip = ins.ip() as usize;
            if ins.code() == Code::Syscall && number && !out.contains(&ip) {
                out.push(ip);
            }
            if ins.op0_kind() == OpKind::NearBranch64
                && ins.near_branch_target() < PAGE.min(code.len() as u64)
            {
                todo.push((ins.near_branch_target() as usize, number));
            }
            use FlowControl::*;
            match ins.flow_control() {
                UnconditionalBranch | IndirectBranch | Return | Interrupt | Exception => break,
                Call | IndirectCall => number = false,
                _ => {
                    number |= crate::judge::loads_number(&ins) || ins.code() == Code::Pop_r64;
                }
            }
        }
    }
    let first = code.len().min(PAGE as usize + 1);
    for at in (0..first - 1).filter(|&i| code[i..i + 2] == SYSCALL) {
        // mov eax, imm32 with a number below 512, up to 24 bytes before
        let loads = |k: &usize| matches!(code[*k..], [0xB8, _, 0 | 1, 0, 0, ..]);
        let reaches = |k: usize| {
            let mut d = decoder(k);
            while d.can_decode() && (d.ip() as usize) < at && !d.decode().is_invalid() {}
            d.ip() as usize == at
        };
        // But not in `mov rax, imm64`: .NET's stubs load 0x050F_0000_0003 and the like, the number of
        // a type and of its method. Its upper 16 bits are zero, which no code after a call is.
        let wide = |k: usize| {
            k > 0
                && code[k - 1] & 0xf8 == 0x48
                && matches!(code[k..], [_, _, _, _, _, _, _, 0, 0, ..])
        };
        let hit = (at.saturating_sub(24)..at)
            .filter(loads)
            .any(|k| reaches(k) && (!wide(k) || reaches(k - 1)));
        if hit && !out.contains(&at) {
            out.push(at);
        }
    }
    out
}

impl Inner {
    /// Gives the committed page its host protection.
    fn set(page: u64, prot: u32) {
        let mut old = 0;
        // SAFETY: a committed page of a private mapping; the caller holds the lock.
        unsafe { VirtualProtect(page as _, PAGE as usize, prot, &mut old) };
    }

    /// Puts `b` at `at` (in a page that is only read-only now, or over its end).
    fn poke(at: u64, b: [u8; 2]) {
        for (at, b) in [(at, b[0]), (at + 1, b[1])] {
            let page = page_down(at);
            let was = host_prot(page);
            Self::set(
                page,
                if was & 0xf0 != 0 {
                    PAGE_EXECUTE_READWRITE
                } else {
                    PAGE_READWRITE
                },
            );
            // SAFETY: a committed page of a private mapping, writable now, under the lock.
            unsafe { (at as *mut u8).write(b) };
            Self::set(page, was);
        }
    }

    /// The guest is about to write to [lo, hi): it gets its `syscall`s back.
    pub(super) fn unpatch(lo: u64, hi: u64) {
        for at in cpu::take_ud2_sites(lo, hi) {
            // SAFETY: a private mapping that is readable, under the lock.
            match unsafe { (at as *const [u8; 2]).read() } {
                UD2 => Self::poke(at, SYSCALL),
                [0x0F, cpu::GS_MOV] => Self::poke(at, [0x65, 0x48]),
                [0x0F, cpu::GS_MOV_HIGH] => Self::poke(at, [0x65, 0x4C]),
                _ => {}
            }
        }
    }

    /// A private anonymous [lo, hi) became executable, but not writable: pages with the bytes
    /// of a `syscall`, or what else `turn` changes, wait for it.
    pub(super) fn arm(&self, lo: u64, hi: u64) {
        for page in (lo..hi).step_by(PAGE as usize) {
            // SAFETY: committed and readable; 8 bytes of the next page, if it is part of this.
            let n = (hi - page).min(PAGE + 8) as usize;
            let code = unsafe { std::slice::from_raw_parts(page as *const u8, n) };
            if has_syscall(&code[..n.min(PAGE as usize + 1)])
                || self.keep_out && gs_movs(code).next().is_some()
            {
                Self::set(page, PAGE_READONLY);
            }
        }
    }

    /// The guest wants to write to (`need` = PROT_WRITE) or run the page of `addr`, which its
    /// VMA allows. `rip`: the instruction that does. False: not ours, a real fault.
    pub(super) fn turn(&mut self, addr: u64, need: u32, rip: u64) -> bool {
        let page = page_down(addr);
        let Some((_, v)) = self.vma(page) else {
            return false;
        };
        let (prot, end) = (v.page_prot(), v.end);
        if prot & PROT_EXEC == 0 || prot & need == 0 {
            return false;
        }
        let both = prot & PROT_WRITE != 0;
        let has = host_prot(page);
        let (runs, writes) = (
            has & 0xf0 != 0,
            has & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE) != 0,
        );
        match need {
            PROT_WRITE if writes => return true, // another thread was here first
            PROT_EXEC if runs => return true,
            PROT_WRITE if both => {
                let n = self.flips.entry(page).or_default();
                *n = n.saturating_add(if page_down(rip) == page { OWN } else { 1 });
                if *n > FLIPS {
                    Self::set(page, PAGE_EXECUTE_READWRITE);
                } else {
                    Self::unpatch(page.saturating_sub(1), page + PAGE);
                    Self::set(page, PAGE_READWRITE);
                }
                return true;
            }
            PROT_EXEC => {}
            _ => return false,
        }
        Self::set(page, PAGE_READONLY); // nobody writes while we look
        Self::unpatch(page, page + PAGE); // a fork child has the patches of its parent
        let n = (end - page).min(PAGE + 16) as usize;
        // SAFETY: committed, readable pages of one VMA, under the lock.
        let code = unsafe { std::slice::from_raw_parts(page as *const u8, n) };
        if has_syscall(&code[..n.min(PAGE as usize + 1)]) {
            let at = if rip < page {
                // SAFETY: the instruction being fetched: it goes on in this page.
                let b = unsafe { std::slice::from_raw_parts(rip as *const u8, 15) };
                let i = Decoder::with_ip(64, b, rip, DecoderOptions::NONE).decode();
                i.next_ip().saturating_sub(page)
            } else {
                rip - page
            };
            for at in sites(code, (at as usize).min(n)) {
                cpu::register_ud2_site(page + at as u64);
                Self::poke(page + at as u64, UD2);
            }
        }
        if self.keep_out {
            for at in gs_movs(code).collect::<Vec<_>>() {
                let high = code[at + 1] == 0x4C;
                cpu::register_ud2_site(page + at as u64);
                let mark = if high { cpu::GS_MOV_HIGH } else { cpu::GS_MOV };
                Self::poke(page + at as u64, [0x0F, mark]);
            }
        }
        let host = if both && self.flips.get(&page).is_some_and(|n| *n > FLIPS) {
            PAGE_EXECUTE_READWRITE
        } else {
            PAGE_EXECUTE_READ
        };
        Self::set(page, host);
        true
    }

    /// We write to [lo, hi) for the guest: pages of it that can only run now stay both.
    pub(super) fn writable(&mut self, lo: u64, hi: u64) {
        for page in (page_down(lo)..hi).step_by(PAGE as usize) {
            if host_prot(page) == PAGE_EXECUTE_READ {
                Self::unpatch(page.saturating_sub(1), page + PAGE);
                Self::set(page, PAGE_READWRITE);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sites;

    #[test]
    fn finds_calls_not_tables() {
        // a table with the bytes 0F 05 in it; xor eax, eax; jmp +3; 0F 05; int3; syscall; ret
        let mut code = vec![0x40, 0x11, 0x0F, 0x05, 0x40, 0x11];
        code.extend([0x31, 0xC0, 0xEB, 3, 0x0F, 5, 0xCC, 0x0F, 5, 0xC3]);
        assert_eq!(sites(&code, 6), [13]);
        // mov eax, 39; mov edi, 5; syscall: also when it is not reached
        code.extend([0xB8, 39, 0, 0, 0, 0xBF, 5, 0, 0, 0, 0x0F, 5]);
        assert_eq!(sites(&code, 6), [13, 26]);
        // mov rax, 0x050F_0000_0003; ret: not even if it is not reached
        code.extend([0x48, 0xB8, 3, 0, 0, 0, 0x0F, 5, 0, 0, 0xC3]);
        assert_eq!(sites(&code, 6), [13, 26]);
        // the same with a call behind it, and a call behind something that ends in 0x48
        code.extend([0x48, 0xB8, 3, 0, 0, 0, 0, 0, 0, 0, 0x0F, 5]);
        code.extend([0x8B, 0x48, 0xB8, 39, 0, 0, 0, 0x0F, 5, 0xC3, 0xCC]);
        assert_eq!(sites(&code, 6), [13, 26, 49, 58]);
    }

    #[test]
    fn what_mono_puts_behind_a_call() {
        // call +0x100; 08 and the pointer 0x5600_0105_0FE0, which decode as `or al, ah; syscall`
        let mut code = vec![0xE8, 0, 1, 0, 0, 8, 0xE0, 0x0F, 5, 1, 0, 0x56, 0, 0];
        code.extend([0xCC; 8]);
        assert_eq!(sites(&code, 0), []);
        // call +0x100; mov rax, rdi; syscall: a number that comes from elsewhere
        let code = [0xE8, 0, 1, 0, 0, 0x48, 0x89, 0xF8, 0x0F, 5, 0xC3];
        assert_eq!(sites(&code, 0), [8]);
        // a jump behind the call to a syscall that is also reached without it
        let code = [0x74, 5, 0xE8, 0, 1, 0, 0, 0x0F, 5, 0xC3];
        assert_eq!(sites(&code, 0), [7]);
    }
}
