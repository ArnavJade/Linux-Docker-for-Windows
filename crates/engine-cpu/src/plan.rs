//! Where to patch a piece of guest code, and the cache of these plans.
//!
//! Finding the patch sites means decoding all the code (0.8 s for node); applying a plan
//! only touches the sites. A plan holds offsets, so it fits the code at any address. The
//! cache key is a hash of the code itself: entries never go stale and need no
//! invalidation when a file changes.
//!
//! A wrong plan corrupts the programs of every container that loads the code. Sandboxed
//! containers can therefore only read the cache; the supervisor makes the entries (`ask`,
//! `serve`) from the bytes it is sent, under a key it computes itself.
//!
//! Data that looks like code must not be patched: `functions.rs`, `judge.rs`.
//! shortcut: entries (a few KB each) are never pruned, until the directory gets large.
use crate::functions::{Read, functions};
use crate::judge::Judge;
use crate::rewrite::{build_stub, is_fs_site, plan_window};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Cache directory; unset = no cache.
pub static CACHE_DIR: OnceLock<PathBuf> = OnceLock::new();
/// Set in a sandbox, where the cache is read-only: sends (entry points, code) to the
/// supervisor's `serve` and returns its answer. The third is the `Part` or empty, the last the
/// functions if there is none.
pub static ASK: OnceLock<Ask> = OnceLock::new();
pub type Ask = fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>;
/// Tells where the functions are in the code (`functions::functions`).
pub type Known<'a> = &'a dyn Fn() -> Vec<(u32, u32)>;
/// Where code comes from: hash of a blob of the store, offset and length in it. Such code
/// has a key without being read, and is not sent: the supervisor reads the blob itself.
pub type Part = [u8; 48];

pub fn part(blob: &[u8; 32], offset: u64, len: u64) -> Part {
    let mut p = [0; 48];
    p[..32].copy_from_slice(blob);
    p[32..40].copy_from_slice(&offset.to_le_bytes());
    p[40..].copy_from_slice(&len.to_le_bytes());
    p
}
/// Smaller code is decoded faster than a file is opened.
const MIN_CACHED: usize = 64 << 10;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    pub syscalls: u32,
    pub fs_sites: u32,
    /// (offset, length), ascending: a window to move into a stub, or with length 0 a
    /// `syscall` to turn into ud2.
    pub patches: Vec<(u32, u8)>,
}

/// The plan for `code` at `start`, from the cache if possible. `from`: where the code is from;
/// that file then has the functions that `known` tells.
pub fn plan(
    code: &[u8],
    start: u64,
    targets: &HashSet<u64>,
    known: Known,
    from: Option<Part>,
) -> Plan {
    let mut t: Vec<u32> = targets
        .iter()
        .filter_map(|t| t.checked_sub(start))
        .filter(|&t| t < code.len() as u64)
        .map(|t| t as u32)
        .collect();
    t.sort_unstable();
    let own = || analyse(code, start, &t, &known(), usize::MAX).expect("no limit");
    let Some(dir) = CACHE_DIR.get().filter(|_| code.len() >= MIN_CACHED) else {
        return own();
    };
    let t: Vec<u8> = t.iter().flat_map(|t| t.to_le_bytes()).collect();
    let from = from.as_ref().map_or(&[][..], |p| p);
    // the file of a `Part` decides about its functions, so they are looked up only if needed
    let mut k = Vec::new();
    if from.is_empty() {
        let both = known().into_iter().flat_map(|(a, b)| [a, b]);
        k.extend(both.flat_map(u32::to_le_bytes));
    }
    let file = dir.join(key(if from.is_empty() { code } else { from }, &t, &k));
    if let Some(p) = load(&file, code) {
        return p;
    }
    if let Some(ask) = ASK.get() {
        return ask(&t, if from.is_empty() { code } else { &[] }, from, &k)
            .and_then(|b| decode(&b, code))
            .unwrap_or_else(own);
    }
    let p = own();
    store(&file, &encode(&p));
    p
}

/// The supervisor's side of `ASK`: a cache entry for `code`, which may be hostile; `from` is
/// empty or the `Part` it was read from, and `read` reads that file. One at a time and with bounded memory, since this
/// runs outside the container's limits.
pub fn serve(
    targets: &[u8],
    code: &[u8],
    from: &[u8],
    known: &[u8],
    read: Read,
) -> Option<Vec<u8>> {
    /// Instructions around patch sites, 40 bytes each; mongod has about 2 million.
    const MAX_KEPT: usize = 8 << 20;
    /// Entries one container can add.
    const MAX_STORED: u32 = 4096;
    static STORED: Mutex<u32> = Mutex::new(0);
    let dir = CACHE_DIR.get()?;
    let (t, []) = targets.as_chunks() else {
        return None;
    };
    let t: Vec<u32> = t.iter().map(|t| u32::from_le_bytes(*t)).collect();
    let (k, []) = known.as_chunks() else {
        return None;
    };
    let mut k: Vec<u32> = k.iter().map(|t| u32::from_le_bytes(*t)).collect();
    if !(MIN_CACHED..u32::MAX as usize).contains(&code.len()) || !t.is_sorted() {
        return None;
    }
    if !k.is_sorted()
        || !k.len().is_multiple_of(2)
        || k.last().is_some_and(|e| *e as usize > code.len())
    {
        return None;
    }
    let mut stored = STORED.lock().unwrap_or_else(|e| e.into_inner());
    let file = dir.join(key(
        if from.is_empty() { code } else { from },
        targets,
        known,
    ));
    if let Some(p) = load(&file, code) {
        return Some(encode(&p)); // another container's
    }
    if let Some((_, at)) = from.split_first_chunk::<32>() {
        // not what the container says: all containers get this entry
        let offset = u64::from_le_bytes(*at.first_chunk()?);
        let all = functions(read, offset, code.len() as u64);
        k = all.into_iter().flat_map(|(a, b)| [a, b]).collect();
    }
    let k: Vec<(u32, u32)> = k.as_chunks().0.iter().map(|&[a, b]| (a, b)).collect();
    let b = encode(&analyse(code, 1 << 32, &t, &k, MAX_KEPT)?);
    if *stored < MAX_STORED {
        *stored += 1;
        store(&file, &b);
    }
    Some(b)
}

/// Decodes `code` from its start. Data between functions can leave the sweep out of step
/// with the real instructions. It shows when a REX prefix stands before another prefix,
/// where it has no effect and no compiler puts one: that byte belongs to the instruction
/// before (`sub rsp, 0x48; mov rax, fs:[0x28]` in libgcrypt). A patch must not start there.
/// `padded`: zeroes behind a function may be padding (Free Pascal), and code goes on at a multiple
/// of 16. As instructions they would swallow its first bytes.
fn sweep(code: &[u8], start: u64, padded: bool) -> impl Iterator<Item = Instruction> + '_ {
    let prefix = |b: u8| matches!(b, 0x26 | 0x2E | 0x36 | 0x3E | 0x40..=0x4F | 0x64..=0x67 | 0xF0 | 0xF2 | 0xF3);
    let mut d = Decoder::with_ip(64, code, start, DecoderOptions::NONE);
    let mut ended = false;
    std::iter::from_fn(move || {
        while d.can_decode() {
            let at = d.position();
            if std::mem::take(&mut ended) && code[at] == 0 {
                let zeroes = code[at..].iter().take_while(|b| **b == 0).count();
                let next = ((start + (at + zeroes) as u64) & !15).saturating_sub(start) as usize;
                if next > at {
                    d.set_position(next).expect("inside the code");
                    d.set_ip(start + next as u64);
                    continue;
                }
            }
            if code[at] & 0xF0 == 0x40 && code.get(at + 1).is_some_and(|b| prefix(*b)) {
                d.set_position(at + 1).expect("inside the code");
                d.set_ip(start + at as u64 + 1);
                continue;
            }
            let i = d.decode();
            ended = padded && crate::judge::ends(&i);
            return Some(i);
        }
        None
    })
}

/// One bit per code byte: the addresses that are jumped to.
struct Targets {
    start: u64,
    bits: Vec<u64>,
}

impl Targets {
    fn insert(&mut self, ip: u64) {
        let at = ip.wrapping_sub(self.start);
        if let Some(w) = self.bits.get_mut((at / 64) as usize) {
            *w |= 1 << (at % 64);
        }
    }
    fn contains(&self, ip: u64) -> bool {
        let at = ip.wrapping_sub(self.start);
        let w = self.bits.get((at / 64) as usize);
        w.is_some_and(|w| w >> (at % 64) & 1 != 0)
    }
}

/// `entries`: offsets of known entry points. `known`: where functions are, ascending; what is
/// elsewhere may be data. None = more than `max_kept` instructions to
/// remember.
fn analyse(
    code: &[u8],
    start: u64,
    entries: &[u32],
    known: &[(u32, u32)],
    max_kept: usize,
) -> Option<Plan> {
    /// `plan_window` looks at most 3 instructions to either side of a site.
    const AROUND: usize = 4;
    let mut targets = Targets {
        start,
        bits: vec![0; code.len().div_ceil(64)],
    };
    for t in entries.iter().chain(known.iter().map(|(a, _)| a)) {
        targets.insert(start + *t as u64);
    }
    let mut p = Plan::default();
    // The instructions around the sites, in order, and which of them are sites (and code).
    let (mut ins, mut sites) = (Vec::new(), Vec::new());
    let (mut before, mut after) = (VecDeque::with_capacity(AROUND + 1), 0);
    // each function by itself, and each gap between two
    let mut at = 0;
    let end = (code.len() as u32, code.len() as u32);
    let parts = known.iter().chain([&end]).flat_map(|&(a, b)| {
        let gap = (std::mem::replace(&mut at, b), a, false);
        [gap, (a, b, true)]
    });
    for (from, to, function) in parts.filter(|(a, b, _)| a < b) {
        let mut judge = (!function).then(Judge::default);
        let code = &code[from as usize..to as usize];
        for i in sweep(code, start + from as u64, !function) {
            if matches!(
                i.flow_control(),
                FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch
                    | FlowControl::Call
            ) {
                targets.insert(i.near_branch_target());
            }
            let site = (i.code() == Code::Syscall || is_fs_site(&i)).then_some(sites.len());
            if site.is_some() {
                ins.extend(before.drain(..));
                sites.push((ins.len(), function));
                after = AROUND + 1;
                if ins.len() > max_kept {
                    return None;
                }
            }
            if let Some(j) = &mut judge {
                j.next(&i, site, |s: usize| sites[s].1 = true);
            }
            if after > 0 {
                after -= 1;
                ins.push(i);
            } else {
                before.push_back(i);
                if before.len() > AROUND {
                    before.pop_front();
                }
            }
        }
        if let Some(j) = judge {
            j.finish(|s| sites[s].1 = true);
        }
    }
    let mut covered_until = 0u64; // windows must not overlap
    for idx in sites.into_iter().filter(|s| s.1).map(|s| s.0) {
        let i: &Instruction = &ins[idx];
        if i.code() == Code::Syscall {
            p.syscalls += 1;
        } else {
            p.fs_sites += 1;
        }
        if i.ip() < covered_until {
            continue; // inside the previous window: its stub handles this site too
        }
        // what the window before has is not to be had: then what comes behind the site
        let edge = |ip| ip == covered_until || targets.contains(ip);
        let window = plan_window(&ins, idx, edge)
            .filter(|&(lo, _)| ins[lo].ip() >= covered_until)
            // can it be relocated at all? (any place near the code will do)
            .filter(|&(lo, hi)| build_stub(&ins, lo, hi, start + code.len() as u64, 0).is_some());
        if let Some((lo, hi)) = window {
            let (from, to) = (ins[lo].ip(), ins[hi].next_ip());
            p.patches.push(((from - start) as u32, (to - from) as u8));
            covered_until = to;
        } else if i.code() == Code::Syscall {
            p.patches.push(((i.ip() - start) as u32, 0));
        } // else fs: site left as is: the VEH repairs FS if it faults
    }
    Some(p)
}

/// `targets`: the offsets of the entry points, ascending, as bytes; `known`: the functions,
/// likewise. `code` or its `Part`, which is too short to be the code of anything cached
/// (`MIN_CACHED`); a `Part` goes without `known`.
fn key(code: &[u8], targets: &[u8], known: &[u8]) -> String {
    let mut h = Sha256::new();
    // a change to the analysis makes new keys
    h.update(include_str!("plan.rs"));
    h.update(include_str!("rewrite.rs"));
    h.update(include_str!("judge.rs"));
    h.update(include_str!("functions.rs"));
    h.update((targets.len() as u64 / 4).to_le_bytes());
    h.update(targets);
    h.update((known.len() as u64).to_le_bytes());
    h.update(known);
    h.update(code);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn encode(p: &Plan) -> Vec<u8> {
    let mut b = Vec::with_capacity(40 + p.patches.len() * 5);
    b.extend(p.syscalls.to_le_bytes());
    b.extend(p.fs_sites.to_le_bytes());
    for (off, len) in &p.patches {
        b.extend(off.to_le_bytes());
        b.push(*len);
    }
    let sum = Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

fn store(file: &Path, b: &[u8]) {
    // Renamed into place whole; failing only costs the next exec the analysis.
    let tmp = file.with_extension(std::process::id().to_string());
    if std::fs::write(&tmp, b).is_err() || std::fs::rename(&tmp, file).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn load(file: &Path, code: &[u8]) -> Option<Plan> {
    decode(&std::fs::read(file).ok()?, code)
}

/// A wrong patch corrupts the program, so a damaged entry must read as missing.
fn decode(b: &[u8], code: &[u8]) -> Option<Plan> {
    let (b, sum) = b.split_at_checked(b.len().checked_sub(32)?)?;
    if Sha256::digest(b)[..] != *sum {
        return None;
    }
    let u = |b: &[u8]| Some(u32::from_le_bytes(b.try_into().ok()?));
    let patches: Vec<(u32, u8)> = b
        .get(8..)?
        .chunks(5)
        .map(|c| Some((u(c.get(..4)?)?, *c.get(4)?)))
        .collect::<Option<_>>()?;
    let mut end = 0;
    for &(off, len) in &patches {
        let off = off as usize;
        let size = if len == 0 { 2 } else { len as usize };
        if off < end || off + size > code.len() || (len == 0 && code[off..off + 2] != [0x0F, 0x05])
        {
            return None;
        }
        end = off + size;
    }
    Some(Plan {
        syscalls: u(&b[..4])?,
        fs_sites: u(&b[4..8])?,
        patches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_site_behind_a_window() {
        let mut code = vec![0x65, 0x48, 0x8B, 0x0C, 0x25, 0x30, 0, 0, 0]; // mov rcx, gs:[0x30]
        code.extend([0x65, 0x48, 0x8B, 0x30]); // mov rsi, gs:[rax]
        code.extend([0x48, 0x89, 0x0C, 0x24]); // mov [rsp], rcx
        code.extend([0x90; 8]);
        let all = [(0, code.len() as u32)];
        let p = super::analyse(&code, 1 << 32, &[], &all, usize::MAX).unwrap();
        assert_eq!(p.patches, [(0, 9), (9, 8)]);
    }

    #[test]
    fn zeroes_between_functions_are_padding() {
        // ret; 3 zeroes | push rbp; mov rbp, rsp; mov rax, rdi; syscall; cmp rax, -4095
        let mut code = vec![0x90; 12];
        code.extend([0xC3, 0, 0, 0, 0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xF8]);
        code.extend([0x0F, 5, 0x48, 0x3D, 1, 0xF0, 0xFF, 0xFF, 0xC3]);
        let p = super::analyse(&code, 1 << 32, &[], &[], usize::MAX).unwrap();
        assert_eq!((p.syscalls, p.patches.len()), (1, 1));
        // where nothing says that the code ended, they are what they are
        code[12] = 0x90;
        let p = super::analyse(&code, 1 << 32, &[], &[], usize::MAX).unwrap();
        assert_eq!(p.syscalls, 0);
    }

    #[test]
    fn cached_plans_are_exact_or_missing() {
        // mov eax,1; syscall; ret | syscall alone between a target and ret | mov rax,fs:[0]
        let mut code = vec![0xB8, 1, 0, 0, 0, 0x0F, 0x05, 0xC3, 0x0F, 0x05, 0xC3];
        code.extend([0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0, 0xC3]);
        let base = 0x10_0000;
        let analyse = |c: &[u8], at, t: &[u32]| {
            let all = [(0, c.len() as u32)];
            analyse(c, at, t, &all, usize::MAX).unwrap()
        };
        let p = analyse(&code, base, &[8]);
        assert_eq!((p.syscalls, p.fs_sites), (2, 1));
        assert_eq!(p.patches, [(0, 7), (8, 0), (11, 9)]);
        // the same code elsewhere: same plan; another entry point: other key
        assert_eq!(analyse(&code, 1 << 32, &[8]), p);
        let eight = 8u32.to_le_bytes();
        assert_ne!(key(&code, &eight, &[]), key(&code, &[], &[]));
        assert_ne!(key(&code, &eight, &[]), key(&code, &[], &eight));
        // far more code between the sites than is remembered
        let mut far = code.clone();
        far.extend([0x90; 100]);
        far.extend(&code);
        let p = analyse(&far, base, &[8, 129]);
        let first = [(0, 7), (8, 0), (11, 9)];
        let second = first.map(|(o, l)| (o + code.len() as u32 + 100, l));
        assert_eq!(p.patches, [first, second].concat());
        assert_eq!(super::analyse(&far, base, &[8, 129], &[], 3), None);

        // a table, then `sub rsp, 0x48; mov rax, fs:[0x28]`: the sweep is out of step here
        let mut code = vec![1, 2, 3, 8, 9, 0x0A, 0x0B];
        code.extend([0x48, 0x83, 0xEC, 0x48]);
        code.extend([0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0, 0xC3]);
        let p = analyse(&code, base, &[]);
        assert_eq!(p.patches, [(11, 9)], "the 0x48 before is not part of it");

        // constants that decode as `fs:` and `syscall`, a function in the middle that uses the
        // register its caller has loaded, constants again
        let table = [0x64, 0x8B, 0x03, 0x0F, 5, 0, 0, 0x64, 0x8B, 0x0B, 0, 0];
        let function = [0x64, 0x48, 0x8B, 0x03, 0x48, 0x89, 0xC1, 0xC3];
        let mixed = [&table[..], &function, &table].concat();
        let with = |known: &[(u32, u32)]| super::analyse(&mixed, base, &[], known, usize::MAX);
        let want = Plan {
            syscalls: 0,
            fs_sites: 1,
            patches: vec![(12, 7)],
        };
        assert_eq!(with(&[(12, 20)]), Some(want));
        assert_eq!(with(&[]), Some(Plan::default()));

        let f = std::env::temp_dir().join(format!("wl-plan-{}", std::process::id()));
        store(&f, &encode(&p));
        assert_eq!(load(&f, &code), Some(p));
        assert_eq!(load(&f, &code[..12]), None, "patch outside the code");
        let good = std::fs::read(&f).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            std::fs::write(&f, bad).unwrap();
            assert_eq!(load(&f, &code), None, "flipped byte {i}");
            std::fs::write(&f, &good[..i]).unwrap();
            assert_eq!(load(&f, &code), None, "cut at {i}");
        }
        std::fs::remove_file(&f).unwrap();
    }
}
