//! Where to patch a piece of guest code, and the cache of these plans.
//!
//! Finding the patch sites means decoding all the code (0.8 s for node); applying a plan
//! only touches the sites. A plan holds offsets, so it fits the code at any address. The
//! cache key is a hash of the code itself: entries never go stale and need no
//! invalidation when a file changes.
//! shortcut: entries (a few KB each) are never pruned, until the directory gets large.
use crate::rewrite::{build_stub, is_fs_site, plan_window};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Cache directory; unset = no cache.
pub static CACHE_DIR: OnceLock<PathBuf> = OnceLock::new();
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

/// The plan for `code` at `start`, from the cache if possible.
pub fn plan(code: &[u8], start: u64, targets: &HashSet<u64>) -> Plan {
    let Some(dir) = CACHE_DIR.get().filter(|_| code.len() >= MIN_CACHED) else {
        return analyse(code, start, targets);
    };
    let file = dir.join(key(code, start, targets));
    load(&file, code).unwrap_or_else(|| {
        let p = analyse(code, start, targets);
        store(&file, &p);
        p
    })
}

/// Decodes `code` from its start. Data between functions can leave the sweep out of step
/// with the real instructions. It shows when a REX prefix stands before another prefix,
/// where it has no effect and no compiler puts one: that byte belongs to the instruction
/// before (`sub rsp, 0x48; mov rax, fs:[0x28]` in libgcrypt). A patch must not start there.
fn sweep(code: &[u8], start: u64) -> Vec<Instruction> {
    let prefix = |b: u8| matches!(b, 0x26 | 0x2E | 0x36 | 0x3E | 0x40..=0x4F | 0x64..=0x67 | 0xF0 | 0xF2 | 0xF3);
    let mut d = Decoder::with_ip(64, code, start, DecoderOptions::NONE);
    let mut ins = Vec::with_capacity(code.len() / 4);
    while d.can_decode() {
        let at = d.position();
        if code[at] & 0xF0 == 0x40 && code.get(at + 1).is_some_and(|b| prefix(*b)) {
            d.set_position(at + 1).expect("inside the code");
            d.set_ip(start + at as u64 + 1);
            continue;
        }
        ins.push(d.decode());
    }
    ins
}

fn analyse(code: &[u8], start: u64, extra_targets: &HashSet<u64>) -> Plan {
    let ins = sweep(code, start);
    let mut targets = extra_targets.clone();
    for i in &ins {
        if matches!(
            i.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::Call
        ) {
            let t = i.near_branch_target();
            if t != 0 {
                targets.insert(t);
            }
        }
    }
    let mut p = Plan::default();
    let mut covered_until = 0u64; // windows must not overlap
    for (idx, i) in ins.iter().enumerate() {
        let is_sys = i.code() == Code::Syscall;
        if !is_sys && !is_fs_site(i) {
            continue;
        }
        if is_sys {
            p.syscalls += 1;
        } else {
            p.fs_sites += 1;
        }
        if i.ip() < covered_until {
            continue; // inside the previous window: its stub handles this site too
        }
        let window = plan_window(&ins, idx, &targets)
            .filter(|&(lo, _)| ins[lo].ip() >= covered_until)
            // can it be relocated at all? (any place near the code will do)
            .filter(|&(lo, hi)| build_stub(&ins, lo, hi, start + code.len() as u64, 0).is_some());
        if let Some((lo, hi)) = window {
            let (from, to) = (ins[lo].ip(), ins[hi].next_ip());
            p.patches.push(((from - start) as u32, (to - from) as u8));
            covered_until = to;
        } else if is_sys {
            p.patches.push(((i.ip() - start) as u32, 0));
        } // else fs: site left as is: the VEH repairs FS if it faults
    }
    p
}

fn key(code: &[u8], start: u64, targets: &HashSet<u64>) -> String {
    let mut t: Vec<u32> = targets
        .iter()
        .filter_map(|t| t.checked_sub(start))
        .filter(|&t| t < code.len() as u64)
        .map(|t| t as u32)
        .collect();
    t.sort_unstable();
    let mut h = Sha256::new();
    // a change to the analysis makes new keys
    h.update(include_str!("plan.rs"));
    h.update(include_str!("rewrite.rs"));
    h.update((t.len() as u64).to_le_bytes());
    let t: Vec<u8> = t.iter().flat_map(|t| t.to_le_bytes()).collect();
    h.update(&t);
    h.update(code);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn store(file: &Path, p: &Plan) {
    let mut b = Vec::with_capacity(40 + p.patches.len() * 5);
    b.extend(p.syscalls.to_le_bytes());
    b.extend(p.fs_sites.to_le_bytes());
    for (off, len) in &p.patches {
        b.extend(off.to_le_bytes());
        b.push(*len);
    }
    let sum = Sha256::digest(&b);
    b.extend_from_slice(&sum);
    // Renamed into place whole; failing only costs the next exec the analysis.
    let tmp = file.with_extension(std::process::id().to_string());
    if std::fs::write(&tmp, b).is_err() || std::fs::rename(&tmp, file).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// A wrong patch corrupts the program, so a damaged entry must read as missing.
fn load(file: &Path, code: &[u8]) -> Option<Plan> {
    let b = std::fs::read(file).ok()?;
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
    fn cached_plans_are_exact_or_missing() {
        // mov eax,1; syscall; ret | syscall alone between a target and ret | mov rax,fs:[0]
        let mut code = vec![0xB8, 1, 0, 0, 0, 0x0F, 0x05, 0xC3, 0x0F, 0x05, 0xC3];
        code.extend([0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0, 0xC3]);
        let base = 0x10_0000;
        let targets = HashSet::from([base + 8]);
        let p = analyse(&code, base, &targets);
        assert_eq!((p.syscalls, p.fs_sites), (2, 1));
        assert_eq!(p.patches, [(0, 7), (8, 0), (11, 9)]);
        // the same code elsewhere: same plan, same key; another entry point: other key
        let moved = HashSet::from([base + 0x5008]);
        assert_eq!(analyse(&code, base + 0x5000, &moved), p);
        assert_eq!(
            key(&code, base, &targets),
            key(&code, base + 0x5000, &moved)
        );
        assert_ne!(
            key(&code, base, &targets),
            key(&code, base, &HashSet::new())
        );

        // a table, then `sub rsp, 0x48; mov rax, fs:[0x28]`: the sweep is out of step here
        let mut code = vec![1, 2, 3, 8, 9, 0x0A, 0x0B];
        code.extend([0x48, 0x83, 0xEC, 0x48]);
        code.extend([0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0, 0xC3]);
        let p = analyse(&code, base, &HashSet::new());
        assert_eq!(p.patches, [(11, 9)], "the 0x48 before is not part of it");

        let f = std::env::temp_dir().join(format!("wl-plan-{}", std::process::id()));
        store(&f, &p);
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
