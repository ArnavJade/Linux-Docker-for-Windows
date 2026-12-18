//! Load-time / PROT_EXEC syscall rewriter (design doc §2.3).
//!
//! Every `syscall` (0F 05) in freshly mapped guest code is neutralised before the
//! code can run:
//! * jmp path: a window of >= 5 bytes of straight-line instructions around the
//!   `syscall` (no branch target inside, never past a ret/jmp, never back into
//!   NOP/INT3 padding that usually precedes a function start) is replaced with
//!   `jmp rel32` to a stub that replays the displaced instructions (re-encoded by
//!   iced BlockEncoder, which fixes RIP-relative operands), sets RCX to the
//!   return address and jumps to the syscall entry stub.
//! * ud2 path: otherwise the 2 syscall bytes become `ud2` (0F 0B) and the VEH
//!   redirects that exact address to the syscall entry.
//!
//! shortcut: linear-sweep decoding. Data embedded in .text that happens to decode
//! as `syscall` would be patched (corrupting the data), and a real syscall hidden
//! by a misaligned sweep would run unpatched. The Stage 6 DBT backend closes this.
use crate::cpu;
use crate::mem::{GuestMemory, PAGE};
use engine_abi::flags::*;
use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionBlock, Mnemonic,
};
use std::collections::HashSet;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RewriteStats {
    pub syscalls: usize,
    pub jmp_patched: usize,
    pub ud2_patched: usize,
}

const STUB_MAX: usize = 128;

fn is_padding(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Int3 | Mnemonic::Ud2)
        || i.code() == Code::INVALID
}

/// Chooses the instruction window [lo, hi] (indices) containing `idx` to move into a stub.
pub fn plan_window(
    ins: &[Instruction],
    idx: usize,
    targets: &HashSet<u64>,
) -> Option<(usize, usize)> {
    let is_target = |i: &Instruction| targets.contains(&i.ip());
    let (mut lo, mut size) = (idx, 2usize);
    while size < 5 && lo > 0 && !is_target(&ins[lo]) {
        let p = &ins[lo - 1];
        if p.flow_control() != FlowControl::Next || is_padding(p) || p.next_ip() != ins[lo].ip() {
            break;
        }
        lo -= 1;
        size += p.len();
    }
    let mut hi = idx;
    while size < 5 {
        let n = ins.get(hi + 1)?;
        if is_target(n) || is_padding(n) || n.ip() != ins[hi].next_ip() {
            return None;
        }
        hi += 1;
        size += n.len();
        if n.flow_control() != FlowControl::Next && size < 5 {
            return None; // never extend past a ret/jmp/call into the next function
        }
    }
    Some((lo, hi))
}

fn encode(ins: &[Instruction], ip: u64) -> Option<Vec<u8>> {
    if ins.is_empty() {
        return Some(Vec::new());
    }
    BlockEncoder::encode(
        64,
        InstructionBlock::new(ins, ip),
        BlockEncoderOptions::NONE,
    )
    .ok()
    .map(|r| r.code_buffer)
}

fn jmp_abs(out: &mut Vec<u8>, target: u64) {
    out.extend_from_slice(&[0xFF, 0x25, 0, 0, 0, 0]);
    out.extend_from_slice(&target.to_le_bytes());
}

/// Stub bytes for window [lo, hi] containing syscall `idx`, placed at `ip`.
pub fn build_stub(
    ins: &[Instruction],
    lo: usize,
    idx: usize,
    hi: usize,
    ip: u64,
    entry: u64,
) -> Option<Vec<u8>> {
    let mut out = encode(&ins[lo..idx], ip)?;
    let cont = ip + out.len() as u64 + 10 + 14;
    let ret = if hi == idx { ins[idx].next_ip() } else { cont };
    out.extend_from_slice(&[0x48, 0xB9]); // mov rcx, imm64 (Linux: RCX = return RIP)
    out.extend_from_slice(&ret.to_le_bytes());
    jmp_abs(&mut out, entry);
    if hi > idx {
        out.extend(encode(&ins[idx + 1..=hi], cont)?);
        jmp_abs(&mut out, ins[hi].next_ip());
    }
    (out.len() <= STUB_MAX).then_some(out)
}

/// Rewrites all syscalls in [start, start+len). The range must currently be writable.
/// `extra_targets`: known entry points (e.g. ELF symbols) that must stay patch boundaries.
pub fn rewrite_region_with(
    mem: &GuestMemory,
    start: u64,
    len: u64,
    extra_targets: &HashSet<u64>,
) -> Result<RewriteStats, String> {
    // SAFETY: caller guarantees [start, start+len) is mapped and readable.
    let code = unsafe { std::slice::from_raw_parts(start as *const u8, len as usize) };
    let mut st = RewriteStats::default();
    if !code.windows(2).any(|w| w == [0x0F, 0x05]) {
        return Ok(st);
    }
    let ins: Vec<Instruction> = Decoder::with_ip(64, code, start, DecoderOptions::NONE)
        .into_iter()
        .collect();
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
    let sites: Vec<usize> = ins
        .iter()
        .enumerate()
        .filter(|(_, i)| i.code() == Code::Syscall)
        .map(|(k, _)| k)
        .collect();
    st.syscalls = sites.len();
    if sites.is_empty() {
        return Ok(st); // 0F 05 bytes only inside other instructions / data
    }
    let entry = cpu::syscall_entry_stub();
    let stub_len = (sites.len() * STUB_MAX) as u64;
    let stub_base = mem
        .map_near(
            start,
            start + len,
            stub_len,
            PROT_READ | PROT_WRITE,
            "[syscall stubs]",
        )
        .map_err(|e| format!("no stub memory near {start:#x}: errno {e}"))?;
    let mut stub_ip = stub_base;
    let mut ud2 = Vec::new();
    let mut patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut covered_until = 0u64; // windows must not overlap
    for &idx in &sites {
        let planned =
            plan_window(&ins, idx, &targets).filter(|&(lo, _)| ins[lo].ip() >= covered_until);
        let stub = planned.and_then(|(lo, hi)| {
            build_stub(&ins, lo, idx, hi, stub_ip, entry).map(|b| (lo, hi, b))
        });
        match stub {
            Some((lo, hi, bytes))
                if (stub_ip as i64 - (ins[lo].ip() as i64 + 5)).unsigned_abs() < (1 << 31) =>
            {
                let site = ins[lo].ip();
                let wlen = (ins[hi].next_ip() - site) as usize;
                let mut p = vec![0xE9];
                p.extend_from_slice(&((stub_ip as i64 - (site as i64 + 5)) as i32).to_le_bytes());
                p.resize(wlen, 0xCC);
                // SAFETY: stub memory was mapped RW above with room for STUB_MAX per site.
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), stub_ip as *mut u8, bytes.len())
                };
                stub_ip += bytes.len().next_multiple_of(16) as u64;
                patches.push((site, p));
                covered_until = ins[hi].next_ip();
                st.jmp_patched += 1;
            }
            _ => {
                ud2.push(ins[idx].ip());
                st.ud2_patched += 1;
            }
        }
    }
    for (site, p) in patches {
        // SAFETY: site lies in the caller's writable code range.
        unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), site as *mut u8, p.len()) };
    }
    for site in ud2 {
        cpu::register_ud2_site(site);
        // SAFETY: as above; overwrite the 2-byte syscall with ud2.
        unsafe { std::ptr::copy_nonoverlapping([0x0F, 0x0B].as_ptr(), site as *mut u8, 2) };
    }
    let used = (stub_ip - stub_base).max(1).next_multiple_of(PAGE);
    if used < stub_len.next_multiple_of(PAGE) {
        let _ = mem.unmap(stub_base + used, stub_len.next_multiple_of(PAGE) - used);
    }
    mem.protect(stub_base, used, PROT_READ | PROT_EXEC)
        .map_err(|e| format!("protect stubs: errno {e}"))?;
    // SAFETY: flushing our own process's instruction cache for ranges we wrote.
    unsafe {
        FlushInstructionCache(GetCurrentProcess(), start as _, len as usize);
        FlushInstructionCache(GetCurrentProcess(), stub_base as _, used as usize);
    }
    Ok(st)
}

pub fn rewrite_region(mem: &GuestMemory, start: u64, len: u64) -> Result<RewriteStats, String> {
    rewrite_region_with(mem, start, len, &HashSet::new())
}
