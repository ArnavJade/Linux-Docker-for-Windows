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
//! * fs: sites: every instruction with an explicit `fs:` memory operand (TLS:
//!   Go's `fs:[-8]`, glibc's stack canary `fs:[0x28]`, musl's `fs:[0]`) is moved
//!   into a stub the same way and expanded to read the guest FS base from a TEB
//!   TLS slot (`expand_fs`). Windows resets the FS base on context switches (F2);
//!   without this every first TLS access after a switch faulted, and the VEH
//!   repair ran Windows exception dispatch ON THE GUEST STACK, which overwrote
//!   neighbouring goroutine stacks in Go programs (F27). Unpatched fs: sites
//!   still fall back to the VEH repair.
//!
//! * gs: sites: the same with the guest's GS base. Here an unpatched one is not repaired: it
//!   reads the TEB of Windows. Only programs with a Windows userland of their own have any.
//!
//! Data in .text can decode as `syscall` or `fs:`, and a patch would corrupt it. Certain
//! is what lies in a function that the file's unwind table tells of (functions.rs);
//! elsewhere the instructions around it decide (judge.rs, F134).
//! shortcut: linear-sweep decoding from the start of each function or gap. A real syscall
//! hidden by a misaligned sweep would run unpatched.
use crate::cpu;
use crate::mem::{GuestMemory, PAGE, page_down};
use crate::plan::{Known, Part};
use crate::prepared::Extra;
use engine_abi::flags::*;
use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, Encoder, FlowControl,
    Instruction, InstructionBlock, InstructionInfoFactory, MemoryOperand, Mnemonic, OpKind,
    Register,
};
use std::collections::HashSet;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RewriteStats {
    pub syscalls: usize,
    pub jmp_patched: usize,
    pub ud2_patched: usize,
    /// `fs:` instructions moved into stubs (the rest keep using the VEH repair).
    pub fs_patched: usize,
    pub fs_sites: usize,
}

pub(crate) const STUB_MAX: usize = 192;

fn is_padding(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Int3 | Mnemonic::Ud2)
        || i.code() == Code::INVALID
}

/// Chooses the instruction window [lo, hi] (indices) containing `idx` to move into a stub.
/// `is_target`: is this address jumped to?
pub fn plan_window(
    ins: &[Instruction],
    idx: usize,
    is_target: impl Fn(u64) -> bool,
) -> Option<(usize, usize)> {
    let is_target = |i: &Instruction| is_target(i.ip());
    let (mut lo, mut size) = (idx, ins[idx].len());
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
        if n.flow_control() == FlowControl::IndirectCall {
            return None; // `build_stub` can only move direct calls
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

/// Guest instruction with an explicit `fs:` or `gs:` memory operand we can expand.
pub fn is_fs_site(i: &Instruction) -> bool {
    let reg_ok = |r: Register| r == Register::None || r.is_gpr64();
    matches!(i.memory_segment(), Register::FS | Register::GS)
        // .NET Framework has 15 `mov reg, gs:[0x1480]`, looks whether they are still that and
        // puts the right number in: see mem/jit.rs
        && !(i.memory_segment() == Register::GS
            && i.memory_displacement64() == 0x1480
            && (i.memory_base(), i.memory_index()) == (Register::None, Register::None))
        // the scratch register is restored behind the instruction: no call or jmp fs:[..]
        && i.flow_control() == FlowControl::Next
        && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
        && !i.is_ip_rel_memory_operand()
        && !i.is_vsib()
        && reg_ok(i.memory_base())
        && reg_ok(i.memory_index())
        && i32::try_from(i.memory_displacement64() as i64).is_ok()
}

/// `mov gs:[disp], r` (store) or `mov r, gs:[disp]` (load), 64-bit.
fn gs_mov(out: &mut Vec<u8>, r: Register, disp: u32, load: bool) {
    let n = r.number() as u8;
    out.extend_from_slice(&[0x65, 0x48 | (n >> 3) << 2, if load { 0x8B } else { 0x89 }]);
    out.extend_from_slice(&[(n & 7) << 3 | 4, 0x25]);
    out.extend_from_slice(&disp.to_le_bytes());
}

/// `op ..., fs:[b+i*s+d]` -> save rT in a TEB scratch slot; rT = guest FS base
/// (TEB slot); rT += b (lea); `op ..., [rT+i*s+d]`; restore rT. No stack, no flags.
pub fn expand_fs(i: &Instruction) -> Option<Vec<u8>> {
    use Register::*;
    let mut f = InstructionInfoFactory::new();
    let used: Vec<Register> = f
        .info(i)
        .used_registers()
        .iter()
        .map(|u| u.register().full_register())
        .collect();
    let t = [
        R11, R10, R9, R8, RCX, RDX, RSI, RDI, RBX, RBP, RAX, R12, R13, R14, R15,
    ]
    .into_iter()
    .find(|r| !used.contains(r))?;
    let mut out = Vec::new();
    gs_mov(&mut out, t, cpu::scratch_slot_disp(), false);
    let base = match i.memory_segment() {
        GS => cpu::gs_slot_disp(),
        _ => cpu::fs_slot_disp(),
    };
    gs_mov(&mut out, t, base, true);
    let mut enc = Encoder::new(64);
    if i.memory_base() != None {
        let lea = Instruction::with2(
            Code::Lea_r64_m,
            t,
            MemoryOperand::with_base_index(t, i.memory_base()),
        )
        .ok()?;
        enc.encode(&lea, 0).ok()?;
    }
    let d = i.memory_displacement64() as i64;
    // `mov al/ax/eax/rax, moffs` (and stores) cannot take a base register: use the
    // ModRM form of the same move.
    let moffs = match i.code() {
        Code::Mov_AL_moffs8 => Some((Code::Mov_r8_rm8, true)),
        Code::Mov_AX_moffs16 => Some((Code::Mov_r16_rm16, true)),
        Code::Mov_EAX_moffs32 => Some((Code::Mov_r32_rm32, true)),
        Code::Mov_RAX_moffs64 => Some((Code::Mov_r64_rm64, true)),
        Code::Mov_moffs8_AL => Some((Code::Mov_rm8_r8, false)),
        Code::Mov_moffs16_AX => Some((Code::Mov_rm16_r16, false)),
        Code::Mov_moffs32_EAX => Some((Code::Mov_rm32_r32, false)),
        Code::Mov_moffs64_RAX => Some((Code::Mov_rm64_r64, false)),
        _ => Option::None,
    };
    let m = MemoryOperand::with_base_displ(t, d);
    let op = match moffs {
        Some((c, true)) => Instruction::with2(c, i.op0_register(), m).ok()?,
        Some((c, false)) => Instruction::with2(c, m, i.op1_register()).ok()?,
        Option::None => {
            let mut op = *i;
            op.set_segment_prefix(None);
            op.set_memory_base(t);
            // iced: displ size 8 = disp32 with 64-bit addressing (4 means addr32)
            op.set_memory_displ_size(if d == 0 {
                0
            } else if i8::try_from(d).is_ok() {
                1
            } else {
                8
            });
            op
        }
    };
    enc.encode(&op, 0).ok()?;
    out.extend(enc.take_buffer());
    gs_mov(&mut out, t, cpu::scratch_slot_disp(), true);
    Some(out)
}

/// Stub bytes for window [lo, hi], placed at `ip`: plain instructions are
/// relocated, `syscall` becomes `mov rcx, ret; jmp entry`, fs: sites are expanded.
pub fn build_stub(
    ins: &[Instruction],
    lo: usize,
    hi: usize,
    ip: u64,
    entry: u64,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut run = lo;
    let mut ends_in_syscall = false;
    for k in lo..=hi {
        let sys = ins[k].code() == Code::Syscall;
        if !sys && !is_fs_site(&ins[k]) {
            continue;
        }
        out.extend(encode(&ins[run..k], ip + out.len() as u64)?);
        run = k + 1;
        if sys {
            let cont = ip + out.len() as u64 + cpu::CONT as u64;
            let ret = if k == hi { ins[k].next_ip() } else { cont };
            out.extend_from_slice(&[0x48, 0xB9]); // mov rcx, imm64 (Linux: RCX = return RIP)
            out.extend_from_slice(&ret.to_le_bytes());
            jmp_abs(&mut out, entry);
            ends_in_syscall = k == hi;
            if !ends_in_syscall {
                // where that is for the program: `cpu::shown_rip`
                out.extend_from_slice(&ins[k].next_ip().to_le_bytes());
            }
        } else {
            out.extend(expand_fs(&ins[k])?);
        }
    }
    let ret = ins[hi].next_ip();
    if ins[hi].is_call_near() {
        // Unwinders look up the return address, so it must not be one in the stub:
        // push imm32 (the low half, sign-extended); mov dword [rsp+4], imm32; jmp callee
        out.extend(encode(&ins[run..hi], ip + out.len() as u64)?);
        out.push(0x68);
        out.extend_from_slice(&(ret as u32).to_le_bytes());
        out.extend_from_slice(&[0xC7, 0x44, 0x24, 4]);
        out.extend_from_slice(&((ret >> 32) as u32).to_le_bytes());
        jmp_abs(&mut out, ins[hi].near_branch_target());
    } else if !ends_in_syscall {
        out.extend(encode(&ins[run..=hi], ip + out.len() as u64)?);
        jmp_abs(&mut out, ret);
    }
    (out.len() <= STUB_MAX).then_some(out)
}

/// Changes to be made to code; the stubs they jump to exist already.
#[derive(Default)]
pub struct Patches {
    stats: RewriteStats,
    /// (address, bytes)
    jumps: Vec<(u64, Vec<u8>)>,
    /// `syscall`s that become ud2
    ud2: Vec<u64>,
    /// The mapping with their stubs.
    stubs: Option<(u64, u64)>,
}

impl Patches {
    /// The pages they change.
    pub fn pages(&self) -> impl Iterator<Item = u64> + '_ {
        let ends = |at: u64, len: u64| [page_down(at), page_down(at + len - 1)];
        let jumps = self
            .jumps
            .iter()
            .map(move |(a, b)| ends(*a, b.len() as u64));
        jumps
            .chain(self.ud2.iter().map(move |a| ends(*a, 2)))
            .flatten()
    }

    /// Adds what goes with the code besides these changes.
    pub fn describe(&self, x: &mut Extra) {
        x.stubs.extend(self.stubs);
        x.ud2.extend(&self.ud2);
    }

    /// The code must be in place, and its `pages` writable.
    pub fn apply(self) -> RewriteStats {
        for (site, p) in self.jumps {
            // SAFETY: the site lies in the caller's writable code.
            unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), site as *mut u8, p.len()) };
        }
        for site in self.ud2 {
            cpu::register_ud2_site(site);
            // SAFETY: as above; overwrite the 2-byte syscall with ud2.
            unsafe { std::ptr::copy_nonoverlapping([0x0F, 0x0B].as_ptr(), site as *mut u8, 2) };
        }
        self.stats
    }
}

/// Rewrites all syscalls in [start, start+len). The range must currently be writable.
/// `known`: the functions there, as offsets.
pub fn rewrite_region(
    mem: &GuestMemory,
    start: u64,
    len: u64,
    known: &[(u32, u32)],
) -> Result<RewriteStats, String> {
    // SAFETY: caller guarantees [start, start+len) is mapped and readable.
    let code = unsafe { std::slice::from_raw_parts(start as *const u8, len as usize) };
    let st = prepare(mem, code, start, &HashSet::new(), &|| known.to_vec(), None)?.apply();
    // SAFETY: flushing our own process's instruction cache for a range we wrote.
    unsafe { FlushInstructionCache(GetCurrentProcess(), start as _, len as usize) };
    Ok(st)
}

/// As `rewrite_region` for code that a program has copied to a place of its choice: it knows of
/// no stubs behind it and may soon map something there. So each `syscall` becomes ud2, which needs
/// none, unless there is something else to change.
pub fn rewrite_copy(mem: &GuestMemory, start: u64, len: u64) -> Result<RewriteStats, String> {
    // SAFETY: as in `rewrite_region`.
    let code = unsafe { std::slice::from_raw_parts(start as *const u8, len as usize) };
    let plan = crate::plan::plan(code, start, &HashSet::new(), &|| vec![], None);
    if plan.fs_sites != 0 {
        return rewrite_region(mem, start, len, &[]);
    }
    let ud2 = without_stubs(&plan.patches, code, start);
    let stats = RewriteStats {
        syscalls: plan.syscalls as usize,
        ud2_patched: ud2.len(),
        ..Default::default()
    };
    let all = Patches {
        stats,
        ud2,
        ..Default::default()
    };
    let st = all.apply();
    // SAFETY: as in `rewrite_region`.
    unsafe { FlushInstructionCache(GetCurrentProcess(), start as _, len as usize) };
    Ok(st)
}

/// Where the `syscall`s of `patches` are.
fn without_stubs(patches: &[(u32, u8)], code: &[u8], start: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for &(off, wlen) in patches {
        let site = start + off as u64;
        if wlen == 0 {
            out.push(site);
            continue;
        }
        let window = &code[off as usize..off as usize + wlen as usize];
        let ins = Decoder::with_ip(64, window, site, DecoderOptions::NONE);
        out.extend(
            ins.into_iter()
                .filter(|i| i.code() == Code::Syscall)
                .map(|i| i.ip()),
        );
    }
    out
}

/// Makes the stubs for `code`, which is or will be at `start`.
/// `extra_targets`: known entry points (e.g. ELF symbols) that must stay patch boundaries.
/// `known`: tells where functions are for certain.
/// `from`: which part of a blob the code is; most of it is not read then.
pub fn prepare(
    mem: &GuestMemory,
    code: &[u8],
    start: u64,
    extra_targets: &HashSet<u64>,
    known: Known,
    from: Option<Part>,
) -> Result<Patches, String> {
    let len = code.len() as u64;
    let mut st = RewriteStats::default();
    let some = |w: &[u8]| matches!(w, [0x0F, 0x05] | [0x64 | 0x65, _]);
    if from.is_none() && !code.windows(2).any(some) {
        return Ok(Patches::default());
    }
    if len > u32::MAX as u64 {
        return Err(format!("code region of {len:#x} bytes"));
    }
    let plan = crate::plan::plan(code, start, extra_targets, known, from);
    st.syscalls = plan.syscalls as usize;
    st.fs_sites = plan.fs_sites as usize;
    if plan.patches.is_empty() {
        // 0F 05 / 64 bytes only inside other instructions / data
        return Ok(Patches {
            stats: st,
            ..Default::default()
        });
    }
    let entry = cpu::syscall_entry_stub();
    let stub_len = (plan.patches.len() * STUB_MAX) as u64;
    let near = mem.map_near(
        start,
        start + len,
        stub_len,
        PROT_READ | PROT_WRITE,
        cpu::STUB_VMA,
    );
    let stub_base = match near {
        Ok(at) => at,
        Err(_) if plan.fs_sites == 0 => {
            let ud2 = without_stubs(&plan.patches, code, start);
            st.ud2_patched = ud2.len();
            return Ok(Patches {
                stats: st,
                ud2,
                ..Default::default()
            });
        }
        Err(e) => return Err(format!("no stub memory near {start:#x}: errno {e}")),
    };
    let mut stub_ip = stub_base;
    let mut ud2 = Vec::new();
    let mut jumps: Vec<(u64, Vec<u8>)> = Vec::new();
    for &(off, wlen) in &plan.patches {
        let site = start + off as u64;
        if wlen == 0 {
            ud2.push(site);
            continue;
        }
        let (at, wlen) = (off as usize, wlen as usize);
        let window = &code[at..at + wlen];
        let ins: Vec<Instruction> = Decoder::with_ip(64, window, site, DecoderOptions::NONE)
            .into_iter()
            .collect();
        let sys = |i: &&Instruction| i.code() == Code::Syscall;
        let stub = build_stub(&ins, 0, ins.len() - 1, stub_ip, entry)
            .filter(|_| (stub_ip as i64 - (site as i64 + 5)).unsigned_abs() < (1 << 31));
        let Some(bytes) = stub else {
            // out of reach from here; fs: sites stay as they are (VEH repair)
            ud2.extend(ins.iter().filter(sys).map(|i| i.ip()));
            continue;
        };
        let mut p = vec![0xE9];
        p.extend_from_slice(&((stub_ip as i64 - (site as i64 + 5)) as i32).to_le_bytes());
        p.resize(wlen, 0xCC);
        // SAFETY: stub memory was mapped RW above with room for STUB_MAX per patch.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), stub_ip as *mut u8, bytes.len()) };
        stub_ip += bytes.len().next_multiple_of(16) as u64;
        jumps.push((site, p));
        st.jmp_patched += ins.iter().filter(sys).count();
        st.fs_patched += ins.iter().filter(|i| is_fs_site(i)).count();
    }
    st.ud2_patched = ud2.len();
    let used = (stub_ip - stub_base).max(1).next_multiple_of(PAGE);
    if used < stub_len.next_multiple_of(PAGE) {
        let _ = mem.unmap(stub_base + used, stub_len.next_multiple_of(PAGE) - used);
    }
    mem.protect(stub_base, used, PROT_READ | PROT_EXEC)
        .map_err(|e| format!("protect stubs: errno {e}"))?;
    // SAFETY: flushing our own process's instruction cache for a range we wrote.
    unsafe { FlushInstructionCache(GetCurrentProcess(), stub_base as _, used as usize) };
    Ok(Patches {
        stats: st,
        jumps,
        ud2,
        stubs: Some((stub_base, stub_base + used)),
    })
}
