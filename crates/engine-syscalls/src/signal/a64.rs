//! The arm64 `rt_sigframe`: siginfo, then a ucontext whose sigcontext holds the registers
//! and an fpsimd_context; above it a frame record, so that unwinders walk on.
use super::*;
use crate::guest::{read_val, write, write_val};
use engine_cpu::a64::Regs;

const INFO: u64 = 128;
const UC_SIGMASK: u64 = 40;
/// struct sigcontext: fault_address, x0..x30, sp, pc, pstate, then `__reserved[4096]`.
const UC_MCONTEXT: u64 = 176;
const RECORDS: u64 = UC_MCONTEXT + 288;
const UC_SIZE: u64 = RECORDS + 4096;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 16 + 32 * 16;

fn bytes(words: &[u64]) -> &[u8] {
    // SAFETY: plain u64s viewed as bytes.
    unsafe { std::slice::from_raw_parts(words.as_ptr() as *const u8, size_of_val(words)) }
}

pub(super) fn build_frame(
    p: &Process,
    ctx: &mut ThreadCtx,
    act: &KSigaction,
    info: SigInfo,
) -> R<()> {
    let m = &p.mem;
    let r = &mut ctx.a64.as_mut().unwrap().regs;
    let (ass, asz, aflags) = ALTSTACK.get();
    let sp = r.sp();
    let on_alt = aflags != SS_DISABLE && sp > ass && sp <= ass + asz;
    let alt = act.flags & SA_ONSTACK != 0 && aflags != SS_DISABLE;
    let top = if alt && !on_alt { ass + asz } else { sp };
    let record = top.wrapping_sub(16) & !15;
    let frame = record.wrapping_sub(INFO + UC_SIZE) & !15;
    if (alt || on_alt) && frame < ass {
        return Err(EFAULT); // would overflow the alternate stack
    }
    let uc = frame + INFO;
    write(m, record, bytes(&[r.x[29], r.x[30]]))?;

    let mut head = [0u64; (RECORDS / 8) as usize];
    head[2] = ass;
    head[3] = (if on_alt { SS_ONSTACK } else { aflags }) as u32 as u64;
    head[4] = asz;
    head[(UC_SIGMASK / 8) as usize] = SUSPEND_RESTORE.take().unwrap_or(mask());
    let mc = &mut head[(UC_MCONTEXT / 8) as usize..];
    mc[0] = info.addr;
    mc[1..32].copy_from_slice(&r.x[..31]);
    let mut pc = r.pc;
    if RESTART.take().is_some() && act.flags & SA_RESTART != 0 {
        // the handler returns onto the SVC, with the argument the result replaced
        pc -= 4;
        mc[1] = r.orig_x0;
    }
    mc[32] = sp;
    mc[33] = pc;
    mc[34] = (r.nzcv as u64) << 28;
    write(m, uc, bytes(&head))?;

    let mut fp = [0u64; (FPSIMD_SIZE as usize + 16) / 8]; // and the end record
    fp[0] = FPSIMD_MAGIC as u64 | (FPSIMD_SIZE as u64) << 32;
    fp[1] = r.fpsr as u64 | (r.fpcr as u64) << 32;
    for (k, v) in r.v.iter().enumerate() {
        fp[2 + 2 * k] = *v as u64;
        fp[3 + 2 * k] = (*v >> 64) as u64;
    }
    write(m, uc + RECORDS, bytes(&fp))?;
    write(m, frame, &info.bytes())?;

    let sig = info.signo as u32;
    let mut newmask = mask() | act.mask;
    if act.flags & SA_NODEFER == 0 {
        newmask |= bit(sig);
    }
    set_mask(newmask);
    r.x[0] = sig as u64;
    r.x[1] = frame;
    r.x[2] = uc;
    r.x[29] = record;
    r.x[30] = if act.flags & SA_RESTORER != 0 {
        act.restorer
    } else {
        r.vdso
    };
    r.set_sp(frame);
    r.pc = act.handler;
    ctx.regs.rsp = frame;
    Ok(())
}

/// rt_sigreturn: the frame is at SP.
pub(crate) fn sigreturn(p: &Process, ctx: &mut ThreadCtx) -> R<()> {
    let r: &mut Regs = &mut ctx.a64.as_mut().unwrap().regs;
    let uc = r.sp().wrapping_add(INFO);
    let head: [u64; (RECORDS / 8) as usize] = read_val(&p.mem, uc)?;
    let [magic_size, status]: [u64; 2] = read_val(&p.mem, uc + RECORDS)?;
    if magic_size != FPSIMD_MAGIC as u64 | (FPSIMD_SIZE as u64) << 32 {
        return Err(EINVAL);
    }
    let v: [u64; 64] = read_val(&p.mem, uc + RECORDS + 16)?;
    let mc = &head[(UC_MCONTEXT / 8) as usize..];
    r.x[..31].copy_from_slice(&mc[1..32]);
    r.set_sp(mc[32]);
    r.pc = mc[33];
    r.nzcv = (mc[34] >> 28) as u32 & 15;
    (r.fpsr, r.fpcr) = (status as u32, (status >> 32) as u32 & 0x07c0_0000);
    for k in 0..32 {
        r.v[k] = v[2 * k] as u128 | (v[2 * k + 1] as u128) << 64;
    }
    ctx.regs.rsp = mc[32];
    set_mask(head[(UC_SIGMASK / 8) as usize]);
    Ok(())
}

/// `mov x8, #139; svc #0`: how a handler without SA_RESTORER returns.
pub fn trampoline(p: &Process) -> R<u64> {
    use engine_abi::flags::{PROT_EXEC, PROT_READ, PROT_WRITE};
    let at = p
        .mem
        .map(0, 4096, PROT_READ | PROT_WRITE, false, false, "[vdso]")?;
    write_val(&p.mem, at, &[0xd280_1168u32, 0xd400_0001])?;
    p.mem.protect(at, 4096, PROT_READ | PROT_EXEC)?;
    Ok(at)
}
