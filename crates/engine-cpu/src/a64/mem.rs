//! Guest loads and stores that survive a bad address. Guest and host share the address
//! space, so an access is one host instruction, inline; an 8-byte NOP with our own
//! displacement follows it. The VEH finds that NOP after a faulting instruction, puts the
//! address into R8 and the access kind into R9, and goes on behind it.
use std::arch::asm;
use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, EXCEPTION_RECORD};

/// `nop dword ptr [rax + rax + 0x0A4AA664]`
const MARK: [u8; 8] = [0x0F, 0x1F, 0x84, 0x00, 0x64, 0xA6, 0x4A, 0x0A];
/// The one of compiled code (jit.rs), another SIB byte: its displacement is the distance from
/// the end of the NOP to the code that takes over, with R8 and R9 set as above.
pub(super) const JIT_MARK: [u8; 4] = [0x0F, 0x1F, 0x84, 0x05];

/// A guest access that faulted: the address and what was done (0 read, 1 write, 8 fetch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub code: u32,
    pub addr: u64,
    pub access: u64,
}

/// The VEH's part. The Windows exception code comes through R9's upper half.
///
/// Only call for arm64 guests: there a data fault's RIP is host code, so reading behind it is
/// safe.
pub(crate) fn fixup(rec: &EXCEPTION_RECORD, c: &mut CONTEXT) -> bool {
    let code = rec.ExceptionCode as u32;
    // access violation, in-page error (file section past its end), guard page
    if !matches!(code, 0xC000_0005 | 0xC000_0006 | 0x8000_0001) {
        return false;
    }
    let (access, addr) = (
        rec.ExceptionInformation[0] as u64,
        rec.ExceptionInformation[1] as u64,
    );
    if access == 8 {
        return false;
    }
    for len in 2..=10u64 {
        // SAFETY: Rip is a host instruction that just ran; more of this image's code follows.
        let next = unsafe { std::ptr::read_unaligned((c.Rip + len) as *const [u8; 8]) };
        let over = if next == MARK {
            0
        } else if next[..4] == JIT_MARK {
            i32::from_le_bytes(next[4..].try_into().unwrap()) as i64
        } else {
            continue;
        };
        c.R8 = addr;
        c.R9 = (code as u64) << 32 | (access + 1);
        c.Rip = (c.Rip + len + 8).wrapping_add_signed(over);
        return true;
    }
    false
}

#[inline(always)]
pub(super) fn fault(addr: u64, kind: u64) -> Fault {
    Fault {
        code: (kind >> 32) as u32,
        addr,
        access: (kind & 0xff) - 1,
    }
}

macro_rules! guarded {
    ($insn:literal, $($ops:tt)*) => {{
        let at: u64;
        let kind: u64;
        // SAFETY: the one instruction before the mark may fault; the VEH then skips it.
        unsafe {
            asm!(
                $insn,
                ".byte 0x0f, 0x1f, 0x84, 0x00, 0x64, 0xa6, 0x4a, 0x0a",
                $($ops)*
                inout("r8") 0u64 => at,
                inout("r9") 0u64 => kind,
                options(nostack),
            )
        };
        if kind != 0 {
            return Err(fault(at, kind));
        }
    }};
}

#[inline(always)]
pub fn load8(a: u64) -> Result<u64, Fault> {
    let v: u64;
    guarded!("movzx {v:e}, byte ptr [{a}]", a = in(reg) a, v = out(reg) v,);
    Ok(v)
}

#[inline(always)]
pub fn load16(a: u64) -> Result<u64, Fault> {
    let v: u64;
    guarded!("movzx {v:e}, word ptr [{a}]", a = in(reg) a, v = out(reg) v,);
    Ok(v)
}

#[inline(always)]
pub fn load32(a: u64) -> Result<u64, Fault> {
    let v: u64;
    guarded!("mov {v:e}, dword ptr [{a}]", a = in(reg) a, v = out(reg) v,);
    Ok(v)
}

#[inline(always)]
pub fn load64(a: u64) -> Result<u64, Fault> {
    let v: u64;
    guarded!("mov {v}, qword ptr [{a}]", a = in(reg) a, v = out(reg) v,);
    Ok(v)
}

#[inline(always)]
pub fn store8(a: u64, v: u64) -> Result<(), Fault> {
    guarded!("mov byte ptr [{a}], {v}", a = in(reg) a, v = in(reg_byte) v as u8,);
    Ok(())
}

#[inline(always)]
pub fn store16(a: u64, v: u64) -> Result<(), Fault> {
    guarded!("mov word ptr [{a}], {v:x}", a = in(reg) a, v = in(reg) v,);
    Ok(())
}

#[inline(always)]
pub fn store32(a: u64, v: u64) -> Result<(), Fault> {
    guarded!("mov dword ptr [{a}], {v:e}", a = in(reg) a, v = in(reg) v,);
    Ok(())
}

#[inline(always)]
pub fn store64(a: u64, v: u64) -> Result<(), Fault> {
    guarded!("mov qword ptr [{a}], {v}", a = in(reg) a, v = in(reg) v,);
    Ok(())
}

/// `bytes` = 1, 2, 4 or 8.
#[inline(always)]
pub fn load(a: u64, bytes: u32) -> Result<u64, Fault> {
    match bytes {
        1 => load8(a),
        2 => load16(a),
        4 => load32(a),
        _ => load64(a),
    }
}

#[inline(always)]
pub fn store(a: u64, bytes: u32, v: u64) -> Result<(), Fault> {
    match bytes {
        1 => store8(a, v),
        2 => store16(a, v),
        4 => store32(a, v),
        _ => store64(a, v),
    }
}

pub fn load128(a: u64) -> Result<u128, Fault> {
    let lo = load64(a)?;
    let hi = load64(a.wrapping_add(8))?;
    Ok(lo as u128 | (hi as u128) << 64)
}

pub fn store128(a: u64, v: u128) -> Result<(), Fault> {
    store64(a, v as u64)?;
    store64(a.wrapping_add(8), (v >> 64) as u64)
}

/// Atomic compare and swap of `bytes` (naturally aligned): the value that was there.
pub fn cas(a: u64, bytes: u32, old: u64, new: u64) -> Result<u64, Fault> {
    let was: u64;
    match bytes {
        1 => guarded!(
            "lock cmpxchg byte ptr [{a}], {n}",
            a = in(reg) a, n = in(reg_byte) new as u8, inout("rax") old => was,
        ),
        2 => guarded!(
            "lock cmpxchg word ptr [{a}], {n:x}",
            a = in(reg) a, n = in(reg) new, inout("rax") old => was,
        ),
        4 => guarded!(
            "lock cmpxchg dword ptr [{a}], {n:e}",
            a = in(reg) a, n = in(reg) new, inout("rax") old => was,
        ),
        _ => guarded!(
            "lock cmpxchg qword ptr [{a}], {n}",
            a = in(reg) a, n = in(reg) new, inout("rax") old => was,
        ),
    }
    Ok(if bytes == 8 {
        was
    } else {
        was & ((1 << (bytes * 8)) - 1)
    })
}

/// The 16-byte one (`a` aligned to 16).
pub fn cas128(a: u64, old: u128, new: u128) -> Result<u128, Fault> {
    let (lo, hi): (u64, u64);
    let at: u64;
    let kind: u64;
    // SAFETY: as `guarded`; rbx is LLVM's, so it is swapped back behind the mark.
    unsafe {
        asm!(
            "xchg {n}, rbx",
            "lock cmpxchg16b xmmword ptr [{a}]",
            ".byte 0x0f, 0x1f, 0x84, 0x00, 0x64, 0xa6, 0x4a, 0x0a",
            "xchg {n}, rbx",
            a = in(reg) a,
            n = inout(reg) new as u64 => _,
            in("rcx") (new >> 64) as u64,
            inout("rax") old as u64 => lo,
            inout("rdx") (old >> 64) as u64 => hi,
            inout("r8") 0u64 => at,
            inout("r9") 0u64 => kind,
            options(nostack),
        )
    };
    if kind != 0 {
        return Err(fault(at, kind));
    }
    Ok(lo as u128 | (hi as u128) << 64)
}
