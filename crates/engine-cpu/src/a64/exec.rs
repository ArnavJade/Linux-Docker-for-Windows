//! The base instruction set: integer, system and general-register loads and stores.
use super::Regs;
use super::decode::{Insn, Op, mode, ones};
use super::mem::{self, Fault};

pub const ILLEGAL: u32 = 0xC000_001D;
pub const BREAKPOINT: u32 = 0x8000_0003;
pub const MISALIGNED: u32 = 0x8000_0002;

pub enum Step {
    Next,
    /// A fused pair that did not branch.
    Skip,
    /// `pc` is set.
    Jump,
    /// The block ends here; go on with the next instruction.
    End,
    Svc,
}

fn trap(code: u32, addr: u64) -> Fault {
    Fault {
        code,
        addr,
        access: 0,
    }
}

impl Regs {
    #[inline(always)]
    pub(super) fn x(&self, n: u8) -> u64 {
        self.x[(n & 63) as usize]
    }

    #[inline(always)]
    pub(super) fn set_x(&mut self, n: u8, v: u64) {
        self.x[(n & 63) as usize] = v;
    }

    /// Writes a result of width `sf`: W registers zero the upper half.
    #[inline(always)]
    fn put(&mut self, i: &Insn, v: u64) {
        self.set_x(i.rd, if i.sf { v } else { v & 0xffff_ffff });
    }

    /// Does the monitor cover this store? It is open afterwards either way.
    #[inline(always)]
    fn take_exclusive(&mut self, a: u64, bytes: u32) -> bool {
        std::mem::take(&mut self.excl_len) == bytes && self.excl_addr == a
    }

    #[inline(always)]
    pub(super) fn holds(&self, cond: u8) -> bool {
        CONDITIONS[(cond & 15) as usize] >> (self.nzcv & 15) & 1 != 0
    }
}

/// Per condition, a bit for every NZCV: a lookup instead of branches the host cannot guess.
pub(super) const CONDITIONS: [u16; 16] = {
    let mut t = [0; 16];
    let mut k = 0;
    while k < 16 * 16 {
        let (cond, f) = (k / 16, k % 16);
        let (n, z, c, v) = (f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0);
        let r = match cond >> 1 {
            0 => z,
            1 => c,
            2 => n,
            3 => v,
            4 => c && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        // the odd conditions are the opposites, except NV, which is AL
        if r != (cond & 1 != 0 && cond != 15) {
            t[cond] |= 1 << f;
        }
        k += 1;
    }
    t
};

/// a + b + carry with its NZCV.
#[inline(always)]
fn add_flags(a: u64, b: u64, carry: u64, sf: bool) -> (u64, u32) {
    if sf {
        let (r, c1) = a.overflowing_add(b);
        let (r, c2) = r.overflowing_add(carry);
        let v = (!(a ^ b) & (a ^ r)) >> 63;
        let f =
            ((r >> 63) as u32) << 3 | ((r == 0) as u32) << 2 | ((c1 | c2) as u32) << 1 | v as u32;
        (r, f)
    } else {
        let (a, b) = (a as u32, b as u32);
        let wide = a as u64 + b as u64 + carry;
        let r = wide as u32;
        let v = (!(a ^ b) & (a ^ r)) >> 31;
        let f = (r >> 31) << 3 | ((r == 0) as u32) << 2 | ((wide >> 32) as u32) << 1 | v;
        (r as u64, f)
    }
}

fn logic_flags(r: u64, sf: bool) -> u32 {
    let (n, z) = if sf {
        (r >> 63, r == 0)
    } else {
        ((r >> 31) & 1, r as u32 == 0)
    };
    (n as u32) << 3 | (z as u32) << 2
}

/// The second operand of a shifted-register instruction.
#[inline(always)]
fn shifted(c: &Regs, i: &Insn) -> u64 {
    let v = c.x(i.rm);
    let n = i.imm as u32;
    // LSL, which includes no shift at all, is nearly all there is
    if i.x == 0 {
        return if i.sf {
            v << n
        } else {
            ((v as u32) << n) as u64
        };
    }
    let r = if i.sf {
        match i.x & 3 {
            0 => v << n,
            1 => v >> n,
            2 => ((v as i64) >> n) as u64,
            _ => v.rotate_right(n),
        }
    } else {
        let v = v as u32;
        (match i.x & 3 {
            0 => v << n,
            1 => v >> n,
            2 => ((v as i32) >> n) as u32,
            _ => v.rotate_right(n),
        }) as u64
    };
    if i.x & 4 != 0 { !r } else { r }
}

#[inline(always)]
fn extend(v: u64, option: u8) -> u64 {
    match option & 7 {
        0 => v as u8 as u64,
        1 => v as u16 as u64,
        2 => v as u32 as u64,
        4 => v as i8 as u64,
        5 => v as i16 as u64,
        6 => v as i32 as u64,
        _ => v,
    }
}

const fn crc_table(poly: u32) -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC32: [u32; 256] = crc_table(0xEDB8_8320);
static CRC32C: [u32; 256] = crc_table(0x82F6_3B78);

fn crc(table: &[u32; 256], mut acc: u32, v: u64, bytes: u8) -> u64 {
    for &b in &v.to_le_bytes()[..bytes as usize] {
        acc = table[((acc ^ b as u32) & 0xff) as usize] ^ (acc >> 8);
    }
    acc as u64
}

/// Address of a load or store, and what the base register becomes.
#[inline(always)]
fn address(c: &Regs, i: &Insn) -> (u64, Option<u64>) {
    let base = c.x(i.rn);
    match i.x & mode::MASK {
        mode::OFFSET => (base.wrapping_add(i.imm), None),
        mode::PRE => {
            let a = base.wrapping_add(i.imm);
            (a, Some(a))
        }
        mode::POST => (base, Some(base.wrapping_add(i.imm))),
        _ => (
            base.wrapping_add(extend(c.x(i.rm), i.x >> mode::EXT) << i.imm),
            None,
        ),
    }
}

/// A loaded value of `bytes` as the register gets it.
#[inline(always)]
fn loaded(v: u64, i: &Insn) -> u64 {
    if i.x & mode::SIGNED == 0 {
        return v;
    }
    let s = 64 - 8 * i.size as u32;
    let v = ((v << s) as i64 >> s) as u64;
    if i.sf { v } else { v & 0xffff_ffff }
}

fn aligned(a: u64, to: u64) -> Result<(), Fault> {
    if a & (to - 1) != 0 {
        return Err(trap(MISALIGNED, a));
    }
    Ok(())
}

#[inline(always)]
pub fn exec(c: &mut Regs, i: &Insn, pc: u64) -> Result<Step, Fault> {
    let sf = i.sf;
    match i.op {
        Op::Undef => return Err(trap(ILLEGAL, pc)),
        Op::Nop => {}
        Op::Svc => return Ok(Step::Svc),
        Op::Brk => return Err(trap(BREAKPOINT, pc)),
        Op::Clrex => c.excl_len = 0,
        Op::Fence => std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst),
        Op::EndBlock => return Ok(Step::End),
        Op::Mrs => {
            let v = c.read_sys(i.imm as u16).ok_or(trap(ILLEGAL, pc))?;
            c.set_x(i.rd, v);
        }
        Op::Msr => {
            if !c.write_sys(i.imm as u16, c.x(i.rn)) {
                return Err(trap(ILLEGAL, pc));
            }
        }
        Op::DcZva => {
            let a = c.x(i.rn) & !63;
            for k in 0..8 {
                mem::store64(a + 8 * k, 0)?;
            }
        }
        Op::IcIvau => {
            super::invalidate(c.x(i.rn) & !63, 64);
            return Ok(Step::End);
        }
        Op::B => {
            c.pc = pc.wrapping_add(i.imm);
            return Ok(Step::Jump);
        }
        Op::Bl => {
            c.x[30] = pc + 4;
            c.pc = pc.wrapping_add(i.imm);
            return Ok(Step::Jump);
        }
        // A conditional branch leaves the block only if it is taken.
        Op::Bcond => {
            if c.holds(i.x) {
                c.pc = pc.wrapping_add(i.imm);
                return Ok(Step::Jump);
            }
        }
        Op::Cbz | Op::Cbnz => {
            let v = if sf {
                c.x(i.rn)
            } else {
                c.x(i.rn) & 0xffff_ffff
            };
            if (v == 0) == (i.op == Op::Cbz) {
                c.pc = pc.wrapping_add(i.imm);
                return Ok(Step::Jump);
            }
        }
        Op::Tbz | Op::Tbnz => {
            let set = c.x(i.rn) >> i.x & 1 != 0;
            if set == (i.op == Op::Tbnz) {
                c.pc = pc.wrapping_add(i.imm);
                return Ok(Step::Jump);
            }
        }
        Op::SubsImmB | Op::SubsRegB => {
            let b = if i.op == Op::SubsImmB {
                i.imm & 0xffff_ffff
            } else {
                shifted(c, i)
            };
            let (r, f) = add_flags(c.x(i.rn), !b, 1, sf);
            c.nzcv = f;
            c.set_x(i.rd, r);
            if c.holds(i.size) {
                let offset = (i.imm as i64 >> 32) as u64;
                c.pc = pc.wrapping_add(4).wrapping_add(offset);
                return Ok(Step::Jump);
            }
            return Ok(Step::Skip);
        }
        Op::Br => {
            c.pc = c.x(i.rn);
            return Ok(Step::Jump);
        }
        Op::Blr => {
            let to = c.x(i.rn);
            c.x[30] = pc + 4;
            c.pc = to;
            return Ok(Step::Jump);
        }
        Op::MovImm => c.set_x(i.rd, i.imm),
        Op::MovK => {
            let v = c.x(i.rd) & !(0xffffu64 << i.x) | i.imm;
            c.put(i, v);
        }
        Op::Adr => c.set_x(i.rd, pc.wrapping_add(i.imm)),
        Op::Adrp => c.set_x(i.rd, (pc & !0xfff).wrapping_add(i.imm)),
        Op::AddImm => c.put(i, c.x(i.rn).wrapping_add(i.imm)),
        Op::SubImm => c.put(i, c.x(i.rn).wrapping_sub(i.imm)),
        Op::AddsImm => {
            let (r, f) = add_flags(c.x(i.rn), i.imm, 0, sf);
            c.nzcv = f;
            c.set_x(i.rd, r);
        }
        Op::SubsImm => {
            let (r, f) = add_flags(c.x(i.rn), !i.imm, 1, sf);
            c.nzcv = f;
            c.set_x(i.rd, r);
        }
        Op::AndImm => c.put(i, c.x(i.rn) & i.imm),
        Op::OrrImm => c.put(i, c.x(i.rn) | i.imm),
        Op::EorImm => c.put(i, c.x(i.rn) ^ i.imm),
        Op::AndsImm => {
            let r = c.x(i.rn) & i.imm;
            c.nzcv = logic_flags(r, sf);
            c.put(i, r);
        }
        Op::Sbfm | Op::Ubfm | Op::Bfm => {
            let width = i.size as u32;
            let mut v = (c.x(i.rn) >> i.x) & ones(width);
            if i.op == Op::Sbfm {
                v = ((v << (64 - width)) as i64 >> (64 - width)) as u64;
            }
            v <<= i.ra;
            if i.op == Op::Bfm {
                v |= c.x(i.rd) & !(ones(width) << i.ra);
            }
            c.put(i, v);
        }
        Op::Extr => {
            let (hi, lo) = (c.x(i.rn), c.x(i.rm));
            let n = i.x as u32;
            let r = if n == 0 {
                lo
            } else if sf {
                lo >> n | hi << (64 - n)
            } else {
                (lo as u32 >> n | (hi as u32) << (32 - n)) as u64
            };
            c.put(i, r);
        }
        Op::AddReg => c.put(i, c.x(i.rn).wrapping_add(shifted(c, i))),
        Op::SubReg => c.put(i, c.x(i.rn).wrapping_sub(shifted(c, i))),
        Op::AddsReg | Op::SubsReg => {
            let b = shifted(c, i);
            let (r, f) = if i.op == Op::AddsReg {
                add_flags(c.x(i.rn), b, 0, sf)
            } else {
                add_flags(c.x(i.rn), !b, 1, sf)
            };
            c.nzcv = f;
            c.set_x(i.rd, r);
        }
        Op::AddExt | Op::SubExt | Op::AddsExt | Op::SubsExt => {
            let b = extend(c.x(i.rm), i.x) << i.imm;
            let a = c.x(i.rn);
            match i.op {
                Op::AddExt => c.put(i, a.wrapping_add(b)),
                Op::SubExt => c.put(i, a.wrapping_sub(b)),
                op => {
                    let (r, f) = if op == Op::AddsExt {
                        add_flags(a, b, 0, sf)
                    } else {
                        add_flags(a, !b, 1, sf)
                    };
                    c.nzcv = f;
                    c.set_x(i.rd, r);
                }
            }
        }
        Op::MovReg => c.put(i, c.x(i.rm)),
        Op::AndReg => c.put(i, c.x(i.rn) & shifted(c, i)),
        Op::OrrReg => c.put(i, c.x(i.rn) | shifted(c, i)),
        Op::EorReg => c.put(i, c.x(i.rn) ^ shifted(c, i)),
        Op::AndsReg => {
            let r = c.x(i.rn) & shifted(c, i);
            c.nzcv = logic_flags(r, sf);
            c.put(i, r);
        }
        Op::Adc => c.put(
            i,
            c.x(i.rn)
                .wrapping_add(c.x(i.rm))
                .wrapping_add((c.nzcv >> 1 & 1) as u64),
        ),
        Op::Sbc => c.put(
            i,
            c.x(i.rn)
                .wrapping_add(!c.x(i.rm))
                .wrapping_add((c.nzcv >> 1 & 1) as u64),
        ),
        Op::Adcs | Op::Sbcs => {
            let b = if i.op == Op::Adcs {
                c.x(i.rm)
            } else {
                !c.x(i.rm)
            };
            let (r, f) = add_flags(c.x(i.rn), b, (c.nzcv >> 1 & 1) as u64, sf);
            c.nzcv = f;
            c.set_x(i.rd, r);
        }
        Op::Madd => c.put(i, c.x(i.ra).wrapping_add(c.x(i.rn).wrapping_mul(c.x(i.rm)))),
        Op::Msub => c.put(i, c.x(i.ra).wrapping_sub(c.x(i.rn).wrapping_mul(c.x(i.rm)))),
        Op::Smaddl | Op::Smsubl | Op::Umaddl | Op::Umsubl => {
            let (a, b) = (c.x(i.rn), c.x(i.rm));
            let p = if matches!(i.op, Op::Smaddl | Op::Smsubl) {
                ((a as i32 as i64) * (b as i32 as i64)) as u64
            } else {
                (a as u32 as u64) * (b as u32 as u64)
            };
            let r = if matches!(i.op, Op::Smaddl | Op::Umaddl) {
                c.x(i.ra).wrapping_add(p)
            } else {
                c.x(i.ra).wrapping_sub(p)
            };
            c.set_x(i.rd, r);
        }
        Op::Smulh => {
            let p = (c.x(i.rn) as i64 as i128) * (c.x(i.rm) as i64 as i128);
            c.set_x(i.rd, (p >> 64) as u64);
        }
        Op::Umulh => {
            let p = (c.x(i.rn) as u128) * (c.x(i.rm) as u128);
            c.set_x(i.rd, (p >> 64) as u64);
        }
        Op::Udiv => {
            let (a, b) = if sf {
                (c.x(i.rn), c.x(i.rm))
            } else {
                (c.x(i.rn) as u32 as u64, c.x(i.rm) as u32 as u64)
            };
            c.put(i, a.checked_div(b).unwrap_or(0));
        }
        Op::Sdiv => {
            let r = if sf {
                let (a, b) = (c.x(i.rn) as i64, c.x(i.rm) as i64);
                if b == 0 { 0 } else { a.wrapping_div(b) as u64 }
            } else {
                let (a, b) = (c.x(i.rn) as i32, c.x(i.rm) as i32);
                if b == 0 { 0 } else { a.wrapping_div(b) as u64 }
            };
            c.put(i, r);
        }
        Op::Lslv | Op::Lsrv | Op::Asrv | Op::Rorv => {
            let v = c.x(i.rn);
            let n = c.x(i.rm) as u32 & if sf { 63 } else { 31 };
            let r = match (i.op, sf) {
                (Op::Lslv, _) => v << n,
                (Op::Lsrv, true) => v >> n,
                (Op::Lsrv, false) => (v as u32 >> n) as u64,
                (Op::Asrv, true) => ((v as i64) >> n) as u64,
                (Op::Asrv, false) => ((v as i32) >> n) as u32 as u64,
                (_, true) => v.rotate_right(n),
                (_, false) => (v as u32).rotate_right(n) as u64,
            };
            c.put(i, r);
        }
        Op::Crc32 | Op::Crc32c => {
            let t = if i.op == Op::Crc32 { &CRC32 } else { &CRC32C };
            let r = crc(t, c.x(i.rn) as u32, c.x(i.rm), i.size);
            c.set_x(i.rd, r);
        }
        Op::Rbit => {
            let v = c.x(i.rn);
            c.put(
                i,
                if sf {
                    v.reverse_bits()
                } else {
                    (v as u32).reverse_bits() as u64
                },
            );
        }
        Op::Rev16 => {
            let v = c.x(i.rn);
            c.put(
                i,
                (v & 0x00ff_00ff_00ff_00ff) << 8 | (v >> 8) & 0x00ff_00ff_00ff_00ff,
            );
        }
        Op::Rev32 => c.put(i, c.x(i.rn).swap_bytes().rotate_right(32)),
        Op::Rev64 => c.put(i, c.x(i.rn).swap_bytes()),
        Op::Clz => {
            let v = c.x(i.rn);
            let n = if sf {
                v.leading_zeros()
            } else {
                (v as u32).leading_zeros()
            };
            c.set_x(i.rd, n as u64);
        }
        Op::Cls => {
            // leading bits equal to the sign bit, which itself does not count
            let n = if sf {
                let v = c.x(i.rn) as i64;
                (v ^ (v >> 63)).leading_zeros()
            } else {
                let v = c.x(i.rn) as i32;
                (v ^ (v >> 31)).leading_zeros()
            };
            c.set_x(i.rd, n as u64 - 1);
        }
        Op::Ccmp => {
            c.nzcv = if c.holds(i.x) {
                let b = if i.rd != 0 { i.imm } else { c.x(i.rm) };
                if i.ra != 0 {
                    add_flags(c.x(i.rn), !b, 1, sf).1
                } else {
                    add_flags(c.x(i.rn), b, 0, sf).1
                }
            } else {
                i.size as u32
            };
        }
        Op::Csel => {
            let v = if c.holds(i.x) { c.x(i.rn) } else { c.x(i.rm) };
            c.put(i, v);
        }
        Op::Csinc | Op::Csinv | Op::Csneg => {
            let v = if c.holds(i.x) {
                c.x(i.rn)
            } else {
                let m = c.x(i.rm);
                match i.op {
                    Op::Csinc => m.wrapping_add(1),
                    Op::Csinv => !m,
                    _ => m.wrapping_neg(),
                }
            };
            c.put(i, v);
        }
        Op::LdrX => {
            let v = mem::load64(c.x(i.rn).wrapping_add(i.imm))?;
            c.set_x(i.rd, v);
        }
        Op::LdrW => {
            let v = mem::load32(c.x(i.rn).wrapping_add(i.imm))?;
            c.set_x(i.rd, v);
        }
        Op::LdrB => {
            let v = mem::load8(c.x(i.rn).wrapping_add(i.imm))?;
            c.set_x(i.rd, v);
        }
        Op::StrX => mem::store64(c.x(i.rn).wrapping_add(i.imm), c.x(i.rd))?,
        Op::StrW => mem::store32(c.x(i.rn).wrapping_add(i.imm), c.x(i.rd))?,
        Op::StrB => mem::store8(c.x(i.rn).wrapping_add(i.imm), c.x(i.rd))?,
        Op::LdpX => {
            let a = c.x(i.rn).wrapping_add(i.imm);
            let v1 = mem::load64(a)?;
            let v2 = mem::load64(a.wrapping_add(8))?;
            c.set_x(i.rd, v1);
            c.set_x(i.ra, v2);
        }
        Op::StpX => {
            let a = c.x(i.rn).wrapping_add(i.imm);
            mem::store64(a, c.x(i.rd))?;
            mem::store64(a.wrapping_add(8), c.x(i.ra))?;
        }
        Op::Load => {
            let (a, back) = address(c, i);
            let v = mem::load(a, i.size as u32)?;
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
            c.set_x(i.rd, loaded(v, i));
        }
        Op::Store => {
            let (a, back) = address(c, i);
            mem::store(a, i.size as u32, c.x(i.rd))?;
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
        }
        Op::LoadV => {
            let (a, back) = address(c, i);
            let v = if i.size == 16 {
                mem::load128(a)?
            } else {
                mem::load(a, i.size as u32)? as u128
            };
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
            c.v[i.rd as usize & 31] = v;
        }
        Op::StoreV => {
            let (a, back) = address(c, i);
            let v = c.v[i.rd as usize & 31];
            if i.size == 16 {
                mem::store128(a, v)?;
            } else {
                mem::store(a, i.size as u32, v as u64)?;
            }
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
        }
        Op::Ldp => {
            let (a, back) = address(c, i);
            let n = i.size as u32;
            let v1 = mem::load(a, n)?;
            let v2 = mem::load(a.wrapping_add(n as u64), n)?;
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
            c.set_x(i.rd, loaded(v1, i));
            c.set_x(i.ra, loaded(v2, i));
        }
        Op::Stp => {
            let (a, back) = address(c, i);
            let n = i.size as u32;
            mem::store(a, n, c.x(i.rd))?;
            mem::store(a.wrapping_add(n as u64), n, c.x(i.ra))?;
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
        }
        Op::LdpV => {
            let (a, back) = address(c, i);
            let n = i.size as u64;
            let one = |a| -> Result<u128, Fault> {
                if n == 16 {
                    mem::load128(a)
                } else {
                    Ok(mem::load(a, n as u32)? as u128)
                }
            };
            let (v1, v2) = (one(a)?, one(a.wrapping_add(n))?);
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
            c.v[i.rd as usize & 31] = v1;
            c.v[i.ra as usize & 31] = v2;
        }
        Op::StpV => {
            let (a, back) = address(c, i);
            let n = i.size as u64;
            for (k, r) in [i.rd, i.ra].into_iter().enumerate() {
                let at = a.wrapping_add(n * k as u64);
                let v = c.v[r as usize & 31];
                if n == 16 {
                    mem::store128(at, v)?;
                } else {
                    mem::store(at, n as u32, v as u64)?;
                }
            }
            if let Some(b) = back {
                c.set_x(i.rn, b);
            }
        }
        Op::LoadLit => {
            let v = mem::load(pc.wrapping_add(i.imm), i.size as u32)?;
            c.set_x(i.rd, loaded(v, i));
        }
        Op::LoadLitV => {
            let a = pc.wrapping_add(i.imm);
            c.v[i.rd as usize & 31] = if i.size == 16 {
                mem::load128(a)?
            } else {
                mem::load(a, i.size as u32)? as u128
            };
        }
        // x86 loads are acquires and its stores releases; only a store-release followed by a
        // load-acquire needs a barrier (the STLR side).
        Op::Ldar => {
            let a = c.x(i.rn);
            aligned(a, i.size as u64)?;
            let v = mem::load(a, i.size as u32)?;
            c.set_x(i.rd, v);
        }
        Op::Stlr => {
            let a = c.x(i.rn);
            aligned(a, i.size as u64)?;
            mem::store(a, i.size as u32, c.x(i.rd))?;
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        }
        Op::Ldxr => {
            let a = c.x(i.rn);
            aligned(a, i.size as u64)?;
            let v = mem::load(a, i.size as u32)?;
            (c.excl_addr, c.excl_len, c.excl_val) = (a, i.size as u32, v as u128);
            c.set_x(i.rd, v);
        }
        Op::Stxr => {
            // Succeeds if the value is still the one loaded (no ABA detection, as with the
            // compare and swap these loops stand for).
            let a = c.x(i.rn);
            aligned(a, i.size as u64)?;
            let n = i.size as u32;
            let done = c.take_exclusive(a, n) && {
                let old = c.excl_val as u64;
                mem::cas(a, n, old, c.x(i.rd))? == old
            };
            c.set_x(i.rm, !done as u64);
        }
        Op::Ldxp => {
            let a = c.x(i.rn);
            let n = i.size as u32;
            aligned(a, 2 * n as u64)?;
            let v = if n == 8 {
                // an atomic 16-byte read: swap zero for zero
                mem::cas128(a, 0, 0)?
            } else {
                mem::load64(a)? as u128
            };
            (c.excl_addr, c.excl_len, c.excl_val) = (a, 2 * n, v);
            let (lo, hi) = if n == 8 {
                (v as u64, (v >> 64) as u64)
            } else {
                (v as u32 as u64, (v >> 32) as u64)
            };
            c.set_x(i.rd, lo);
            c.set_x(i.ra, hi);
        }
        Op::Stxp => {
            let a = c.x(i.rn);
            let n = i.size as u32;
            aligned(a, 2 * n as u64)?;
            let done = c.take_exclusive(a, 2 * n) && {
                let old = c.excl_val;
                if n == 8 {
                    let new = c.x(i.rd) as u128 | (c.x(i.ra) as u128) << 64;
                    mem::cas128(a, old, new)? == old
                } else {
                    let new = c.x(i.rd) as u32 as u64 | c.x(i.ra) << 32;
                    mem::cas(a, 8, old as u64, new)? == old as u64
                }
            };
            c.set_x(i.rm, !done as u64);
        }
        Op::Cas => {
            let a = c.x(i.rn);
            let n = i.size as u32;
            aligned(a, n as u64)?;
            let expect = c.x(i.ra) & ones(8 * n);
            let was = mem::cas(a, n, expect, c.x(i.rd))?;
            c.set_x(i.rm, was);
        }
        Op::Casp => {
            let a = c.x(i.rn);
            let n = i.size as u32;
            aligned(a, 2 * n as u64)?;
            let reg = |r: u8| if r == 31 { super::decode::ZR } else { r };
            let (s, t) = (i.rm, i.rd);
            let pair = |lo: u64, hi: u64| {
                if n == 8 {
                    lo as u128 | (hi as u128) << 64
                } else {
                    (lo as u32 as u64 | hi << 32) as u128
                }
            };
            let expect = pair(c.x(reg(s)), c.x(reg(s + 1)));
            let new = pair(c.x(reg(t)), c.x(reg(t + 1)));
            let was = if n == 8 {
                mem::cas128(a, expect, new)?
            } else {
                mem::cas(a, 8, expect as u64, new as u64)? as u128
            };
            let (lo, hi) = if n == 8 {
                (was as u64, (was >> 64) as u64)
            } else {
                (was as u32 as u64, (was as u64) >> 32)
            };
            c.set_x(s, lo);
            if s + 1 < 31 {
                c.set_x(s + 1, hi);
            }
        }
        Op::Atomic => {
            let a = c.x(i.rn);
            let n = i.size as u32;
            aligned(a, n as u64)?;
            let arg = c.x(i.rm) & ones(8 * n);
            let shift = 64 - 8 * n;
            let signed = |v: u64| ((v << shift) as i64) >> shift;
            let mut old = mem::load(a, n)?;
            loop {
                let new = match i.x {
                    0 => old.wrapping_add(arg),
                    1 => old & !arg,
                    2 => old ^ arg,
                    3 => old | arg,
                    4 => {
                        if signed(old) >= signed(arg) {
                            old
                        } else {
                            arg
                        }
                    }
                    5 => {
                        if signed(old) <= signed(arg) {
                            old
                        } else {
                            arg
                        }
                    }
                    6 => old.max(arg),
                    7 => old.min(arg),
                    _ => arg,
                };
                let was = mem::cas(a, n, old, new)?;
                if was == old {
                    break;
                }
                old = was;
            }
            c.set_x(i.rd, old);
        }
        Op::SimdMulti => super::simd::ldst_multi(c, i.imm as u32)?,
        Op::SimdSingle => super::simd::ldst_single(c, i.imm as u32)?,
        Op::Fp => {
            if !super::fp::exec(c, i) {
                return Err(trap(ILLEGAL, pc));
            }
        }
        Op::Simd => {
            if !super::simd::exec(c, i) {
                return Err(trap(ILLEGAL, pc));
            }
        }
    }
    Ok(Step::Next)
}
