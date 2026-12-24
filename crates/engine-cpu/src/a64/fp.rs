//! Floating point with Arm's rules: scalar instructions, and the element operations AdvSIMD
//! shares. Values are the raw bits; `d` says double. Arithmetic is the host's (rounding mode
//! and exception flags live in MXCSR while a guest thread runs); what differs is done here:
//! NaN results, min/max, fused multiply-add, rounding to integers, conversions.
//! shortcut: FPCR.FZ and AHP are ignored; add them when a program sets them.
use super::Regs;
use super::decode::Insn;
use std::hint::black_box;

pub const IOC: u32 = 1;
pub const DZC: u32 = 2;
pub const OFC: u32 = 4;
pub const UFC: u32 = 8;
pub const IXC: u32 = 16;
/// Sticky saturation flag of AdvSIMD.
pub const QC: u32 = 1 << 27;
const DN: u32 = 1 << 25;

/// Rounding, numbered as in FPCR and the instructions.
pub const NEAREST: u8 = 0;
pub const UP: u8 = 1;
pub const DOWN: u8 = 2;
pub const ZERO: u8 = 3;
pub const AWAY: u8 = 4;

fn quiet_bit(d: bool) -> u64 {
    if d { 1 << 51 } else { 1 << 22 }
}

pub fn default_nan(d: bool) -> u64 {
    if d { 0x7ff8 << 48 } else { 0x7fc0_0000 }
}

// Where both precisions are behind one `d`, the host instructions of the other one must not
// run: LLVM computes both arms ahead if it may, and they would set flags of their own.
pub fn is_nan(v: u64, d: bool) -> bool {
    if d {
        v << 1 > 0x7ff0_0000_0000_0000 << 1
    } else {
        (v as u32) << 1 > 0x7f80_0000 << 1
    }
}

fn is_snan(v: u64, d: bool) -> bool {
    is_nan(v, d) && v & quiet_bit(d) == 0
}

/// The value as f64, which holds every f32 exactly.
pub fn value(v: u64, d: bool) -> f64 {
    if d {
        f64::from_bits(v)
    } else {
        black_box(f32::from_bits(v as u32)) as f64
    }
}

fn sign_bit(d: bool) -> u64 {
    if d { 1 << 63 } else { 1 << 31 }
}

/// FPProcessNaNs: the first signalling one, else the first one.
fn nans(c: &mut Regs, ops: &[u64], d: bool) -> Option<u64> {
    let signalling = ops.iter().find(|&&v| is_snan(v, d));
    let first = signalling.or_else(|| ops.iter().find(|&&v| is_nan(v, d)))?;
    if signalling.is_some() {
        c.fpsr |= IOC;
    }
    Some(if c.fpcr & DN != 0 {
        default_nan(d)
    } else {
        first | quiet_bit(d)
    })
}

#[derive(Clone, Copy, PartialEq)]
pub enum Bin {
    Add,
    Sub,
    Mul,
    Div,
    Max,
    Min,
    MaxNum,
    MinNum,
    /// Sign of a - b.
    Abd,
    /// Mul where zero times infinity is 2.
    MulX,
}

pub fn bin(c: &mut Regs, op: Bin, mut a: u64, mut b: u64, d: bool) -> u64 {
    use Bin::*;
    if matches!(op, MaxNum | MinNum) {
        // a quiet NaN beside a number is not there
        let worst =
            (sign_bit(d) * (op == MaxNum) as u64) | if d { 0x7ff << 52 } else { 0xff << 23 };
        let quiet = |v| is_nan(v, d) && !is_snan(v, d);
        if quiet(a) && !is_nan(b, d) {
            a = worst;
        } else if quiet(b) && !is_nan(a, d) {
            b = worst;
        }
    }
    if let Some(n) = nans(c, &[a, b], d) {
        return n;
    }
    let r = match op {
        Max | MaxNum | Min | MinNum => {
            let max = matches!(op, Max | MaxNum);
            let (x, y) = (value(a, d), value(b, d));
            // equal values differ at most in the sign of zero
            return if x == y {
                if max { a & b } else { a | b }
            } else if (x > y) == max {
                a
            } else {
                b
            };
        }
        _ if d => {
            let (x, y) = (black_box(f64::from_bits(a)), black_box(f64::from_bits(b)));
            (match op {
                Add => x + y,
                Sub | Abd => x - y,
                Div => x / y,
                MulX if (x == 0.0 && y.is_infinite()) || (y == 0.0 && x.is_infinite()) => {
                    2.0f64.copysign(if (a ^ b) >> 63 != 0 { -1.0 } else { 1.0 })
                }
                _ => x * y,
            })
            .to_bits()
        }
        _ => {
            let (x, y) = (
                black_box(f32::from_bits(a as u32)),
                black_box(f32::from_bits(b as u32)),
            );
            (match op {
                Add => x + y,
                Sub | Abd => x - y,
                Div => x / y,
                MulX if (x == 0.0 && y.is_infinite()) || (y == 0.0 && x.is_infinite()) => {
                    2.0f32.copysign(if (a ^ b) >> 31 & 1 != 0 { -1.0 } else { 1.0 })
                }
                _ => x * y,
            })
            .to_bits() as u64
        }
    };
    // x86 makes its default NaN negative
    let r = if is_nan(r, d) { default_nan(d) } else { r };
    if op == Abd { r & !sign_bit(d) } else { r }
}

pub fn sqrt(c: &mut Regs, a: u64, d: bool) -> u64 {
    if let Some(n) = nans(c, &[a], d) {
        return n;
    }
    let r = if d {
        black_box(f64::from_bits(a)).sqrt().to_bits()
    } else {
        black_box(f32::from_bits(a as u32)).sqrt().to_bits() as u64
    };
    if is_nan(r, d) { default_nan(d) } else { r }
}

#[target_feature(enable = "fma")]
unsafe fn fma64(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}

#[target_feature(enable = "fma")]
unsafe fn fma32(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

/// a + n * m, rounded once. Operands are negated by the caller.
pub fn fma(c: &mut Regs, a: u64, n: u64, m: u64, d: bool) -> u64 {
    let (x, y) = (value(n, d), value(m, d));
    let inf_zero = (x.is_infinite() && y == 0.0) || (y.is_infinite() && x == 0.0);
    if inf_zero && is_nan(a, d) && !is_snan(a, d) {
        c.fpsr |= IOC;
        return default_nan(d);
    }
    if let Some(n) = nans(c, &[a, n, m], d) {
        return n;
    }
    let hw = std::arch::is_x86_feature_detected!("fma");
    let r = if d {
        let (a, n, m) = (f64::from_bits(a), f64::from_bits(n), f64::from_bits(m));
        // SAFETY: only with the feature detected.
        let r = if hw {
            unsafe { fma64(n, m, a) }
        } else {
            n.mul_add(m, a)
        };
        r.to_bits()
    } else {
        let (a, n, m) = (
            f32::from_bits(a as u32),
            f32::from_bits(n as u32),
            f32::from_bits(m as u32),
        );
        // SAFETY: only with the feature detected.
        let r = if hw {
            unsafe { fma32(n, m, a) }
        } else {
            n.mul_add(m, a)
        };
        r.to_bits() as u64
    };
    if is_nan(r, d) { default_nan(d) } else { r }
}

pub fn neg(v: u64, d: bool) -> u64 {
    v ^ sign_bit(d)
}

pub fn abs(v: u64, d: bool) -> u64 {
    v & !sign_bit(d)
}

/// NZCV of FCMP; `signal` = FCMPE.
pub fn compare(c: &mut Regs, a: u64, b: u64, d: bool, signal: bool) -> u32 {
    let (x, y) = (value(a, d), value(b, d));
    match x.partial_cmp(&y) {
        Some(std::cmp::Ordering::Equal) => 0b0110,
        Some(std::cmp::Ordering::Less) => 0b1000,
        Some(std::cmp::Ordering::Greater) => 0b0010,
        None => {
            if signal || is_snan(a, d) || is_snan(b, d) {
                c.fpsr |= IOC;
            }
            0b0011
        }
    }
}

fn integral(x: f64, mode: u8) -> f64 {
    let t = x.trunc();
    let step = 1.0f64.copysign(x);
    let half = (x - t).abs();
    let r = match mode {
        NEAREST if half > 0.5 || (half == 0.5 && t % 2.0 != 0.0) => t + step,
        AWAY if half >= 0.5 => t + step,
        UP if x > t => t + 1.0,
        DOWN if x < t => t - 1.0,
        _ => t,
    };
    r.copysign(x)
}

/// FRINT*: `exact` = FRINTX, which says that it was inexact.
pub fn rint(c: &mut Regs, a: u64, d: bool, mode: u8, exact: bool) -> u64 {
    if let Some(n) = nans(c, &[a], d) {
        return n;
    }
    own_flags(|| {
        let x = value(black_box(a), d);
        let r = if x.is_finite() { integral(x, mode) } else { x };
        if exact && r != x {
            c.fpsr |= IXC;
        }
        if d {
            r.to_bits()
        } else {
            (r as f32).to_bits() as u64
        }
    })
}

/// Runs `f`, which says itself what flags it raises: what its host instructions set (LLVM
/// converts to u64 with a subtraction that is inexact for nothing) does not count.
fn own_flags<T>(f: impl FnOnce() -> T) -> T {
    let before = super::mxcsr_get();
    let r = black_box(f());
    super::mxcsr_set(before);
    r
}

/// FCVT*S / FCVT*U with `fbits` of fraction, saturating.
pub fn to_int(c: &mut Regs, a: u64, d: bool, signed: bool, bits: u32, mode: u8, fbits: u32) -> u64 {
    own_flags(|| to_int_of(c, black_box(a), d, signed, bits, mode, fbits))
}

fn to_int_of(c: &mut Regs, a: u64, d: bool, signed: bool, bits: u32, mode: u8, fbits: u32) -> u64 {
    let x = value(a, d);
    if x.is_nan() {
        c.fpsr |= IOC;
        return 0;
    }
    let x = x * pow2(fbits as i32);
    let r = integral(x, mode);
    let two = |n: u32| pow2(n as i32);
    let (lo, hi) = if signed {
        (-two(bits - 1), two(bits - 1))
    } else {
        (0.0, two(bits))
    };
    if r < lo || r >= hi {
        c.fpsr |= IOC;
    } else if r != x {
        c.fpsr |= IXC;
    }
    // `as` saturates
    match (signed, bits) {
        (true, 64) => r as i64 as u64,
        (false, 64) => r as u64,
        (true, 32) => r as i32 as u32 as u64,
        (false, 32) => r as u32 as u64,
        (true, 16) => r as i16 as u16 as u64,
        _ => r as u16 as u64,
    }
}

/// 2^e of a normal number. `powi` calls the C library, whose flags depend on the processor.
pub fn pow2(e: i32) -> f64 {
    f64::from_bits(((e + 1023) as u64) << 52)
}

/// SCVTF / UCVTF from a `bits` wide integer with `fbits` of fraction.
pub fn from_int(v: u64, signed: bool, bits: u32, d: bool, fbits: u32) -> u64 {
    let scale = pow2(-(fbits as i32));
    if d {
        let v = black_box(v);
        let x = match (signed, bits) {
            (true, 64) => v as i64 as f64,
            (false, 64) => v as f64,
            (true, _) => v as i32 as f64,
            (false, _) => v as u32 as f64,
        };
        // an unsigned zero is +0.0; the conversion of u64 makes -0.0 when rounding down
        (x * scale).to_bits() & !((!signed as u64) << 63)
    } else {
        let v = black_box(v);
        let x = match (signed, bits) {
            (true, 64) => v as i64 as f32,
            (false, 64) => v as f32,
            (true, _) => v as i32 as f32,
            (false, _) => v as u32 as f32,
        };
        (x * scale as f32).to_bits() as u64 & !((!signed as u64) << 31)
    }
}

pub fn half_to(h: u16, d: bool) -> u64 {
    let sign = ((h >> 15) as u64) << 63;
    let (e, m) = ((h >> 10) & 0x1f, (h & 0x3ff) as u64);
    let wide = match e {
        0 => sign | (m as f64 * pow2(-24)).to_bits(),
        31 => sign | 0x7ff << 52 | m << 42 | if m != 0 { 1 << 51 } else { 0 },
        _ => sign | (e as u64 + 1023 - 15) << 52 | m << 42,
    };
    if d {
        wide
    } else {
        (f64::from_bits(wide) as f32).to_bits() as u64
    }
}

pub fn to_half(c: &mut Regs, v: u64, d: bool) -> u16 {
    let x = value(v, d);
    let sign = (x.is_sign_negative() as u16) << 15;
    if x.is_nan() {
        let m = if d { v >> 42 } else { v >> 13 };
        return sign | 0x7e00 | (m as u16 & 0x1ff);
    }
    let mode = (c.fpcr >> 22 & 3) as u8;
    let a = x.abs();
    if a.is_infinite() {
        return sign | 0x7c00;
    }
    // round the magnitude: directed rounding turns around for negative values
    let mode = match mode {
        UP if sign != 0 => DOWN,
        DOWN if sign != 0 => UP,
        m => m,
    };
    let exp = |a: f64| (a.to_bits() >> 52) as i32 - 1023;
    let quantum = pow2(exp(a).max(-14) - 10);
    let r = integral(a / quantum, mode) * quantum;
    if r != a {
        c.fpsr |= IXC;
    }
    if r >= 65536.0 {
        c.fpsr |= OFC | IXC;
        return sign
            | if matches!(mode, ZERO | DOWN) {
                0x7bff
            } else {
                0x7c00
            };
    }
    if r < pow2(-14) {
        return sign | (r * pow2(24)) as u16;
    }
    let e = exp(r);
    let m = (r * pow2(10 - e)) as u16 - 1024;
    sign | ((e + 15) as u16) << 10 | m
}

/// FCVT between double and single.
pub fn convert(c: &mut Regs, v: u64, to_double: bool) -> u64 {
    let from = !to_double;
    if is_nan(v, from) {
        if is_snan(v, from) {
            c.fpsr |= IOC;
        }
        if c.fpcr & DN != 0 {
            return default_nan(to_double);
        }
    }
    if to_double {
        (black_box(f32::from_bits(v as u32)) as f64).to_bits()
    } else {
        (black_box(f64::from_bits(v)) as f32).to_bits() as u64
    }
}

/// VFPExpandImm: the value of an 8-bit FMOV immediate.
pub fn expand_imm(imm8: u32, d: bool) -> u64 {
    let (sign, b6) = ((imm8 >> 7) as u64, (imm8 >> 6 & 1) as u64);
    let low = (imm8 & 0x3f) as u64;
    if d {
        sign << 63 | (b6 ^ 1) << 62 | (b6 * 0xff) << 54 | low << 48
    } else {
        sign << 31 | (b6 ^ 1) << 30 | (b6 * 0x1f) << 25 | low << 19
    }
}

/// Scalar floating point and the conversions to and from the general registers.
/// False = no such instruction.
pub fn exec(c: &mut Regs, i: &Insn) -> bool {
    let w = i.imm as u32;
    let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
    let (rd, rn, rm, ra) = (
        bits(0, 5) as usize,
        bits(5, 5) as usize,
        bits(16, 5) as usize,
        bits(10, 5) as usize,
    );
    let ptype = bits(22, 2);
    let d = ptype == 1;
    let low = |d: bool| if d { !0u64 } else { 0xffff_ffff };
    let reg = |c: &Regs, r: usize| c.v[r] as u64 & low(d);
    let sf = w >> 31 != 0;

    if bits(24, 1) == 1 {
        if ptype > 1 || sf {
            return false;
        }
        let (mut a, mut n, m) = (reg(c, ra), reg(c, rn), reg(c, rm));
        let (o1, o0) = (bits(21, 1) != 0, bits(15, 1) != 0);
        if o0 != o1 {
            n = neg(n, d);
        }
        if o1 {
            a = neg(a, d);
        }
        c.v[rd] = fma(c, a, n, m, d) as u128;
        return true;
    }

    // to and from integers
    if bits(21, 1) == 0 || bits(10, 6) == 0 {
        let fixed = bits(21, 1) == 0;
        let (rmode, opcode) = (bits(19, 2) as u8, bits(16, 3));
        let size = if sf { 64 } else { 32 };
        let fbits = if fixed { 64 - bits(10, 6) } else { 0 };
        if fixed && !sf && fbits > 32 {
            return false;
        }
        if !fixed && opcode >= 6 {
            // FMOV between the files: the bits as they are
            let to_general = opcode == 6;
            match (sf, ptype, rmode) {
                (false, 0, 0) | (true, 1, 0) => {
                    if to_general {
                        let v = reg(c, rn);
                        c.set_x(i.rd, v);
                    } else {
                        c.v[rd] = (c.x(i.rn) & low(sf)) as u128;
                    }
                }
                (true, 2, 1) => {
                    if to_general {
                        c.set_x(i.rd, (c.v[rn] >> 64) as u64);
                    } else {
                        c.v[rd] = c.v[rd] as u64 as u128 | (c.x(i.rn) as u128) << 64;
                    }
                }
                _ => return false,
            }
            return true;
        }
        if ptype > 1 {
            return false;
        }
        match (opcode, rmode) {
            (2 | 3, 0) => {
                c.v[rd] = from_int(c.x(i.rn), opcode == 2, size, d, fbits) as u128;
            }
            (0 | 1, _) if !fixed || rmode == ZERO => {
                let v = reg(c, rn);
                let r = to_int(c, v, d, opcode == 0, size, rmode, fbits);
                c.set_x(i.rd, r);
            }
            (4 | 5, 0) if !fixed => {
                let v = reg(c, rn);
                let r = to_int(c, v, d, opcode == 4, size, AWAY, 0);
                c.set_x(i.rd, r);
            }
            _ => return false,
        }
        return true;
    }
    if sf {
        return false;
    }

    if bits(10, 3) == 0b100 {
        // FMOV immediate
        if ptype > 1 || rn != 0 {
            return false;
        }
        c.v[rd] = expand_imm(bits(13, 8), d) as u128;
    } else if bits(10, 4) == 0b1000 {
        // FCMP, FCMPE, against a register or zero
        if ptype > 1 || bits(14, 2) != 0 || bits(0, 3) != 0 {
            return false;
        }
        let b = if bits(3, 1) != 0 { 0 } else { reg(c, rm) };
        let a = reg(c, rn);
        c.nzcv = compare(c, a, b, d, bits(4, 1) != 0);
    } else if bits(10, 5) == 0b10000 {
        let opcode = bits(15, 6);
        let v = c.v[rn] as u64;
        let r = match (opcode, ptype) {
            (0, 0 | 1) => reg(c, rn),
            (1, 0 | 1) => abs(reg(c, rn), d),
            (2, 0 | 1) => neg(reg(c, rn), d),
            (3, 0 | 1) => sqrt(c, reg(c, rn), d),
            (4, 1) => convert(c, v, false),
            (5, 0) => convert(c, v & 0xffff_ffff, true),
            (7, 0 | 1) => to_half(c, reg(c, rn), d) as u64,
            (4, 3) => half_to(v as u16, false),
            (5, 3) => half_to(v as u16, true),
            (8..=12 | 14 | 15, 0 | 1) => {
                let fpcr = (c.fpcr >> 22 & 3) as u8;
                let mode = match opcode {
                    8 => NEAREST,
                    9 => UP,
                    10 => DOWN,
                    11 => ZERO,
                    12 => AWAY,
                    _ => fpcr,
                };
                rint(c, reg(c, rn), d, mode, opcode == 14)
            }
            _ => return false,
        };
        c.v[rd] = r as u128;
    } else {
        if ptype > 1 {
            return false;
        }
        match bits(10, 2) {
            1 => {
                // FCCMP, FCCMPE
                c.nzcv = if c.holds(bits(12, 4) as u8) {
                    let (a, b) = (reg(c, rn), reg(c, rm));
                    compare(c, a, b, d, bits(4, 1) != 0)
                } else {
                    bits(0, 4)
                };
            }
            2 => {
                let (a, b) = (reg(c, rn), reg(c, rm));
                let op = match bits(12, 4) {
                    0 | 8 => Bin::Mul,
                    1 => Bin::Div,
                    2 => Bin::Add,
                    3 => Bin::Sub,
                    4 => Bin::Max,
                    5 => Bin::Min,
                    6 => Bin::MaxNum,
                    7 => Bin::MinNum,
                    _ => return false,
                };
                let mut r = bin(c, op, a, b, d);
                if bits(12, 4) == 8 {
                    r = neg(r, d);
                }
                c.v[rd] = r as u128;
            }
            3 => {
                let from = if c.holds(bits(12, 4) as u8) { rn } else { rm };
                c.v[rd] = reg(c, from) as u128;
            }
            _ => return false,
        }
    }
    true
}

/// MXCSR for guest code: FPCR's rounding, everything masked, no flags yet.
pub fn mxcsr(fpcr: u32) -> u32 {
    let rc = match fpcr >> 22 & 3 {
        1 => 2, // up
        2 => 1, // down
        m => m,
    };
    0x1f80 | rc << 13
}

/// FPSR bits for the flags of an MXCSR.
pub fn flags_of(mxcsr: u32) -> u32 {
    [(1, IOC), (4, DZC), (8, OFC), (16, UFC), (32, IXC)]
        .iter()
        .filter(|(x, _)| mxcsr & x != 0)
        .fold(0, |a, (_, f)| a | f)
}
