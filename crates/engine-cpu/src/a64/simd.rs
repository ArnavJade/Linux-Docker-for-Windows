//! AdvSIMD (NEON) instructions and structure loads/stores. A V register is a u128; lanes are
//! `es` bits wide. Scalar forms are the vector ones with a single lane.
//! Not here (and not announced in HWCAP): SHA-512, SHA-3, half precision
//! arithmetic, FRECPE/FRSQRTE/URECPE (SIGILL names them).
use super::Regs;
use super::crypto;
use super::decode::{Insn, ones};
use super::fp::{self, Bin, QC};
use super::mem::{self, Fault};

#[inline(always)]
fn get(v: u128, k: u32, es: u32) -> u64 {
    (v >> (k * es)) as u64 & ones(es)
}

#[inline(always)]
fn put(v: &mut u128, k: u32, es: u32, x: u64) {
    let s = k * es;
    *v = *v & !((ones(es) as u128) << s) | ((x & ones(es)) as u128) << s;
}

/// `n` lanes made by `f`, the rest zero.
#[inline(always)]
fn build(n: u32, es: u32, mut f: impl FnMut(u32) -> u64) -> u128 {
    let mut v = 0u128;
    for k in 0..n {
        v |= ((f(k) & ones(es)) as u128) << (k * es);
    }
    v
}

#[inline(always)]
fn sx(x: u64, es: u32) -> i64 {
    ((x << (64 - es)) as i64) >> (64 - es)
}

/// Lane as a number, signed or not.
#[inline(always)]
fn num(x: u64, es: u32, signed: bool) -> i128 {
    if signed { sx(x, es) as i128 } else { x as i128 }
}

fn sat(c: &mut Regs, v: i128, es: u32, signed: bool) -> u64 {
    let (lo, hi) = if signed {
        (-(1i128 << (es - 1)), (1i128 << (es - 1)) - 1)
    } else {
        (0, (1i128 << es) - 1)
    };
    if v < lo || v > hi {
        c.fpsr |= QC;
    }
    v.clamp(lo, hi) as u64 & ones(es)
}

/// SSHL and relatives: the shift is the signed low byte of the second operand.
fn shift_by(c: &mut Regs, x: u64, sh: i32, es: u32, signed: bool, round: bool, sats: bool) -> u64 {
    let v = num(x, es, signed);
    if sh >= 0 {
        if v == 0 {
            0
        } else if sats {
            // a shift this far overflows any lane
            let wide = if sh >= 64 {
                if v < 0 { -(1i128 << 100) } else { 1i128 << 100 }
            } else {
                v << sh.min(62)
            };
            sat(c, wide, es, signed)
        } else if sh >= es as i32 {
            0
        } else {
            (v << sh) as u64 & ones(es)
        }
    } else {
        let n = (-sh).min(127) as u32;
        let r = if round {
            (v + (1i128 << (n - 1))) >> n
        } else {
            v >> n
        };
        r as u64 & ones(es)
    }
}

/// Integer "three same" on one lane; `acc` is the old destination lane.
fn int3(c: &mut Regs, u: bool, opc: u32, es: u32, x: u64, y: u64, acc: u64) -> Option<u64> {
    let signed = !u;
    let (a, b) = (num(x, es, signed), num(y, es, signed));
    let all = |t: bool| if t { ones(es) } else { 0 };
    let r = match opc {
        0x00 => ((a + b) >> 1) as u64,
        0x01 => sat(c, a + b, es, signed),
        0x02 => ((a + b + 1) >> 1) as u64,
        0x04 => ((a - b) >> 1) as u64,
        0x05 => sat(c, a - b, es, signed),
        0x06 => all(a > b),
        0x07 => all(a >= b),
        0x08..=0x0b => shift_by(c, x, y as i8 as i32, es, signed, opc & 2 != 0, opc & 1 != 0),
        0x0c => a.max(b) as u64,
        0x0d => a.min(b) as u64,
        0x0e => (a - b).unsigned_abs() as u64,
        0x0f => acc.wrapping_add((a - b).unsigned_abs() as u64),
        0x10 if !u => x.wrapping_add(y),
        0x10 => x.wrapping_sub(y),
        0x11 if !u => all(x & y != 0),
        0x11 => all(x == y),
        0x12 if !u => acc.wrapping_add(x.wrapping_mul(y)),
        0x12 => acc.wrapping_sub(x.wrapping_mul(y)),
        0x13 if !u => x.wrapping_mul(y),
        0x13 if es == 8 => pmul(x, y),
        0x14 => a.max(b) as u64,
        0x15 => a.min(b) as u64,
        0x16 => {
            // SQDMULH, SQRDMULH
            let p = 2 * (sx(x, es) as i128) * (sx(y, es) as i128);
            let p = p + if u { 1i128 << (es - 1) } else { 0 };
            sat(c, p >> es, es, true)
        }
        0x17 if !u => x.wrapping_add(y),
        _ => return None,
    };
    Some(r & ones(es))
}

/// Carry-less product of two bytes.
fn pmul(x: u64, y: u64) -> u64 {
    (0..8).fold(0, |r, k| if y >> k & 1 != 0 { r ^ x << k } else { r })
}

/// Floating "three same" on one lane, by (U, bit 23, opcode).
fn fp3(c: &mut Regs, key: (bool, bool, u32), d: bool, x: u64, y: u64, acc: u64) -> Option<u64> {
    let all = |t: bool| {
        if t {
            if d { !0 } else { 0xffff_ffff }
        } else {
            0
        }
    };
    let (vx, vy) = (fp::value(x, d), fp::value(y, d));
    Some(match key {
        (_, false, 0x18) => fp::bin(c, Bin::MaxNum, x, y, d),
        (_, true, 0x18) => fp::bin(c, Bin::MinNum, x, y, d),
        (false, false, 0x19) => fp::fma(c, acc, x, y, d),
        (false, true, 0x19) => fp::fma(c, acc, fp::neg(x, d), y, d),
        (_, false, 0x1a) => fp::bin(c, Bin::Add, x, y, d),
        (false, true, 0x1a) => fp::bin(c, Bin::Sub, x, y, d),
        (true, true, 0x1a) => fp::bin(c, Bin::Abd, x, y, d),
        (false, false, 0x1b) => fp::bin(c, Bin::MulX, x, y, d),
        (true, false, 0x1b) => fp::bin(c, Bin::Mul, x, y, d),
        (false, false, 0x1c) => all(vx == vy),
        (true, false, 0x1c) => all(vx >= vy),
        (true, true, 0x1c) => all(vx > vy),
        (true, false, 0x1d) => all(vx.abs() >= vy.abs()),
        (true, true, 0x1d) => all(vx.abs() > vy.abs()),
        (_, false, 0x1e) => fp::bin(c, Bin::Max, x, y, d),
        (_, true, 0x1e) => fp::bin(c, Bin::Min, x, y, d),
        (false, false, 0x1f) => {
            let two = if d {
                2.0f64.to_bits()
            } else {
                2.0f32.to_bits() as u64
            };
            fp::fma(c, two, fp::neg(x, d), y, d)
        }
        (false, true, 0x1f) => {
            let (k, half) = if d {
                (1.5f64.to_bits(), 0.5f64.to_bits())
            } else {
                (1.5f32.to_bits() as u64, 0.5f32.to_bits() as u64)
            };
            let n = fp::bin(c, Bin::Mul, fp::neg(x, d), half, d);
            fp::fma(c, k, n, y, d)
        }
        (true, false, 0x1f) => fp::bin(c, Bin::Div, x, y, d),
        _ => return None,
    })
}

struct F {
    w: u32,
    scalar: bool,
    q: bool,
    u: bool,
    size: u32,
    rd: usize,
    rn: usize,
    rm: usize,
}

impl F {
    fn bits(&self, lo: u32, n: u32) -> u32 {
        (self.w >> lo) & ((1u32 << n) - 1)
    }
    /// Lanes of `es` bits.
    fn lanes(&self, es: u32) -> u32 {
        if self.scalar {
            1
        } else if self.q {
            128 / es
        } else {
            64 / es
        }
    }
    /// The narrow result of "2" instructions goes into the upper half and keeps the lower.
    fn narrow(&self, c: &mut Regs, es: u32, mut f: impl FnMut(&mut Regs, u32) -> u64) {
        let v = build(if self.scalar { 1 } else { 64 / es }, es, |k| f(c, k));
        c.v[self.rd] = if self.q && !self.scalar {
            c.v[self.rd] as u64 as u128 | v << 64
        } else {
            v
        };
    }
}

pub fn exec(c: &mut Regs, i: &Insn) -> bool {
    let w = i.imm as u32;
    let bit = |b: u32| (w >> b) & 1 != 0;
    let f = F {
        w,
        scalar: bit(28),
        q: bit(30),
        u: bit(29),
        size: (w >> 22) & 3,
        rd: (w & 31) as usize,
        rn: (w >> 5 & 31) as usize,
        rm: (w >> 16 & 31) as usize,
    };
    if bit(31) || f.scalar && !f.q || w >> 25 & 7 != 0b111 {
        return false;
    }
    if !bit(24) {
        if bit(21) {
            match (f.bits(10, 2), f.bits(17, 5)) {
                (1 | 3, _) => same(c, &f),
                (0, _) => different(c, &f),
                (2, 0b10000) => misc(c, &f),
                (2, 0b11000) => across(c, &f),
                (2, 0b10100) => crypto_two(c, &f),
                _ => false,
            }
        } else if bit(10) && !bit(15) && f.size == 0 {
            copy(c, &f, i)
        } else if !f.scalar && !f.u && !bit(15) && f.bits(10, 2) == 2 {
            permute(c, &f)
        } else if !f.scalar && f.u && !bit(15) && !bit(10) && f.size == 0 {
            ext(c, &f)
        } else if !f.scalar && !f.u && !bit(15) && f.bits(10, 2) == 0 && f.size == 0 {
            table(c, &f)
        } else if f.scalar && !f.u && !bit(15) && f.bits(10, 2) == 0 && f.size == 0 {
            sha_three(c, &f)
        } else if !f.scalar && f.size == 2 && f.bits(10, 6) == 0b100101 {
            let m = c.v[f.rm];
            dot(c, &f, |k| get(m, k, 32));
            true
        } else {
            false
        }
    } else if !bit(10) {
        by_element(c, &f)
    } else if bit(23) {
        false
    } else if f.bits(19, 4) == 0 {
        !f.scalar && immediate(c, &f)
    } else {
        shift_imm(c, &f)
    }
}

fn same(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(11, 5);
    let (n, m, d) = (c.v[f.rn], c.v[f.rm], c.v[f.rd]);
    if opc >= 0x18 {
        let dbl = f.size & 1 != 0;
        let a = f.size & 2 != 0;
        let es = if dbl { 64 } else { 32 };
        if dbl && !f.q && !f.scalar {
            return false;
        }
        let count = f.lanes(es);
        let pairs = f.u && matches!(opc, 0x18 | 0x1e | 0x1a) && !(opc == 0x1a && a);
        let mut r = 0;
        for k in 0..count {
            let (x, y) = if pairs {
                let at = |j: u32| {
                    if j < count {
                        get(n, j, es)
                    } else {
                        get(m, j - count, es)
                    }
                };
                (at(2 * k), at(2 * k + 1))
            } else {
                (get(n, k, es), get(m, k, es))
            };
            let Some(v) = fp3(c, (f.u, a, opc), dbl, x, y, get(d, k, es)) else {
                return false;
            };
            put(&mut r, k, es, v);
        }
        c.v[f.rd] = r;
        return true;
    }
    if opc == 3 {
        if f.scalar {
            return false;
        }
        let r = match (f.u, f.size) {
            (false, 0) => n & m,
            (false, 1) => n & !m,
            (false, 2) => n | m,
            (false, _) => n | !m,
            (true, 0) => n ^ m,
            (true, 1) => m ^ ((m ^ n) & d), // BSL: d selects n over m
            (true, 2) => d ^ ((d ^ n) & m), // BIT: m selects n over d
            (true, _) => d ^ ((d ^ n) & !m), // BIF
        };
        c.v[f.rd] = if f.q { r } else { r as u64 as u128 };
        return true;
    }
    let es = 8 << f.size;
    let count = f.lanes(es);
    let pairs = matches!(opc, 0x14 | 0x15 | 0x17);
    let mut r = 0;
    for k in 0..count {
        let (x, y) = if pairs {
            let at = |j: u32| {
                if j < count {
                    get(n, j, es)
                } else {
                    get(m, j - count, es)
                }
            };
            (at(2 * k), at(2 * k + 1))
        } else {
            (get(n, k, es), get(m, k, es))
        };
        let Some(v) = int3(c, f.u, opc, es, x, y, get(d, k, es)) else {
            return false;
        };
        put(&mut r, k, es, v);
    }
    c.v[f.rd] = r;
    true
}

/// SDOT, UDOT: each 32-bit lane gathers the products of four bytes.
fn dot(c: &mut Regs, f: &F, group: impl Fn(u32) -> u64) {
    let (n, d) = (c.v[f.rn], c.v[f.rd]);
    c.v[f.rd] = build(f.lanes(32), 32, |k| {
        let (x, y) = (get(n, k, 32), group(k));
        let sum: i64 = (0..4)
            .map(|b| {
                let byte = |v: u64| (v >> (8 * b)) & 0xff;
                if f.u {
                    (byte(x) * byte(y)) as i64
                } else {
                    sx(byte(x), 8) * sx(byte(y), 8)
                }
            })
            .sum();
        get(d, k, 32).wrapping_add(sum as u64)
    });
}

/// AESE, AESD, AESMC, AESIMC and, as scalars, SHA1H, SHA1SU1, SHA256SU0.
fn crypto_two(c: &mut Regs, f: &F) -> bool {
    let (n, d) = (c.v[f.rn], c.v[f.rd]);
    c.v[f.rd] = match (f.scalar, f.u, f.size, f.bits(12, 5)) {
        (false, false, 0, 4) => crypto::aese(d, n),
        (false, false, 0, 5) => crypto::aesd(d, n),
        (false, false, 0, 6) => crypto::aesmc(n),
        (false, false, 0, 7) => crypto::aesimc(n),
        (true, false, 0, 0) => (n as u32).rotate_left(30) as u128,
        (true, false, 0, 1) => crypto::sha1su1(d, n),
        (true, false, 0, 2) => crypto::sha256su0(d, n),
        _ => return false,
    };
    true
}

fn sha_three(c: &mut Regs, f: &F) -> bool {
    let (n, m, d) = (c.v[f.rn], c.v[f.rm], c.v[f.rd]);
    c.v[f.rd] = match f.bits(12, 3) {
        op @ 0..=2 => crypto::sha1(op, d, n as u32, m),
        3 => crypto::sha1su0(d, n, m),
        4 => crypto::sha256(d, n, m).0,
        5 => crypto::sha256(n, d, m).1,
        6 => crypto::sha256su1(d, n, m),
        _ => return false,
    };
    true
}

fn different(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(12, 4);
    if f.size == 3 && opc == 14 && !f.u && !f.scalar {
        // PMULL, PMULL2 to one 128-bit lane
        let part = f.q as u32;
        c.v[f.rd] = crypto::pmull64(get(c.v[f.rn], part, 64), get(c.v[f.rm], part, 64));
        return true;
    }
    if f.size == 3 || f.scalar && !matches!(opc, 9 | 11 | 13) {
        return false;
    }
    let es = 8u32 << f.size;
    let wide = 2 * es;
    let (n, m, d) = (c.v[f.rn], c.v[f.rm], c.v[f.rd]);
    let count = if f.scalar { 1 } else { 64 / es };
    let part = if f.q && !f.scalar { count } else { 0 };
    let signed = !f.u;
    let narrow = |v: u128, k: u32| num(get(v, part + k, es), es, signed);
    match opc {
        4 | 6 => {
            // ADDHN, RADDHN, SUBHN, RSUBHN
            let round = if f.u { 1u64 << (es - 1) } else { 0 };
            f.narrow(c, es, |_, k| {
                let (a, b) = (get(n, k, wide), get(m, k, wide));
                let s = if opc == 4 {
                    a.wrapping_add(b)
                } else {
                    a.wrapping_sub(b)
                };
                s.wrapping_add(round) >> es
            });
        }
        14 => {
            if f.u || f.size != 0 {
                return false;
            }
            c.v[f.rd] = build(8, 16, |k| pmul(get(n, part + k, 8), get(m, part + k, 8)));
        }
        _ => {
            let mut r = 0;
            for k in 0..count {
                let acc = num(get(d, k, wide), wide, signed);
                let (a, b) = (narrow(n, k), narrow(m, k));
                let n_wide = num(get(n, k, wide), wide, signed);
                let v = match opc {
                    0 => a + b,
                    1 => n_wide + b,
                    2 => a - b,
                    3 => n_wide - b,
                    5 => acc + (a - b).abs(),
                    7 => (a - b).abs(),
                    8 => acc + a.wrapping_mul(b),
                    10 => acc - a.wrapping_mul(b),
                    12 => a.wrapping_mul(b),
                    9 | 11 | 13 if !f.u => {
                        let p = sat(c, 2 * a * b, wide, true);
                        let p = num(p, wide, true);
                        match opc {
                            9 => sat(c, acc + p, wide, true) as i128,
                            11 => sat(c, acc - p, wide, true) as i128,
                            _ => p,
                        }
                    }
                    _ => return false,
                };
                put(&mut r, k, wide, v as u64);
            }
            c.v[f.rd] = r;
        }
    }
    true
}

fn misc(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(12, 5);
    let (n, d) = (c.v[f.rn], c.v[f.rd]);
    let a = f.size & 2 != 0;
    let u = f.u;
    if matches!(opc, 0x0c..=0x0f) && a || opc >= 0x16 {
        return misc_fp(c, f, opc, a);
    }
    let es = 8u32 << f.size;
    let count = f.lanes(es);
    let all = |t: bool| if t { ones(es) } else { 0 };
    let r = match opc {
        0x00 | 0x01 => {
            // REV64, REV32, REV16: reverse the lanes within containers
            let container = match (opc, u) {
                (0, false) => 64,
                (0, true) => 32,
                (1, false) => 16,
                _ => return false,
            };
            if es >= container {
                return false;
            }
            let per = container / es;
            build(count, es, |k| get(n, k - k % per + (per - 1 - k % per), es))
        }
        0x02 | 0x06 => {
            if f.size == 3 {
                return false;
            }
            let wide = 2 * es;
            build(count / 2, wide, |k| {
                let s = num(get(n, 2 * k, es), es, !u) + num(get(n, 2 * k + 1, es), es, !u);
                let acc = if opc == 6 { get(d, k, wide) } else { 0 };
                (s as u64).wrapping_add(acc)
            })
        }
        0x03 => build(count, es, |k| {
            // SUQADD: signed destination plus unsigned source; USQADD the other way round
            let x = num(get(d, k, es), es, !u);
            let y = num(get(n, k, es), es, u);
            sat(c, x + y, es, !u)
        }),
        0x04 => build(count, es, |k| {
            let x = get(n, k, es);
            let x = if u {
                x
            } else {
                (x ^ (sx(x, es) >> 63) as u64) & ones(es)
            };
            (x.leading_zeros() - (64 - es)) as u64 - !u as u64
        }),
        0x05 => match (u, f.size) {
            (false, 0) => build(count, 8, |k| get(n, k, 8).count_ones() as u64),
            (true, 0) => build(if f.q { 2 } else { 1 }, 64, |k| !get(n, k, 64)),
            (true, 1) => build(if f.q { 16 } else { 8 }, 8, |k| {
                (get(n, k, 8) as u8).reverse_bits() as u64
            }),
            _ => return false,
        },
        0x07 => build(count, es, |k| {
            let x = sx(get(n, k, es), es) as i128;
            sat(c, if u { -x } else { x.abs() }, es, true)
        }),
        0x08 => build(count, es, |k| {
            let x = sx(get(n, k, es), es);
            all(if u { x >= 0 } else { x > 0 })
        }),
        0x09 => build(count, es, |k| {
            let x = sx(get(n, k, es), es);
            all(if u { x <= 0 } else { x == 0 })
        }),
        0x0a if !u => build(count, es, |k| all(sx(get(n, k, es), es) < 0)),
        0x0b => build(count, es, |k| {
            let x = sx(get(n, k, es), es);
            (if u {
                x.wrapping_neg()
            } else {
                x.wrapping_abs()
            }) as u64
        }),
        0x12 | 0x14 => {
            if f.size == 3 || f.scalar && opc == 0x12 && !u {
                return false;
            }
            f.narrow(c, es, |c, k| {
                let x = get(n, k, 2 * es);
                match (opc, u) {
                    (0x12, false) => x,
                    (0x12, true) => sat(c, sx(x, 2 * es) as i128, es, false),
                    (_, false) => sat(c, sx(x, 2 * es) as i128, es, true),
                    (_, true) => sat(c, x as i128, es, false),
                }
            });
            return true;
        }
        0x13 if u && !f.scalar && f.size != 3 => {
            let part = if f.q { 64 / es } else { 0 };
            build(64 / es, 2 * es, |k| get(n, part + k, es) << es)
        }
        _ => return false,
    };
    c.v[f.rd] = r;
    true
}

fn misc_fp(c: &mut Regs, f: &F, opc: u32, a: bool) -> bool {
    let (n, u) = (c.v[f.rn], f.u);
    let dbl = f.size & 1 != 0;
    let es = if dbl { 64 } else { 32 };
    let count = f.lanes(es);
    let fpcr = (c.fpcr >> 22 & 3) as u8;
    match (opc, a) {
        (0x16, false) => {
            // FCVTN (FCVTXN: rounding to odd is not done)
            if u {
                return false;
            }
            if dbl {
                f.narrow(c, 32, |c, k| fp::convert(c, get(n, k, 64), false));
            } else {
                f.narrow(c, 16, |c, k| fp::to_half(c, get(n, k, 32), false) as u64);
            }
            return true;
        }
        (0x17, false) => {
            if u || f.scalar {
                return false;
            }
            c.v[f.rd] = if dbl {
                let part = if f.q { 2 } else { 0 };
                build(2, 64, |k| fp::convert(c, get(n, part + k, 32), true))
            } else {
                let part = if f.q { 4 } else { 0 };
                build(4, 32, |k| fp::half_to(get(n, part + k, 16) as u16, false))
            };
            return true;
        }
        _ => {}
    }
    if dbl && !f.q && !f.scalar {
        return false;
    }
    let all = |t: bool| if t { ones(es) } else { 0 };
    let mut r = 0;
    for k in 0..count {
        let x = get(n, k, es);
        let v = fp::value(x, dbl);
        let out = match (opc, a, u) {
            (0x0c, true, false) => all(v > 0.0),
            (0x0c, true, true) => all(v >= 0.0),
            (0x0d, true, false) => all(v == 0.0),
            (0x0d, true, true) => all(v <= 0.0),
            (0x0e, true, false) => all(v < 0.0),
            (0x0f, true, false) => fp::abs(x, dbl),
            (0x0f, true, true) => fp::neg(x, dbl),
            (0x18, false, false) => fp::rint(c, x, dbl, fp::NEAREST, false),
            (0x18, false, true) => fp::rint(c, x, dbl, fp::AWAY, false),
            (0x18, true, false) => fp::rint(c, x, dbl, fp::UP, false),
            (0x19, false, false) => fp::rint(c, x, dbl, fp::DOWN, false),
            (0x19, false, true) => fp::rint(c, x, dbl, fpcr, true),
            (0x19, true, false) => fp::rint(c, x, dbl, fp::ZERO, false),
            (0x19, true, true) => fp::rint(c, x, dbl, fpcr, false),
            (0x1a, false, _) => fp::to_int(c, x, dbl, !u, es, fp::NEAREST, 0),
            (0x1a, true, _) => fp::to_int(c, x, dbl, !u, es, fp::UP, 0),
            (0x1b, false, _) => fp::to_int(c, x, dbl, !u, es, fp::DOWN, 0),
            (0x1b, true, _) => fp::to_int(c, x, dbl, !u, es, fp::ZERO, 0),
            (0x1c, false, _) => fp::to_int(c, x, dbl, !u, es, fp::AWAY, 0),
            (0x1d, false, _) => fp::from_int(x, !u, es, dbl, 0),
            (0x1f, true, true) => fp::sqrt(c, x, dbl),
            _ => return false,
        };
        put(&mut r, k, es, out);
    }
    c.v[f.rd] = r;
    true
}

/// ADDV and friends (vector), ADDP and friends on one pair (scalar).
fn across(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(12, 5);
    let n = c.v[f.rn];
    let a = f.size & 2 != 0;
    let fp_op = |c: &mut Regs, x, y, dbl| {
        let op = match (opc, a) {
            (0x0c, false) => Bin::MaxNum,
            (0x0c, true) => Bin::MinNum,
            (0x0d, false) => Bin::Add,
            (0x0f, false) => Bin::Max,
            (0x0f, true) => Bin::Min,
            _ => return None,
        };
        Some(fp::bin(c, op, x, y, dbl))
    };
    if f.scalar {
        let r = if opc == 0x1b && !f.u && f.size == 3 {
            Some((n as u64).wrapping_add((n >> 64) as u64))
        } else if f.u {
            let dbl = f.size & 1 != 0;
            let es = if dbl { 64 } else { 32 };
            fp_op(c, get(n, 0, es), get(n, 1, es), dbl)
        } else {
            None
        };
        let Some(r) = r else { return false };
        c.v[f.rd] = r as u128;
        return true;
    }
    if matches!(opc, 0x0c | 0x0f) {
        // four singles, pair by pair
        if !f.u || !f.q || f.size & 1 != 0 || opc == 0x0d {
            return false;
        }
        let lane = |k| get(n, k, 32);
        let Some(x) = fp_op(c, lane(0), lane(1), false) else {
            return false;
        };
        let Some(y) = fp_op(c, lane(2), lane(3), false) else {
            return false;
        };
        let Some(r) = fp_op(c, x, y, false) else {
            return false;
        };
        c.v[f.rd] = r as u128;
        return true;
    }
    if f.size == 3 {
        return false;
    }
    let es = 8u32 << f.size;
    let lanes = (0..f.lanes(es)).map(|k| num(get(n, k, es), es, !f.u));
    let (r, width) = match opc {
        0x03 => (lanes.sum::<i128>(), 2 * es),
        0x0a => (lanes.max().unwrap_or(0), es),
        0x1a => (lanes.min().unwrap_or(0), es),
        0x1b if !f.u => (lanes.sum(), es),
        _ => return false,
    };
    c.v[f.rd] = (r as u64 & ones(width)) as u128;
    true
}

fn copy(c: &mut Regs, f: &F, i: &Insn) -> bool {
    let imm5 = f.bits(16, 5);
    let imm4 = f.bits(11, 4);
    let size = imm5.trailing_zeros();
    if size > 3 {
        return false;
    }
    let es = 8u32 << size;
    let index = imm5 >> (size + 1);
    let count = if f.q { 128 / es } else { 64 / es };
    let n = c.v[f.rn];
    if f.scalar {
        // DUP (scalar)
        if f.u || imm4 != 0 {
            return false;
        }
        c.v[f.rd] = get(n, index, es) as u128;
        return true;
    }
    if f.u {
        // INS (element)
        if !f.q {
            return false;
        }
        let v = get(n, imm4 >> size, es);
        put(&mut c.v[f.rd], index, es, v);
        return true;
    }
    match imm4 {
        0 => {
            let v = get(n, index, es);
            c.v[f.rd] = build(count, es, |_| v);
        }
        1 => {
            let v = c.x(i.rn);
            c.v[f.rd] = build(count, es, |_| v);
        }
        3 => {
            let v = c.x(i.rn);
            put(&mut c.v[f.rd], index, es, v);
        }
        5 => {
            let v = sx(get(n, index, es), es) as u64;
            c.set_x(i.rd, if f.q { v } else { v & 0xffff_ffff });
        }
        7 => c.set_x(i.rd, get(n, index, es)),
        _ => return false,
    }
    true
}

fn permute(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(12, 3);
    let es = 8u32 << f.size;
    let count = f.lanes(es);
    if count < 2 {
        return false;
    }
    let (n, m) = (c.v[f.rn], c.v[f.rm]);
    let half = count / 2;
    let odd = opc >> 2;
    c.v[f.rd] = match opc & 3 {
        1 => build(count, es, |k| {
            // UZP
            let j = 2 * k + odd;
            if j < count {
                get(n, j, es)
            } else {
                get(m, j - count, es)
            }
        }),
        2 => build(count, es, |k| {
            // TRN
            let from = if k & 1 == 0 { n } else { m };
            get(from, (k & !1) + odd, es)
        }),
        3 => build(count, es, |k| {
            // ZIP
            let from = if k & 1 == 0 { n } else { m };
            get(from, odd * half + k / 2, es)
        }),
        _ => return false,
    };
    true
}

fn ext(c: &mut Regs, f: &F) -> bool {
    let at = f.bits(11, 4) * 8;
    let (n, m) = (c.v[f.rn], c.v[f.rm]);
    c.v[f.rd] = if !f.q {
        if at >= 64 {
            return false;
        }
        ((n as u64 as u128 | (m as u64 as u128) << 64) >> at) as u64 as u128
    } else if at == 0 {
        n
    } else {
        n >> at | m << (128 - at)
    };
    true
}

fn table(c: &mut Regs, f: &F) -> bool {
    let regs = f.bits(13, 2) + 1;
    let extension = f.bits(12, 1) != 0; // TBX
    let mut t = [0u8; 64];
    for k in 0..regs as usize {
        t[16 * k..16 * k + 16].copy_from_slice(&c.v[(f.rn + k) % 32].to_le_bytes());
    }
    let idx = c.v[f.rm].to_le_bytes();
    let mut r = c.v[f.rd].to_le_bytes();
    let bytes = if f.q { 16 } else { 8 };
    for k in 0..bytes {
        let j = idx[k] as usize;
        if j < 16 * regs as usize {
            r[k] = t[j];
        } else if !extension {
            r[k] = 0;
        }
    }
    r[bytes..].fill(0);
    c.v[f.rd] = u128::from_le_bytes(r);
    true
}

/// MOVI, MVNI, ORR, BIC, FMOV with an 8-bit immediate.
fn immediate(c: &mut Regs, f: &F) -> bool {
    let imm8 = (f.bits(16, 3) << 5 | f.bits(5, 5)) as u64;
    let cmode = f.bits(12, 4);
    let op = f.u;
    if f.bits(11, 1) != 0 {
        return false; // FP16
    }
    let rep32 = |v: u64| v | v << 32;
    let rep16 = |v: u64| rep32(v | v << 16);
    let v = match cmode >> 1 {
        0..=3 => rep32(imm8 << (8 * (cmode >> 1))),
        4 | 5 => rep16(imm8 << (8 * ((cmode >> 1) & 1))),
        6 if cmode & 1 == 0 => rep32(imm8 << 8 | 0xff),
        6 => rep32(imm8 << 16 | 0xffff),
        _ => match (cmode & 1, op) {
            (0, false) => rep16(imm8 | imm8 << 8),
            (0, true) => (0..8).fold(0, |v, k| v | ((imm8 >> k & 1) * (0xff << (8 * k)))),
            (_, false) => rep32(fp::expand_imm(imm8 as u32, false)),
            (_, true) => fp::expand_imm(imm8 as u32, true),
        },
    };
    let v = v as u128 | (v as u128) << 64;
    let d = c.v[f.rd];
    let r = match (cmode, op) {
        (0..=11, false) if cmode & 1 != 0 => d | v,
        (0..=11, true) if cmode & 1 != 0 => d & !v,
        (0..=13, true) => !v,
        (15, true) if !f.q => return false,
        _ => v,
    };
    c.v[f.rd] = if f.q { r } else { r as u64 as u128 };
    true
}

fn shift_imm(c: &mut Regs, f: &F) -> bool {
    let immh = f.bits(19, 4);
    let immhb = f.bits(16, 7);
    let opc = f.bits(11, 5);
    let es = 8u32 << (31 - immh.leading_zeros());
    let (right, left) = (2 * es - immhb, immhb.wrapping_sub(es));
    let (n, d) = (c.v[f.rn], c.v[f.rd]);
    let u = f.u;
    match opc {
        0x10..=0x13 => {
            // narrowing: SHRN, RSHRN, SQSHRN, UQSHRN, SQSHRUN and their rounding forms
            if es == 64 || f.scalar && opc < 0x12 && !u {
                return false;
            }
            let round = opc & 1 != 0;
            let plain = opc < 0x12 && !u;
            let from_signed = !u || opc < 0x12;
            let to_signed = !u;
            f.narrow(c, es, |c, k| {
                let x = num(get(n, k, 2 * es), 2 * es, from_signed);
                let x = if round { x + (1 << (right - 1)) } else { x } >> right;
                if plain {
                    x as u64
                } else {
                    sat(c, x, es, to_signed)
                }
            });
            return true;
        }
        0x14 => {
            if es == 64 || f.scalar {
                return false;
            }
            let part = if f.q { 64 / es } else { 0 };
            c.v[f.rd] = build(64 / es, 2 * es, |k| {
                (num(get(n, part + k, es), es, !u) << left) as u64
            });
            return true;
        }
        _ => {}
    }
    if es == 64 && !f.q && !f.scalar {
        return false;
    }
    let count = f.lanes(es);
    let signed = !u;
    let mut r = 0;
    for k in 0..count {
        let x = get(n, k, es);
        let old = get(d, k, es);
        let down = |round: bool| {
            let v = num(x, es, signed);
            let v = if round { v + (1 << (right - 1)) } else { v };
            (v >> right) as u64
        };
        let v = match opc {
            0x00 => down(false),
            0x02 => old.wrapping_add(down(false)),
            0x04 => down(true),
            0x06 => old.wrapping_add(down(true)),
            0x08 if u => {
                let keep = !(((ones(es) as u128) >> right) as u64);
                old & keep | ((x as u128 >> right) as u64)
            }
            0x0a if !u => x << left,
            0x0a => old & ones(left) | x << left,
            0x0c if u => sat(c, (sx(x, es) as i128) << left, es, false),
            0x0e => sat(c, num(x, es, signed) << left, es, signed),
            0x1c if es >= 32 => fp::from_int(x, signed, es, es == 64, right),
            0x1f if es >= 32 => fp::to_int(c, x, es == 64, signed, es, fp::ZERO, right),
            _ => return false,
        };
        put(&mut r, k, es, v);
    }
    c.v[f.rd] = r;
    true
}

fn by_element(c: &mut Regs, f: &F) -> bool {
    let opc = f.bits(12, 4);
    let (h, l, m) = (f.bits(11, 1), f.bits(21, 1), f.bits(20, 1));
    let (n, d) = (c.v[f.rn], c.v[f.rd]);
    let mut r = 0;
    if matches!(opc, 1 | 5 | 9) {
        let dbl = f.size & 1 != 0;
        if f.size < 2 || dbl && (l != 0 || !f.q && !f.scalar) || f.u && opc != 9 {
            return false;
        }
        let es = if dbl { 64 } else { 32 };
        let index = if dbl { h } else { h << 1 | l };
        let e = get(c.v[f.rm], index, es);
        for k in 0..f.lanes(es) {
            let x = get(n, k, es);
            let acc = get(d, k, es);
            let v = match opc {
                1 => fp::fma(c, acc, x, e, dbl),
                5 => fp::fma(c, acc, fp::neg(x, dbl), e, dbl),
                _ => fp::bin(c, if f.u { Bin::MulX } else { Bin::Mul }, x, e, dbl),
            };
            put(&mut r, k, es, v);
        }
        c.v[f.rd] = r;
        return true;
    }
    if opc == 14 && f.size == 2 && !f.scalar {
        // SDOT, UDOT with one group of four bytes for all lanes
        let group = get(c.v[f.rm], h << 1 | l, 32);
        dot(c, f, |_| group);
        return true;
    }
    let (es, index, rm) = match f.size {
        1 => (16u32, h << 2 | l << 1 | m, f.rm & 15),
        2 => (32, h << 1 | l, f.rm),
        _ => return false,
    };
    let e = get(c.v[rm], index, es);
    match opc {
        0 | 4 | 8 | 12 | 13 => {
            let ok = match opc {
                0 | 4 => f.u && !f.scalar,
                8 => !f.u && !f.scalar,
                _ => !f.u,
            };
            if !ok {
                return false;
            }
            for k in 0..f.lanes(es) {
                let x = get(n, k, es);
                let acc = get(d, k, es);
                let v = match opc {
                    0 => acc.wrapping_add(x.wrapping_mul(e)),
                    4 => acc.wrapping_sub(x.wrapping_mul(e)),
                    8 => x.wrapping_mul(e),
                    _ => {
                        let p = 2 * (sx(x, es) as i128) * (sx(e, es) as i128);
                        let p = p + if opc == 13 { 1i128 << (es - 1) } else { 0 };
                        sat(c, p >> es, es, true)
                    }
                };
                put(&mut r, k, es, v);
            }
        }
        2 | 6 | 10 | 3 | 7 | 11 => {
            // widening; the odd ones double and saturate
            let double = opc & 1 != 0;
            if double && f.u || !double && f.scalar {
                return false;
            }
            let wide = 2 * es;
            let count = if f.scalar { 1 } else { 64 / es };
            let part = if f.q && !f.scalar { count } else { 0 };
            let signed = !f.u;
            for k in 0..count {
                let acc = num(get(d, k, wide), wide, signed);
                let mut p = num(get(n, part + k, es), es, signed) * num(e, es, signed);
                if double {
                    p = num(sat(c, 2 * p, wide, true), wide, true);
                }
                let v = match opc & !1 {
                    2 => acc + p,
                    6 => acc - p,
                    _ => p,
                };
                let v = if double && opc != 11 {
                    sat(c, v, wide, true)
                } else {
                    v as u64
                };
                put(&mut r, k, wide, v);
            }
        }
        _ => return false,
    }
    c.v[f.rd] = r;
    true
}

/// LD1..LD4, ST1..ST4 of whole registers.
pub fn ldst_multi(c: &mut Regs, w: u32) -> Result<(), Fault> {
    let bit = |b: u32| (w >> b) & 1 != 0;
    let (q, post, load) = (bit(30), bit(23), bit(22));
    let (t, rn, rm) = (w & 31, (w >> 5 & 31) as u8, (w >> 16 & 31) as u8);
    let (rpt, selem) = match w >> 12 & 15 {
        0 => (1, 4),
        2 => (4, 1),
        4 => (1, 3),
        6 => (3, 1),
        7 => (1, 1),
        8 => (1, 2),
        10 => (2, 1),
        _ => return Err(undefined(c)),
    };
    let ebytes = 1u32 << (w >> 10 & 3);
    let es = 8 * ebytes;
    let lanes = if q { 16 } else { 8 } / ebytes;
    let base = c.x(rn);
    let total = (rpt * selem * if q { 16 } else { 8 }) as u64;
    // loads go through a copy, so that a fault leaves the registers as they were
    let mut v = c.v;
    if load && !q {
        for k in 0..rpt * selem {
            v[((t + k) % 32) as usize] = 0;
        }
    }
    let mut a = base;
    for r in 0..rpt {
        for e in 0..lanes {
            for s in 0..selem {
                let reg = ((t + r + s) % 32) as usize;
                if load {
                    let x = mem::load(a, ebytes)?;
                    put(&mut v[reg], e, es, x);
                } else {
                    mem::store(a, ebytes, get(c.v[reg], e, es))?;
                }
                a = a.wrapping_add(ebytes as u64);
            }
        }
    }
    if load {
        c.v = v;
    }
    if post {
        let step = if rm == 31 { total } else { c.x(rm) };
        c.set_x(rn, base.wrapping_add(step));
    }
    Ok(())
}

fn undefined(c: &Regs) -> Fault {
    Fault {
        code: super::exec::ILLEGAL,
        addr: c.pc,
        access: 0,
    }
}

/// One lane of 1..4 registers, or LD1R..LD4R.
pub fn ldst_single(c: &mut Regs, w: u32) -> Result<(), Fault> {
    let bit = |b: u32| (w >> b) & 1 != 0;
    let (q, post, load) = (bit(30), bit(23), bit(22));
    let (t, rn, rm) = (w & 31, (w >> 5 & 31) as u8, (w >> 16 & 31) as u8);
    let (opcode, s, size) = (w >> 13 & 7, bit(12) as u32, w >> 10 & 3);
    let selem = ((opcode & 1) << 1 | bit(21) as u32) + 1;
    let q1 = q as u32;
    let (scale, index, replicate) = match opcode >> 1 {
        0 => (0, q1 << 3 | s << 2 | size, false),
        1 if size & 1 == 0 => (1, q1 << 2 | s << 1 | size >> 1, false),
        2 if size == 0 => (2, q1 << 1 | s, false),
        2 if size == 1 && s == 0 => (3, q1, false),
        3 if load && s == 0 => (size, 0, true),
        _ => return Err(undefined(c)),
    };
    let ebytes = 1u32 << scale;
    let es = 8 * ebytes;
    let base = c.x(rn);
    let mut v = c.v;
    for k in 0..selem {
        let reg = ((t + k) % 32) as usize;
        let a = base.wrapping_add((k * ebytes) as u64);
        if replicate {
            let x = mem::load(a, ebytes)?;
            v[reg] = build(if q { 16 } else { 8 } / ebytes, es, |_| x);
        } else if load {
            let x = mem::load(a, ebytes)?;
            put(&mut v[reg], index, es, x);
        } else {
            mem::store(a, ebytes, get(c.v[reg], index, es))?;
        }
    }
    if load {
        c.v = v;
    }
    if post {
        let step = if rm == 31 {
            (selem * ebytes) as u64
        } else {
            c.x(rm)
        };
        c.set_x(rn, base.wrapping_add(step));
    }
    Ok(())
}
