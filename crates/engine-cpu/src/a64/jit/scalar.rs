//! Scalar floating point in SSE, taking the fields of the word apart as `fp::exec` does.
//! MXCSR has FPCR's rounding and collects the flags, as for the interpreter. What x86 does
//! otherwise (NaN operands and results, saturation) goes the slow way, to `exec`: a fast
//! form sets no flag that `exec` would not set too.
use super::*;
use crate::a64::fp;

// x86 conditions
const OVERFLOW: u8 = 0;
const AE: u8 = 3;
const BE: u8 = 6;
const PARITY: u8 = 0xA;

const XMM0: u8 = 0;
const XMM1: u8 = 1;
const XMM2: u8 = 2;
const XMM3: u8 = 3;

impl Asm {
    /// An SSE instruction `[prefix] 0F op` with two registers.
    pub(super) fn sse(&mut self, prefix: u8, w: bool, op: &[u8], reg: u8, rm: u8) {
        if prefix != 0 {
            self.code.push(prefix);
        }
        self.reg(w, op, reg, rm);
    }
    /// And with what is at `[r15 + disp]`.
    pub(super) fn sse_m(&mut self, prefix: u8, op: &[u8], reg: u8, disp: i32) {
        if prefix != 0 {
            self.code.push(prefix);
        }
        self.in_memory(false, op, reg, R15, disp);
    }
    /// MOVD / MOVQ from a general register into an SSE one, and back.
    pub(super) fn movd_in(&mut self, w: bool, xmm: u8, reg: u8) {
        self.sse(0x66, w, &[0x0F, 0x6E], xmm, reg);
    }
    pub(super) fn movd_out(&mut self, w: bool, reg: u8, xmm: u8) {
        self.sse(0x66, w, &[0x0F, 0x7E], xmm, reg);
    }
}

/// Prefixes of the scalar and of the compare and round instructions for a size.
fn scalar_prefix(d: bool) -> u8 {
    if d { 0xF2 } else { 0xF3 }
}
fn compare_prefix(d: bool) -> u8 {
    if d { 0x66 } else { 0 }
}

fn float_bits(v: f64, d: bool) -> u64 {
    if d {
        v.to_bits()
    } else {
        (v as f32).to_bits() as u64
    }
}

impl Block<'_> {
    /// A scalar from a V register; the rest of the SSE register is zero.
    fn fload(&mut self, xmm: u8, disp: i32, d: bool) {
        self.a.sse_m(scalar_prefix(d), &[0x0F, 0x10], xmm, disp);
    }

    /// The bits in rax are the new value of V register `rd`.
    fn set_scalar(&mut self, rd: u8) {
        self.set_v(rd, RAX, RAX, 8);
    }

    /// A NaN result goes to `exec`, which knows what ARM makes of it.
    fn result(&mut self, rd: u8, xmm: u8, d: bool) {
        self.a
            .sse(compare_prefix(d), false, &[0x0F, 0x2E], xmm, xmm);
        self.slow_if(PARITY);
        self.a.movd_out(d, RAX, xmm);
        self.set_scalar(rd);
    }

    /// NZCV of FCMP of the registers at `a` and `b` (none: zero).
    fn fcmp(&mut self, a: i32, b: Option<i32>, d: bool, signal: bool) {
        self.fload(XMM0, a, d);
        match b {
            Some(b) => self.fload(XMM1, b, d),
            None => self.a.sse(0, false, &[0x0F, 0x57], XMM1, XMM1), // xorps
        }
        // comis signals a quiet NaN, ucomis only a signalling one, as FCMPE and FCMP
        let op = if signal { 0x2F } else { 0x2E };
        self.a
            .sse(compare_prefix(d), false, &[0x0F, op], XMM0, XMM1);
        let a = &mut self.a;
        let mut done = Vec::new();
        // unordered, equal, less; else greater. mov keeps the flags
        for (cc, nzcv) in [(PARITY, 0b0011), (ZERO, 0b0110), (CARRY, 0b1000)] {
            a.imm(RAX, nzcv);
            done.push(a.jcc(cc));
        }
        a.imm(RAX, 0b0010);
        for p in done {
            a.land(p);
        }
        a.store(false, NZCV, RAX);
    }

    /// False: `exec` has to do it.
    pub(super) fn fp(&mut self, i: &Insn) -> bool {
        let w = i.imm as u32;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (rd, rn, rm, ra) = (
            bits(0, 5) as u8,
            bits(5, 5) as u8,
            bits(16, 5) as u8,
            bits(10, 5) as u8,
        );
        let ptype = bits(22, 2);
        let d = ptype == 1;
        let sf = w >> 31 != 0;
        let p = scalar_prefix(d);
        let sign = if d { 63 } else { 31 };

        if bits(24, 1) == 1 {
            // FMADD and the like, if the host fuses too
            if ptype > 1 || sf || !std::arch::is_x86_feature_detected!("fma") {
                return false;
            }
            let (o1, o0) = (bits(21, 1) != 0, bits(15, 1) != 0);
            for (xmm, reg, negate) in [(XMM0, rn, o0 != o1), (XMM2, ra, o1)] {
                self.a.load(d, RAX, v(reg));
                if negate {
                    self.a.reg(d, &[0x0F, 0xBA], 7, RAX); // btc
                    self.a.put(&[sign]);
                }
                self.a.movd_in(d, xmm, RAX);
            }
            self.fload(XMM1, v(rm), d);
            // vfmadd231sd/ss xmm2, xmm0, xmm1
            self.a
                .put(&[0xC4, 0xE2, if d { 0xF9 } else { 0x79 }, 0xB9, 0xD1]);
            self.result(rd, XMM2, d);
            return true;
        }

        // to and from integers
        if bits(21, 1) == 0 || bits(10, 6) == 0 {
            let fixed = bits(21, 1) == 0;
            let (rmode, opcode) = (bits(19, 2) as u8, bits(16, 3));
            let fbits = if fixed { 64 - bits(10, 6) } else { 0 };
            if fixed && !sf && fbits > 32 {
                return false;
            }
            if !fixed && opcode >= 6 {
                let to_general = opcode == 6;
                match (sf, ptype, rmode) {
                    (false, 0, 0) | (true, 1, 0) => {
                        if to_general {
                            self.a.load(sf, RAX, v(rn));
                            self.a.store(true, x(i.rd), RAX);
                        } else {
                            self.a.load(sf, RAX, x(i.rn));
                            self.set_scalar(rd);
                        }
                    }
                    (true, 2, 1) => {
                        if to_general {
                            self.a.load(true, RAX, v(rn) + 8);
                            self.a.store(true, x(i.rd), RAX);
                        } else {
                            self.a.load(true, RAX, x(i.rn));
                            self.a.store(true, v(rd) + 8, RAX);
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
                (2 | 3, 0) => self.int_to_fp(i, rd, opcode == 2, d, fbits),
                (0 | 1, _) if !fixed => self.fp_to_int(i, rn, opcode == 0, d, rmode),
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
            self.a.imm(RAX, fp::expand_imm(bits(13, 8), d));
            self.set_scalar(rd);
        } else if bits(10, 4) == 0b1000 {
            if ptype > 1 || bits(14, 2) != 0 || bits(0, 3) != 0 {
                return false;
            }
            let b = (bits(3, 1) == 0).then(|| v(rm));
            self.fcmp(v(rn), b, d, bits(4, 1) != 0);
        } else if bits(10, 5) == 0b10000 {
            let opcode = bits(15, 6);
            match (opcode, ptype) {
                (0..=2, 0 | 1) => {
                    self.a.load(d, RAX, v(rn));
                    if opcode != 0 {
                        let ext = if opcode == 1 { 6 } else { 7 }; // btr, btc
                        self.a.reg(d, &[0x0F, 0xBA], ext, RAX);
                        self.a.put(&[sign]);
                    }
                    self.set_scalar(rd);
                }
                (3, 0 | 1) => {
                    self.a.sse_m(p, &[0x0F, 0x51], XMM0, v(rn));
                    self.result(rd, XMM0, d);
                }
                // FCVT between double and single
                (4, 1) | (5, 0) => {
                    self.a.sse_m(p, &[0x0F, 0x5A], XMM0, v(rn));
                    self.result(rd, XMM0, !d);
                }
                // FRINTN, P, M, Z, X, I; x86's immediate: 8 = no inexact flag, 4 = MXCSR
                (8..=11 | 14 | 15, 0 | 1) if self.jit.sse4 => {
                    let how = match opcode {
                        8 => 8,
                        9 => 8 | 2,
                        10 => 8 | 1,
                        11 => 8 | 3,
                        14 => 4,
                        _ => 8 | 4,
                    };
                    self.fload(XMM0, v(rn), d);
                    self.a
                        .sse(compare_prefix(d), false, &[0x0F, 0x2E], XMM0, XMM0);
                    self.slow_if(PARITY);
                    let op = if d { 0x0B } else { 0x0A };
                    self.a.sse(0x66, false, &[0x0F, 0x3A, op], XMM0, XMM0);
                    self.a.put(&[how]);
                    self.a.movd_out(d, RAX, XMM0);
                    self.set_scalar(rd);
                }
                _ => return false,
            }
        } else {
            if ptype > 1 {
                return false;
            }
            let cond = bits(12, 4) as u8;
            match bits(10, 2) {
                1 => {
                    // FCCMP, FCCMPE
                    let other = self.unless(cond);
                    self.fcmp(v(rn), Some(v(rm)), d, bits(4, 1) != 0);
                    if let Some(p) = other {
                        let end = self.a.jmp();
                        self.a.land(p);
                        self.a.mem(false, &[0xC7], 0, R15, NZCV);
                        self.a.imm32(bits(0, 4));
                        self.a.land(end);
                    }
                }
                2 => {
                    let op = match cond {
                        0 | 8 => 0x59, // mul
                        1 => 0x5E,     // div
                        2 => 0x58,     // add
                        3 => 0x5C,     // sub
                        4 | 6 => 0x5F, // max
                        5 | 7 => 0x5D, // min
                        _ => return false,
                    };
                    self.fload(XMM0, v(rn), d);
                    self.fload(XMM1, v(rm), d);
                    if matches!(cond, 4..=7) {
                        self.a
                            .sse(compare_prefix(d), false, &[0x0F, 0x2E], XMM0, XMM1);
                        self.slow_if(PARITY);
                        let same = self.a.jcc(ZERO);
                        self.a.sse(p, false, &[0x0F, op], XMM0, XMM1);
                        let end = self.a.jmp();
                        self.a.land(same);
                        // equal values differ at most in the sign of zero
                        let logic = if op == 0x5F { 0x54 } else { 0x56 }; // andps, orps
                        self.a.sse(0, false, &[0x0F, logic], XMM0, XMM1);
                        self.a.land(end);
                        self.a.movd_out(d, RAX, XMM0);
                        self.set_scalar(rd);
                    } else {
                        self.a.sse(p, false, &[0x0F, op], XMM0, XMM1);
                        if cond == 8 {
                            // FNMUL: a NaN product has left for `exec` by then
                            self.a
                                .sse(compare_prefix(d), false, &[0x0F, 0x2E], XMM0, XMM0);
                            self.slow_if(PARITY);
                            self.a.movd_out(d, RAX, XMM0);
                            self.a.reg(d, &[0x0F, 0xBA], 7, RAX);
                            self.a.put(&[sign]);
                            self.set_scalar(rd);
                        } else {
                            self.result(rd, XMM0, d);
                        }
                    }
                }
                3 => {
                    // FCSEL
                    let other = self.unless(cond);
                    self.a.load(d, RAX, v(rn));
                    if let Some(p) = other {
                        let end = self.a.jmp();
                        self.a.land(p);
                        self.a.load(d, RAX, v(rm));
                        self.a.land(end);
                    }
                    self.set_scalar(rd);
                }
                _ => return false,
            }
        }
        true
    }

    /// SCVTF, UCVTF with `fbits` of fraction.
    fn int_to_fp(&mut self, i: &Insn, rd: u8, signed: bool, d: bool, fbits: u32) {
        let p = scalar_prefix(d);
        match (signed, i.sf) {
            (_, true) => self.a.load(true, RAX, x(i.rn)),
            (true, false) => self.extended(RAX, i.rn, 6),
            (false, false) => self.extended(RAX, i.rn, 2),
        }
        self.a.sse(0, false, &[0x0F, 0x57], XMM0, XMM0); // cvtsi2 keeps the upper part
        let convert = |a: &mut Asm, from| a.sse(p, true, &[0x0F, 0x2A], XMM0, from);
        if !signed && i.sf {
            // x86 converts signed only: halve a large one, keeping the lowest bit for the
            // rounding, and double
            let a = &mut self.a;
            a.reg(true, &[0x85], RAX, RAX);
            let large = a.jcc(8); // js
            convert(a, RAX);
            let done = a.jmp();
            a.land(large);
            a.mov(true, RCX, RAX);
            a.shift(true, SHR, RCX, 1);
            a.alu_imm(false, AND, RAX, 1);
            a.alu(true, OR, RCX, RAX);
            convert(a, RCX);
            a.sse(p, false, &[0x0F, 0x58], XMM0, XMM0);
            a.land(done);
        } else {
            convert(&mut self.a, RAX);
        }
        if fbits != 0 {
            let scale = float_bits((2.0f64).powi(-(fbits as i32)), d);
            self.a.imm(RCX, scale);
            self.a.movd_in(d, XMM1, RCX);
            self.a.sse(p, false, &[0x0F, 0x59], XMM0, XMM1);
        }
        self.a.movd_out(d, RAX, XMM0);
        self.set_scalar(rd);
    }

    /// FCVTNS, PS, MS, ZS and the unsigned ones. What is out of range goes to `exec`, and
    /// is seen before anything could set the inexact flag.
    fn fp_to_int(&mut self, i: &Insn, rn: u8, signed: bool, d: bool, rmode: u8) {
        if rmode != fp::ZERO && !self.jit.sse4 {
            self.slow.push(self.a.jmp());
            return;
        }
        let p = scalar_prefix(d);
        // roundsd/ss with x86's numbering of the mode
        let round = |a: &mut Asm, to: u8, how: u8| {
            let op = if d { 0x0B } else { 0x0A };
            a.sse(0x66, false, &[0x0F, 0x3A, op], to, XMM0);
            a.put(&[how]);
        };
        let mode = match rmode {
            fp::UP => 2,
            fp::DOWN => 1,
            _ => 0,
        };
        self.fload(XMM0, v(rn), d);
        let from = if rmode == fp::ZERO {
            XMM0
        } else {
            round(&mut self.a, XMM2, mode | 8);
            XMM2
        };
        if signed {
            self.a.sse(p, i.sf, &[0x0F, 0x2C], RAX, from); // cvtt
            // the least number means invalid; cmp with 1 overflows for that one only
            self.a.alu_imm(i.sf, CMP, RAX, 1);
            self.slow_if(OVERFLOW);
        } else {
            let below = if i.sf {
                (2.0f64).powi(63)
            } else {
                (2.0f64).powi(32)
            };
            for (bound, cc) in [(-1.0, BE), (below, AE)] {
                self.a.imm(RAX, float_bits(bound, d));
                self.a.movd_in(d, XMM1, RAX);
                self.a
                    .sse(compare_prefix(d), false, &[0x0F, 0x2E], from, XMM1);
                self.slow_if(cc);
            }
            self.a.sse(p, true, &[0x0F, 0x2C], RAX, from);
        }
        if rmode != fp::ZERO {
            round(&mut self.a, XMM3, mode); // for the inexact flag alone
        }
        self.a.store(true, x(i.rd), RAX);
    }
}
