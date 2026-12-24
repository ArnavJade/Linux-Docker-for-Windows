//! The integer AdvSIMD forms that programs use most, in SSE; the fields of the word are
//! taken apart as `simd::exec` does. Nothing here saturates, so no flag is involved.
//! xmm0 to xmm5 are free to use.
use super::*;
use crate::a64::simd;

/// xmm registers
const N: u8 = 0;
const M: u8 = 1;
const T: u8 = 2;
const U: u8 = 3;
const K: u8 = 4;

// second opcode byte behind 66 0F; per lane size 8, 16, 32, 64
const ADD_P: [&[u8]; 4] = [&[0xFC], &[0xFD], &[0xFE], &[0xD4]];
const SUB_P: [&[u8]; 4] = [&[0xF8], &[0xF9], &[0xFA], &[0xFB]];
const EQ: [&[u8]; 4] = [&[0x74], &[0x75], &[0x76], &[0x38, 0x29]];
const GT: [&[u8]; 4] = [&[0x64], &[0x65], &[0x66], &[0x38, 0x37]];
// per size 8, 16, 32
const MAXS: [&[u8]; 3] = [&[0x38, 0x3C], &[0xEE], &[0x38, 0x3D]];
const MAXU: [&[u8]; 3] = [&[0xDE], &[0x38, 0x3E], &[0x38, 0x3F]];
const MINS: [&[u8]; 3] = [&[0x38, 0x38], &[0xEA], &[0x38, 0x39]];
const MINU: [&[u8]; 3] = [&[0xDA], &[0x38, 0x3A], &[0x38, 0x3B]];
const PAND: &[u8] = &[0xDB];
const PANDN: &[u8] = &[0xDF];
const POR: &[u8] = &[0xEB];
const PXOR: &[u8] = &[0xEF];
/// punpckl and punpckh per size.
const LOW: [&[u8]; 4] = [&[0x60], &[0x61], &[0x62], &[0x6C]];
const HIGH: [&[u8]; 4] = [&[0x68], &[0x69], &[0x6A], &[0x6D]];
/// The group of shifts by an immediate, per size 16, 32, 64.
const SHIFT: [u8; 3] = [0x71, 0x72, 0x73];
// and their opcode extensions
const PSRL: u8 = 2;
const PSRA: u8 = 4;
const PSLL: u8 = 6;

/// A lane value in every lane of a u128.
fn repeat(v: u64, es: u32) -> u128 {
    (0..128 / es).fold(0, |a, k| a | (v as u128) << (k * es))
}

impl Block<'_> {
    /// `to = to op from`
    fn pp(&mut self, op: &[u8], to: u8, from: u8) {
        let mut b = [0x0F; 3];
        b[1..=op.len()].copy_from_slice(op);
        self.a.sse(0x66, false, &b[..=op.len()], to, from);
    }

    fn vload(&mut self, xmm: u8, r: u8) {
        self.a.sse_m(0xF3, &[0x0F, 0x6F], xmm, v(r));
    }

    /// The whole register, or its lower half with zeros above.
    fn vstore(&mut self, r: u8, xmm: u8, q: bool) {
        if !q {
            self.a.sse(0xF3, false, &[0x0F, 0x7E], xmm, xmm);
        }
        self.a.sse_m(0xF3, &[0x0F, 0x7F], xmm, v(r));
    }

    fn constant(&mut self, xmm: u8, value: u128) {
        self.a.imm(RAX, value as u64);
        self.a.movd_in(true, xmm, RAX);
        self.a.imm(RAX, (value >> 64) as u64);
        self.a.sse(0x66, true, &[0x0F, 0x3A, 0x22], xmm, RAX); // pinsrq
        self.a.put(&[1]);
    }

    fn not(&mut self, xmm: u8) {
        self.pp(EQ[2], K, K);
        self.pp(PXOR, xmm, K);
    }

    fn shift_lanes(&mut self, ext: u8, es: u32, xmm: u8, n: u32) {
        let op = SHIFT[es.trailing_zeros() as usize - 4];
        self.a.sse(0x66, false, &[0x0F, op], ext, xmm);
        self.a.put(&[n as u8]);
    }

    fn pshufb(&mut self, xmm: u8, mask: u8) {
        self.pp(&[0x38, 0x00], xmm, mask);
    }

    /// From N and M (two rows of lanes): the even lanes of both into N, the odd ones into T.
    fn deinterleave(&mut self, size: u32) {
        self.pp(&[0x6F], T, N); // movdqa
        match size {
            0 | 1 => {
                let es = 8 << size;
                self.pp(&[0x6F], U, M);
                self.shift_lanes(PSRL, 2 * es, T, es);
                self.shift_lanes(PSRL, 2 * es, U, es);
                self.constant(K, repeat(ones(es), 2 * es));
                self.pp(PAND, N, K);
                self.pp(PAND, M, K);
                let pack: &[u8] = if size == 0 { &[0x67] } else { &[0x38, 0x2B] };
                self.pp(pack, N, M);
                self.pp(pack, T, U);
            }
            2 => {
                for (to, lanes) in [(N, 0x88), (T, 0xDD)] {
                    self.a.sse(0, false, &[0x0F, 0xC6], to, M); // shufps
                    self.a.put(&[lanes]);
                }
            }
            _ => {
                self.pp(LOW[3], N, M);
                self.pp(HIGH[3], T, M);
            }
        }
    }

    /// The lower halves of N (lanes of 2 * es) and M one after the other in N, M zero: what
    /// the 64-bit forms of the pairwise instructions work on.
    fn short_rows(&mut self) {
        self.pp(LOW[3], N, M);
        self.pp(PXOR, M, M);
    }

    /// `bytes` of lane `k` of a V register into a general register.
    fn lane_load(&mut self, reg: u8, r: u8, k: u32, bytes: u32, signed: bool, wide: bool) {
        let (w, op): (bool, &[u8]) = match (bytes, signed) {
            (1, false) => (false, &[0x0F, 0xB6]),
            (2, false) => (false, &[0x0F, 0xB7]),
            (4, false) => (false, &[0x8B]),
            (1, true) => (wide, &[0x0F, 0xBE]),
            (2, true) => (wide, &[0x0F, 0xBF]),
            (4, true) if wide => (true, &[0x63]),
            (4, true) => (false, &[0x8B]),
            _ => (true, &[0x8B]),
        };
        self.a.mem(w, op, reg, R15, v(r) + (k * bytes) as i32);
    }

    /// And back from rax, rcx or rdx.
    fn lane_store(&mut self, r: u8, k: u32, bytes: u32, from: u8) {
        if bytes == 2 {
            self.a.put(&[0x66]);
        }
        let op: &[u8] = if bytes == 1 { &[0x88] } else { &[0x89] };
        self.a
            .mem(bytes == 8, op, from, R15, v(r) + (k * bytes) as i32);
    }

    /// rax, `es` bits of it, in every lane of N.
    fn broadcast(&mut self, size: u32) {
        self.a.movd_in(true, N, RAX);
        match size {
            0 => {
                self.pp(PXOR, M, M);
                self.pshufb(N, M);
            }
            1 => {
                self.a.sse(0xF2, false, &[0x0F, 0x70], N, N); // pshuflw
                self.a.put(&[0]);
                self.pp(LOW[3], N, N);
            }
            2 => {
                self.pp(&[0x70], N, N); // pshufd
                self.a.put(&[0]);
            }
            _ => self.pp(LOW[3], N, N),
        }
    }

    /// False: `exec` has to do it.
    pub(super) fn vector(&mut self, i: &Insn) -> bool {
        let w = i.imm as u32;
        let bit = |b: u32| (w >> b) & 1 != 0;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (scalar, q, u, size) = (bit(28), bit(30), bit(29), bits(22, 2));
        let (rd, rn, rm) = (bits(0, 5) as u8, bits(5, 5) as u8, bits(16, 5) as u8);
        if !self.jit.sse4 || bit(31) || scalar && !q || bits(25, 3) != 0b111 {
            return false;
        }
        // scalar forms: only those of one 64-bit lane
        let full = q && !scalar;
        if !bit(24) {
            if bit(21) {
                match (bits(10, 2), bits(17, 5)) {
                    (1 | 3, _) => self.three_same(w),
                    (2, 0b10000) => self.two_registers(w),
                    _ => false,
                }
            } else if bit(10) && !bit(15) && size == 0 {
                self.copy(i)
            } else if !scalar && !u && !bit(15) && bits(10, 2) == 2 {
                // UZP and ZIP
                let opc = bits(12, 3);
                if size == 3 && !q || !matches!(opc & 3, 1 | 3) {
                    return false;
                }
                let second = opc >> 2 != 0;
                self.vload(N, rn);
                self.vload(M, rm);
                if opc & 3 == 1 {
                    if !q {
                        self.short_rows();
                    }
                    self.deinterleave(size);
                    self.vstore(rd, if second { T } else { N }, q);
                } else if q {
                    let op = if second { HIGH } else { LOW };
                    self.pp(op[size as usize], N, M);
                    self.vstore(rd, N, true);
                } else {
                    self.pp(LOW[size as usize], N, M);
                    if second {
                        self.a.sse(0x66, false, &[0x0F, 0x73], 3, N); // psrldq
                        self.a.put(&[8]);
                    }
                    self.vstore(rd, N, false);
                }
                true
            } else if !scalar && u && !bit(15) && !bit(10) && size == 0 {
                // EXT
                let at = bits(11, 4);
                if !q && at >= 8 {
                    return false;
                }
                self.vload(N, rn);
                self.vload(M, rm);
                if q {
                    self.pp(&[0x3A, 0x0F], M, N); // palignr
                    self.a.put(&[at as u8]);
                    self.vstore(rd, M, true);
                } else {
                    self.pp(LOW[3], N, M);
                    self.a.sse(0x66, false, &[0x0F, 0x73], 3, N); // psrldq
                    self.a.put(&[at as u8]);
                    self.vstore(rd, N, false);
                }
                true
            } else if !scalar && !u && !bit(15) && bits(10, 2) == 0 && size == 0 {
                // TBL of one register: pshufb zeroes where bit 7 is set, as it is for
                // every index from 16 on after adding 0x70 with saturation
                if bits(12, 3) != 0 {
                    return false;
                }
                self.vload(N, rn);
                self.vload(M, rm);
                self.constant(T, repeat(0x70, 8));
                self.pp(&[0xDC], M, T); // paddusb
                self.pshufb(N, M);
                self.vstore(rd, N, q);
                true
            } else {
                false
            }
        } else if !bit(10) || bit(23) {
            false
        } else if bits(19, 4) == 0 {
            !scalar && self.immediate(i)
        } else {
            self.shift_immediate(w, full)
        }
    }

    fn three_same(&mut self, w: u32) -> bool {
        let bit = |b: u32| (w >> b) & 1 != 0;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (scalar, q, u, size) = (bit(28), bit(30), bit(29), bits(22, 2));
        let (rd, rn, rm) = (bits(0, 5) as u8, bits(5, 5) as u8, bits(16, 5) as u8);
        let opc = bits(11, 5);
        let s = size as usize;
        if opc == 3 {
            if scalar {
                return false;
            }
            self.vload(N, rn);
            self.vload(M, rm);
            let result = match (u, size) {
                (false, 0) => {
                    self.pp(PAND, N, M);
                    N
                }
                (false, 1) => {
                    self.pp(PANDN, M, N);
                    M
                }
                (false, 2) => {
                    self.pp(POR, N, M);
                    N
                }
                (false, _) => {
                    self.not(M);
                    self.pp(POR, N, M);
                    N
                }
                (true, 0) => {
                    self.pp(PXOR, N, M);
                    N
                }
                (true, 1) => {
                    // BSL: m ^ ((m ^ n) & d)
                    self.vload(T, rd);
                    self.pp(PXOR, N, M);
                    self.pp(PAND, N, T);
                    self.pp(PXOR, N, M);
                    N
                }
                (true, 2) => {
                    // BIT: d ^ ((d ^ n) & m)
                    self.vload(T, rd);
                    self.pp(PXOR, N, T);
                    self.pp(PAND, N, M);
                    self.pp(PXOR, N, T);
                    N
                }
                (true, _) => {
                    // BIF: d ^ ((d ^ n) & !m)
                    self.vload(T, rd);
                    self.pp(PXOR, N, T);
                    self.pp(PANDN, M, N);
                    self.pp(PXOR, M, T);
                    M
                }
            };
            self.vstore(rd, result, q);
            return true;
        }
        let pairs = matches!(opc, 0x14 | 0x15 | 0x17);
        let has = match opc {
            0x06 | 0x07 | 0x11 => true,
            0x10 => true,
            0x0c | 0x0d => size < 3 && !scalar,
            0x13 => !u && matches!(size, 1 | 2) && !scalar,
            0x14 | 0x15 => size < 3 && !scalar,
            0x17 => !u && !scalar && (size < 3 || q),
            _ => false,
        };
        if !has || scalar && size != 3 || !scalar && !q && size == 3 {
            return false;
        }
        self.vload(N, rn);
        self.vload(M, rm);
        let mut second = M;
        if pairs {
            if !q {
                self.short_rows();
            }
            self.deinterleave(size);
            second = T;
        }
        let result = match (opc, u) {
            (0x06, false) => {
                self.pp(GT[s], N, second);
                N
            }
            (0x07, false) => {
                self.pp(GT[s], M, N);
                self.not(M);
                M
            }
            (0x06 | 0x07, true) => {
                if size < 3 {
                    // a >= b is max(a, b) == a, a > b is not max(a, b) == b
                    self.pp(&[0x6F], T, N);
                    self.pp(MAXU[s], T, M);
                    let other = if opc == 0x07 { N } else { M };
                    self.pp(EQ[s], T, other);
                    if opc == 0x06 {
                        self.not(T);
                    }
                    T
                } else {
                    // unsigned order is signed order with the sign bits turned over
                    self.constant(T, repeat(1 << 63, 64));
                    self.pp(PXOR, N, T);
                    self.pp(PXOR, M, T);
                    if opc == 0x06 {
                        self.pp(GT[s], N, M);
                        N
                    } else {
                        self.pp(GT[s], M, N);
                        self.not(M);
                        M
                    }
                }
            }
            (0x0c | 0x14, _) => {
                self.pp(if u { MAXU[s] } else { MAXS[s] }, N, second);
                N
            }
            (0x0d | 0x15, _) => {
                self.pp(if u { MINU[s] } else { MINS[s] }, N, second);
                N
            }
            (0x10, false) | (0x17, false) => {
                self.pp(ADD_P[s], N, second);
                N
            }
            (0x10, true) => {
                self.pp(SUB_P[s], N, M);
                N
            }
            (0x11, false) => {
                // CMTST
                self.pp(PAND, N, M);
                self.pp(PXOR, M, M);
                self.pp(EQ[s], N, M);
                self.not(N);
                N
            }
            (0x11, true) => {
                self.pp(EQ[s], N, M);
                N
            }
            (0x13, false) => {
                let op: &[u8] = if size == 1 { &[0xD5] } else { &[0x38, 0x40] };
                self.pp(op, N, M);
                N
            }
            _ => unreachable!("not in `has`"),
        };
        self.vstore(rd, result, q && !scalar);
        true
    }

    /// NOT, REV, the comparisons with zero, NEG, ABS, XTN.
    fn two_registers(&mut self, w: u32) -> bool {
        let bit = |b: u32| (w >> b) & 1 != 0;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (scalar, q, u, size) = (bit(28), bit(30), bit(29), bits(22, 2));
        let (rd, rn) = (bits(0, 5) as u8, bits(5, 5) as u8);
        let opc = bits(12, 5);
        let es = 8u32 << size;
        let s = size as usize;
        match (opc, u) {
            (0x00 | 0x01, _) => {
                let container = match (opc, u) {
                    (0, false) => 64,
                    (0, true) => 32,
                    (1, false) => 16,
                    _ => return false,
                };
                if scalar || es >= container {
                    return false;
                }
                // byte k comes from the lane at the other end of its container
                let (bytes, group) = (es / 8, container / 8);
                let mask = (0..16).fold(0u128, |a, k| {
                    let from =
                        k - k % group + (group - bytes - (k % group - k % bytes)) + k % bytes;
                    a | (from as u128) << (8 * k)
                });
                self.vload(N, rn);
                self.constant(M, mask);
                self.pshufb(N, M);
                self.vstore(rd, N, q);
            }
            (0x05, true) if size == 0 && !scalar => {
                self.vload(N, rn);
                self.not(N);
                self.vstore(rd, N, q);
            }
            (0x08 | 0x09, _) | (0x0a, false) | (0x0b, _) => {
                if scalar && size != 3 || !scalar && !q && size == 3 {
                    return false;
                }
                self.vload(N, rn);
                self.pp(PXOR, M, M);
                let result = match (opc, u) {
                    (0x08, false) => {
                        self.pp(GT[s], N, M);
                        N
                    }
                    (0x08, true) => {
                        self.pp(GT[s], M, N);
                        self.not(M);
                        M
                    }
                    (0x09, false) => {
                        self.pp(EQ[s], N, M);
                        N
                    }
                    (0x09, true) => {
                        self.pp(GT[s], N, M);
                        self.not(N);
                        N
                    }
                    (0x0a, _) => {
                        self.pp(GT[s], M, N);
                        M
                    }
                    (_, true) => {
                        self.pp(SUB_P[s], M, N);
                        M
                    }
                    _ => {
                        if size == 3 {
                            return false; // no pabsq
                        }
                        self.pp(&[0x38, 0x1C + size as u8], N, N);
                        N
                    }
                };
                self.vstore(rd, result, q && !scalar);
            }
            (0x12, false) if !scalar && size < 3 => {
                self.vload(N, rn);
                self.narrow(es, rd, q);
            }
            _ => return false,
        }
        true
    }

    /// The low halves of N's lanes of 2 * es into the lower half of `rd`, or the upper one
    /// (`q`, keeping the lower).
    fn narrow(&mut self, es: u32, rd: u8, q: bool) {
        let bytes = es / 8;
        let mask = (0..16).fold(0u128, |a, k| {
            let from = if k < 8 {
                k / bytes * 2 * bytes + k % bytes
            } else {
                0x80
            };
            a | (from as u128) << (8 * k)
        });
        self.constant(M, mask);
        self.pshufb(N, M);
        if q {
            self.vload(T, rd);
            self.pp(LOW[3], T, N);
            self.vstore(rd, T, true);
        } else {
            self.vstore(rd, N, false);
        }
    }

    /// DUP, INS, UMOV, SMOV.
    fn copy(&mut self, i: &Insn) -> bool {
        let w = i.imm as u32;
        let bit = |b: u32| (w >> b) & 1 != 0;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (scalar, q, u) = (bit(28), bit(30), bit(29));
        let (rd, rn) = (bits(0, 5) as u8, bits(5, 5) as u8);
        let (imm5, imm4) = (bits(16, 5), bits(11, 4));
        let size = imm5.trailing_zeros();
        if size > 3 {
            return false;
        }
        let bytes = 1 << size;
        let index = imm5 >> (size + 1);
        if scalar {
            if u || imm4 != 0 {
                return false;
            }
            self.lane_load(RAX, rn, index, bytes, false, false);
            self.set_v(rd, RAX, RAX, 8);
        } else if u {
            if !q {
                return false;
            }
            self.lane_load(RAX, rn, imm4 >> size, bytes, false, false);
            self.lane_store(rd, index, bytes, RAX);
        } else {
            match imm4 {
                0 | 1 => {
                    if imm4 == 0 {
                        self.lane_load(RAX, rn, index, bytes, false, false);
                    } else {
                        self.a.load(true, RAX, x(i.rn));
                    }
                    self.broadcast(size);
                    self.vstore(rd, N, q);
                }
                3 => {
                    self.a.load(true, RAX, x(i.rn));
                    self.lane_store(rd, index, bytes, RAX);
                }
                // SMOV of 64 bits is reserved
                5 | 7 if imm4 == 7 || size < 3 => {
                    self.lane_load(RAX, rn, index, bytes, imm4 == 5, q);
                    self.a.store(true, x(i.rd), RAX);
                }
                _ => return false,
            }
        }
        true
    }

    /// MOVI, MVNI, ORR, BIC, FMOV with an immediate: `exec` itself tells what comes out of
    /// zeros and of ones, and each bit of the result depends on that bit alone.
    fn immediate(&mut self, i: &Insn) -> bool {
        let rd = (i.imm & 31) as u8;
        let mut out = [0u128; 2];
        for (from, out) in [0, !0].into_iter().zip(&mut out) {
            let mut r = Regs::default();
            r.v[rd as usize] = from;
            if !simd::exec(&mut r, i) {
                return false;
            }
            *out = r.v[rd as usize];
        }
        let [zeros, ones] = out;
        if zeros == ones {
            self.constant(N, zeros);
        } else {
            self.vload(N, rd);
            self.constant(M, ones);
            self.pp(PAND, N, M);
            self.constant(M, zeros);
            self.pp(POR, N, M);
        }
        self.vstore(rd, N, true);
        true
    }

    /// SHL, SSHR, USHR, SSRA, USRA, SHRN, SSHLL, USHLL.
    fn shift_immediate(&mut self, w: u32, full: bool) -> bool {
        let bit = |b: u32| (w >> b) & 1 != 0;
        let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
        let (scalar, q, u) = (bit(28), bit(30), bit(29));
        let (rd, rn) = (bits(0, 5) as u8, bits(5, 5) as u8);
        let (immh, immhb, opc) = (bits(19, 4), bits(16, 7), bits(11, 5));
        let es = 8u32 << (31 - immh.leading_zeros());
        let (right, left) = (2 * es - immhb, immhb.wrapping_sub(es));
        match opc {
            0x14 if !scalar && es < 64 => {
                // SSHLL, USHLL: widen, then shift
                self.vload(N, rn);
                if q {
                    self.a.sse(0x66, false, &[0x0F, 0x73], 3, N); // psrldq
                    self.a.put(&[8]);
                }
                let widen =
                    0x20 + if u { 0x10 } else { 0 } + [0, 3, 5][es.trailing_zeros() as usize - 3];
                self.pp(&[0x38, widen], N, N); // pmovsx, pmovzx
                self.shift_lanes(PSLL, 2 * es, N, left);
                self.vstore(rd, N, true);
                true
            }
            0x10 if !scalar && !u && es < 64 => {
                self.vload(N, rn);
                self.shift_lanes(PSRL, 2 * es, N, right);
                self.narrow(es, rd, q);
                true
            }
            0x00 | 0x02 | 0x0a => {
                if scalar && es != 64 || !scalar && !q && es == 64 {
                    return false;
                }
                let ext = match (opc, u) {
                    (0x0a, false) => PSLL,
                    (0x0a, true) => return false, // SLI
                    (_, false) => PSRA,
                    (_, true) => PSRL,
                };
                // no arithmetic shift of bytes or of 64 bits
                if ext == PSRA && (es == 8 || es == 64) {
                    return false;
                }
                let n = if ext == PSLL { left } else { right };
                self.vload(N, rn);
                if es == 8 {
                    // as words, then the bits of the neighbour out
                    self.shift_lanes(ext, 16, N, n);
                    let kept = if ext == PSLL {
                        0xff << n & 0xff
                    } else {
                        0xff >> n
                    };
                    self.constant(M, repeat(kept, 8));
                    self.pp(PAND, N, M);
                } else {
                    self.shift_lanes(ext, es, N, n);
                }
                if opc == 0x02 {
                    self.vload(M, rd);
                    self.pp(ADD_P[es.trailing_zeros() as usize - 3], N, M);
                }
                self.vstore(rd, N, full);
                true
            }
            _ => false,
        }
    }

    /// The access of `total` bytes at rax stays on its page: then it faults at its first
    /// byte or not at all, as `exec` going through it element by element.
    fn one_page(&mut self, total: i32) {
        self.a.mov(false, RCX, RAX);
        self.a.alu_imm(false, AND, RCX, 0xfff);
        self.a.alu_imm(false, CMP, RCX, 0x1000 - total);
        self.slow_if(7); // ja
    }

    /// The base register after a post-indexed structure access.
    fn advance(&mut self, rn: u8, rm: u8, total: i32) {
        self.a.load(true, RAX, x(rn));
        if rm == 31 {
            self.a.alu_imm(true, ADD, RAX, total);
        } else {
            self.a.load(true, RCX, x(rm));
            self.a.alu(true, ADD, RAX, RCX);
        }
        self.a.store(true, x(rn), RAX);
    }

    /// LD1 and ST1 of one to four registers, which is a copy of memory.
    pub(super) fn vector_multi(&mut self, i: &Insn, pc: u64) -> bool {
        let w = i.imm as u32;
        let bit = |b: u32| (w >> b) & 1 != 0;
        let (q, post, load) = (bit(30), bit(23), bit(22));
        let (t, rn, rm) = ((w & 31) as u8, (w >> 5 & 31) as u8, (w >> 16 & 31) as u8);
        let count = match w >> 12 & 15 {
            2 => 4,
            6 => 3,
            7 => 1,
            10 => 2,
            _ => return false,
        };
        let bytes = if q { 16 } else { 8 };
        let total = count * bytes;
        self.a.load(true, RAX, x(rn));
        self.one_page(total);
        for k in 0..count {
            let (xmm, r) = (k as u8, (t + k as u8) % 32);
            if load {
                let (prefix, op) = if q { (0xF3, 0x6F) } else { (0xF3, 0x7E) };
                self.a.put(&[prefix]);
                self.a.in_memory(false, &[0x0F, op], xmm, RAX, k * bytes);
                self.marked(pc);
            } else {
                self.vload(xmm, r);
                let (prefix, op) = if q { (0xF3, 0x7F) } else { (0x66, 0xD6) };
                self.a.put(&[prefix]);
                self.a.in_memory(false, &[0x0F, op], xmm, RAX, k * bytes);
                self.marked(pc);
            }
        }
        if load {
            for k in 0..count {
                self.vstore((t + k as u8) % 32, k as u8, true);
            }
        }
        if post {
            self.advance(rn, rm, total);
        }
        true
    }

    /// One lane of one register, or LD1R.
    pub(super) fn vector_single(&mut self, i: &Insn, pc: u64) -> bool {
        let w = i.imm as u32;
        let bit = |b: u32| (w >> b) & 1 != 0;
        let (q, post, load) = (bit(30), bit(23), bit(22));
        let (t, rn, rm) = ((w & 31) as u8, (w >> 5 & 31) as u8, (w >> 16 & 31) as u8);
        let (opcode, s, size) = (w >> 13 & 7, bit(12) as u32, w >> 10 & 3);
        if (opcode & 1) << 1 | bit(21) as u32 != 0 || !self.jit.sse4 {
            return false;
        }
        let q1 = q as u32;
        let (scale, index, replicate) = match opcode >> 1 {
            0 => (0, q1 << 3 | s << 2 | size, false),
            1 if size & 1 == 0 => (1, q1 << 2 | s << 1 | size >> 1, false),
            2 if size == 0 => (2, q1 << 1 | s, false),
            2 if size == 1 && s == 0 => (3, q1, false),
            3 if load && s == 0 => (size, 0, true),
            _ => return false,
        };
        let bytes = 1u32 << scale;
        self.a.load(true, RAX, x(rn));
        if replicate {
            self.read(pc, RAX, 0, bytes as u8, false, true);
            self.broadcast(scale);
            self.vstore(t, N, q);
        } else if load {
            self.read(pc, RDX, 0, bytes as u8, false, true);
            self.lane_store(t, index, bytes, RDX);
        } else {
            self.lane_load(RDX, t, index, bytes, false, false);
            self.write(pc, RDX, 0, bytes as u8);
        }
        if post {
            self.advance(rn, rm, bytes as i32);
        }
        true
    }
}
