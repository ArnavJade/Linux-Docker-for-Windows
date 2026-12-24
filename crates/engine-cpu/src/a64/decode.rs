//! A64 instruction word to `Insn`. Nothing here depends on the address, and FP and AdvSIMD
//! keep the word: their executors take the fields apart themselves.

/// Register slots beyond x0..x30.
pub const SP: u8 = 31;
/// Reads as zero.
pub const ZR: u8 = 32;
/// Where writes to the zero register go.
pub const SINK: u8 = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Undef,
    Nop,
    Svc,
    Brk,
    Clrex,
    Fence,
    EndBlock,
    Mrs,
    Msr,
    DcZva,
    IcIvau,
    B,
    Bl,
    Bcond,
    Cbz,
    Cbnz,
    Tbz,
    Tbnz,
    Br,
    Blr,
    MovImm,
    MovK,
    Adr,
    Adrp,
    AddImm,
    SubImm,
    AddsImm,
    SubsImm,
    AndImm,
    OrrImm,
    EorImm,
    AndsImm,
    Sbfm,
    Ubfm,
    Bfm,
    Extr,
    AddReg,
    SubReg,
    AddsReg,
    SubsReg,
    AddExt,
    SubExt,
    AddsExt,
    SubsExt,
    MovReg,
    AndReg,
    OrrReg,
    EorReg,
    AndsReg,
    Adc,
    Adcs,
    Sbc,
    Sbcs,
    Madd,
    Msub,
    Smaddl,
    Smsubl,
    Umaddl,
    Umsubl,
    Smulh,
    Umulh,
    Udiv,
    Sdiv,
    Lslv,
    Lsrv,
    Asrv,
    Rorv,
    Crc32,
    Crc32c,
    Rbit,
    Rev16,
    Rev32,
    Rev64,
    Clz,
    Cls,
    Ccmp,
    Csel,
    Csinc,
    Csinv,
    Csneg,
    Load,
    Store,
    Ldp,
    Stp,
    LdpV,
    StpV,
    LoadV,
    StoreV,
    LoadLit,
    LoadLitV,
    Ldxr,
    Stxr,
    Ldxp,
    Stxp,
    Ldar,
    Stlr,
    Cas,
    Casp,
    Atomic,
    SimdMulti,
    SimdSingle,
    Fp,
    Simd,
    // the frequent forms of the above, without their run-time choices
    LdrX,
    LdrW,
    LdrB,
    StrX,
    StrW,
    StrB,
    LdpX,
    StpX,
    // SUBS and the B.cond behind it, as one: made by `fuse`
    SubsImmB,
    SubsRegB,
}

#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub op: Op,
    pub rd: u8,
    pub rn: u8,
    pub rm: u8,
    pub ra: u8,
    /// Per op: shift type, extend option, condition, access mode.
    pub x: u8,
    /// Per op: access size in bytes, second amount.
    pub size: u8,
    pub sf: bool,
    pub imm: u64,
}

/// `x` of loads and stores: how the address is made.
pub mod mode {
    pub const OFFSET: u8 = 0;
    pub const PRE: u8 = 1;
    pub const POST: u8 = 2;
    pub const REG: u8 = 3;
    pub const MASK: u8 = 3;
    /// Sign-extend the loaded value (to 64 bits, or to 32 with `sf` false).
    pub const SIGNED: u8 = 4;
    /// Bits 3..5: extend option of a register offset.
    pub const EXT: u8 = 3;
}

fn sext(v: u64, bits: u32) -> u64 {
    ((v << (64 - bits)) as i64 >> (64 - bits)) as u64
}

pub(super) fn ones(n: u32) -> u64 {
    if n >= 64 { !0 } else { (1 << n) - 1 }
}

/// `b` is a B.cond right after `a`: the two as one instruction, if `a` is a SUBS or CMP.
/// Condition in `size`, the branch offset (from `b`) in the upper half of `imm`.
pub fn fuse(a: &Insn, b: &Insn) -> Option<Insn> {
    let op = match a.op {
        Op::SubsImm => Op::SubsImmB,
        Op::SubsReg => Op::SubsRegB,
        _ => return None,
    };
    (b.op == Op::Bcond).then_some(Insn {
        op,
        size: b.x,
        imm: a.imm & 0xffff_ffff | b.imm << 32,
        ..*a
    })
}

/// DecodeBitMasks of the logical immediates.
fn bit_mask(n: u32, imms: u32, immr: u32, sf: bool) -> Option<u64> {
    let len = 31u32.checked_sub((n << 6 | (!imms & 0x3f)).leading_zeros())?;
    if len < 1 || (!sf && n != 0) {
        return None;
    }
    let esize = 1u32 << len;
    let (s, r) = (imms & (esize - 1), immr & (esize - 1));
    if s == esize - 1 {
        return None;
    }
    let mut e = ones(s + 1);
    if r != 0 {
        e = (e >> r | e << (esize - r)) & ones(esize);
    }
    let mut w = esize;
    while w < 64 {
        e |= e << w;
        w *= 2;
    }
    Some(if sf { e } else { e & 0xffff_ffff })
}

pub fn decode(w: u32) -> Insn {
    let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
    let bit = |b: u32| (w >> b) & 1 != 0;
    let (d, n, m, a) = (
        bits(0, 5) as u8,
        bits(5, 5) as u8,
        bits(16, 5) as u8,
        bits(10, 5) as u8,
    );
    let z = |r: u8| if r == 31 { ZR } else { r };
    let zd = |r: u8| if r == 31 { SINK } else { r };
    let sf = bit(31);
    let mut i = Insn {
        op: Op::Undef,
        rd: zd(d),
        rn: z(n),
        rm: z(m),
        ra: z(a),
        x: 0,
        size: 0,
        sf,
        imm: w as u64,
    };
    match bits(25, 4) {
        // data processing, immediate
        0b1000 | 0b1001 => match bits(23, 3) {
            0 | 1 => {
                let v = sext((bits(5, 19) << 2 | bits(29, 2)) as u64, 21);
                (i.op, i.imm) = if sf {
                    (Op::Adrp, v << 12)
                } else {
                    (Op::Adr, v)
                };
            }
            2 => {
                let s = bit(29);
                i.op = match (bit(30), s) {
                    (false, false) => Op::AddImm,
                    (false, true) => Op::AddsImm,
                    (true, false) => Op::SubImm,
                    (true, true) => Op::SubsImm,
                };
                i.imm = (bits(10, 12) as u64) << if bit(22) { 12 } else { 0 };
                (i.rn, i.rd) = (n, if s { zd(d) } else { d });
            }
            4 => {
                let opc = bits(29, 2);
                if let Some(v) = bit_mask(bits(22, 1), bits(10, 6), bits(16, 6), sf) {
                    i.op = [Op::AndImm, Op::OrrImm, Op::EorImm, Op::AndsImm][opc as usize];
                    i.imm = v;
                    i.rd = if opc == 3 { zd(d) } else { d };
                }
            }
            5 => {
                let hw = bits(21, 2);
                if !sf && hw > 1 {
                    return i;
                }
                let v = (bits(5, 16) as u64) << (hw * 16);
                let mask = if sf { !0 } else { 0xffff_ffff };
                match bits(29, 2) {
                    0 => (i.op, i.imm) = (Op::MovImm, !v & mask),
                    2 => (i.op, i.imm) = (Op::MovImm, v),
                    3 => (i.op, i.imm, i.x) = (Op::MovK, v, (hw * 16) as u8),
                    _ => {}
                }
            }
            6 => {
                let (immr, imms) = (bits(16, 6) as u8, bits(10, 6) as u8);
                let size = if sf { 64 } else { 32 };
                if bits(22, 1) != sf as u32 || immr >= size || imms >= size {
                    return i;
                }
                i.op = match bits(29, 2) {
                    0 => Op::Sbfm,
                    1 => Op::Bfm,
                    2 => Op::Ubfm,
                    _ => return i,
                };
                // x = lowest source bit, size = width, ra = lowest destination bit
                (i.x, i.size, i.ra) = if imms >= immr {
                    (immr, imms - immr + 1, 0)
                } else {
                    (0, imms + 1, size - immr)
                };
            }
            7 if bits(29, 2) == 0 && !bit(21) && bits(22, 1) == sf as u32 && (sf || !bit(15)) => {
                (i.op, i.x) = (Op::Extr, bits(10, 6) as u8);
            }
            _ => {}
        },
        // branches, exceptions, system
        0b1010 | 0b1011 => {
            if w & 0xff00_0010 == 0x5400_0000 {
                (i.op, i.x) = (Op::Bcond, bits(0, 4) as u8);
                i.imm = sext(bits(5, 19) as u64, 19) << 2;
            } else if w & 0x7c00_0000 == 0x1400_0000 {
                i.op = if sf { Op::Bl } else { Op::B };
                i.imm = sext(bits(0, 26) as u64, 26) << 2;
            } else if w & 0x7e00_0000 == 0x3400_0000 {
                i.op = if bit(24) { Op::Cbnz } else { Op::Cbz };
                i.rn = z(d);
                i.imm = sext(bits(5, 19) as u64, 19) << 2;
            } else if w & 0x7e00_0000 == 0x3600_0000 {
                i.op = if bit(24) { Op::Tbnz } else { Op::Tbz };
                i.rn = z(d);
                i.x = (bits(31, 1) << 5 | bits(19, 5)) as u8;
                i.imm = sext(bits(5, 14) as u64, 14) << 2;
            } else if w & 0xfe1f_fc1f == 0xd61f_0000 {
                i.op = match bits(21, 4) {
                    0 | 2 => Op::Br, // BR, RET
                    1 => Op::Blr,
                    _ => Op::Undef,
                };
            } else if w & 0xffe0_001f == 0xd400_0001 {
                i.op = Op::Svc;
            } else if w & 0xffe0_001f == 0xd420_0000 {
                i.op = Op::Brk;
            } else if w & 0xffff_f01f == 0xd503_201f {
                i.op = Op::Nop; // hints: NOP, YIELD, PAC and BTI without those features
            } else if w & 0xffff_f01f == 0xd503_301f {
                i.op = match bits(5, 3) {
                    2 => Op::Clrex,
                    // DSB, DMB: only the full and the load-store ones order store->load
                    4 | 5 if bits(8, 2) == 3 => Op::Fence,
                    4 | 5 => Op::Nop,
                    6 => Op::EndBlock, // ISB
                    _ => Op::Undef,
                };
            } else if w & 0xfff0_0000 == 0xd530_0000 || w & 0xfff0_0000 == 0xd510_0000 {
                i.op = if bit(21) { Op::Mrs } else { Op::Msr };
                (i.rd, i.rn) = (zd(d), z(d));
                i.imm = bits(5, 16) as u64;
            } else if w & 0xfff8_0000 == 0xd508_0000 {
                // SYS: cache maintenance by address
                i.rn = z(d);
                i.op = match w & !0x1f {
                    0xd50b_7420 => Op::DcZva,
                    0xd50b_7520 => Op::IcIvau,
                    // DC CVAC, CVAU, CVAP, CIVAC
                    0xd50b_7a20 | 0xd50b_7b20 | 0xd50b_7c20 | 0xd50b_7e20 => Op::Nop,
                    _ => Op::Undef,
                };
            }
        }
        // loads and stores
        0b0100 | 0b0110 | 0b1100 | 0b1110 => decode_ldst(w, &mut i),
        // data processing, register
        0b0101 | 0b1101 => decode_reg(w, &mut i),
        // scalar FP and AdvSIMD
        0b0111 | 0b1111 => {
            // M=0, x, S=0, 1111x: scalar floating point
            let fp = bit(28) && !bit(29) && (!bit(30));
            i.op = if fp { Op::Fp } else { Op::Simd };
            // the general registers some of them use
            i.rn = z(n);
            i.rd = zd(d);
        }
        _ => {}
    }
    i
}

fn decode_reg(w: u32, i: &mut Insn) {
    let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
    let bit = |b: u32| (w >> b) & 1 != 0;
    let (d, n) = (bits(0, 5) as u8, bits(5, 5) as u8);
    let sf = i.sf;
    let (op, s) = (bit(30), bit(29));
    if !bit(28) {
        let shift = bits(22, 2) as u8;
        let amount = bits(10, 6) as u64;
        i.imm = amount;
        if !bit(24) {
            // logical, shifted register
            if !sf && amount > 31 {
                return;
            }
            let opc = bits(29, 2);
            i.op = [Op::AndReg, Op::OrrReg, Op::EorReg, Op::AndsReg][opc as usize];
            i.x = shift | (bit(21) as u8) << 2;
            if opc == 1 && i.rn == ZR && amount == 0 && i.x == 0 {
                i.op = Op::MovReg;
            }
        } else if !bit(21) {
            if shift == 3 || !sf && amount > 31 {
                return;
            }
            i.op = match (op, s) {
                (false, false) => Op::AddReg,
                (false, true) => Op::AddsReg,
                (true, false) => Op::SubReg,
                (true, true) => Op::SubsReg,
            };
            i.x = shift;
        } else {
            if shift != 0 || bits(10, 3) > 4 {
                return;
            }
            i.op = match (op, s) {
                (false, false) => Op::AddExt,
                (false, true) => Op::AddsExt,
                (true, false) => Op::SubExt,
                (true, true) => Op::SubsExt,
            };
            i.x = bits(13, 3) as u8;
            i.imm = bits(10, 3) as u64;
            i.rn = n;
            if !s {
                i.rd = d;
            }
        }
        return;
    }
    if bit(24) {
        // three sources
        let o0 = bit(15);
        if bits(29, 2) != 0 {
            return;
        }
        i.op = match (bits(21, 3), o0) {
            (0, false) => Op::Madd,
            (0, true) => Op::Msub,
            (1, false) if sf => Op::Smaddl,
            (1, true) if sf => Op::Smsubl,
            (2, false) if sf => Op::Smulh,
            (5, false) if sf => Op::Umaddl,
            (5, true) if sf => Op::Umsubl,
            (6, false) if sf => Op::Umulh,
            _ => Op::Undef,
        };
        return;
    }
    match bits(21, 3) {
        0 if bits(10, 6) == 0 => {
            i.op = match (op, s) {
                (false, false) => Op::Adc,
                (false, true) => Op::Adcs,
                (true, false) => Op::Sbc,
                (true, true) => Op::Sbcs,
            };
        }
        2 if s && !bit(10) && !bit(4) => {
            i.op = Op::Ccmp;
            i.x = bits(12, 4) as u8; // condition
            i.size = bits(0, 4) as u8; // flags if it does not hold
            // ra: 0 = CCMN, 1 = CCMP; rd: 1 = immediate
            i.ra = op as u8;
            i.rd = bit(11) as u8;
            i.imm = bits(16, 5) as u64;
        }
        4 if !s && !bit(11) => {
            i.op = match (op, bit(10)) {
                (false, false) => Op::Csel,
                (false, true) => Op::Csinc,
                (true, false) => Op::Csinv,
                (true, true) => Op::Csneg,
            };
            i.x = bits(12, 4) as u8;
        }
        6 if !s => {
            let opc = bits(10, 6);
            if !op {
                i.op = match opc {
                    2 => Op::Udiv,
                    3 => Op::Sdiv,
                    8 => Op::Lslv,
                    9 => Op::Lsrv,
                    10 => Op::Asrv,
                    11 => Op::Rorv,
                    16..=23 if (opc & 3 == 3) == sf => {
                        i.size = 1 << (opc & 3);
                        if opc < 20 { Op::Crc32 } else { Op::Crc32c }
                    }
                    _ => Op::Undef,
                };
            } else if bits(16, 5) == 0 {
                i.op = match (opc, sf) {
                    (0, _) => Op::Rbit,
                    (1, _) => Op::Rev16,
                    (2, false) => Op::Rev32,
                    (2, true) => Op::Rev32,
                    (3, true) => Op::Rev64,
                    (4, _) => Op::Clz,
                    (5, _) => Op::Cls,
                    _ => Op::Undef,
                };
            }
        }
        _ => {}
    }
}

fn decode_ldst(w: u32, i: &mut Insn) {
    let bits = |lo: u32, n: u32| (w >> lo) & ((1u32 << n) - 1);
    let bit = |b: u32| (w >> b) & 1 != 0;
    let (d, n, m) = (bits(0, 5) as u8, bits(5, 5) as u8, bits(16, 5) as u8);
    let z = |r: u8| if r == 31 { ZR } else { r };
    let zd = |r: u8| if r == 31 { SINK } else { r };
    let v = bit(26);
    i.rn = n; // the base may be SP
    // AdvSIMD structures
    if w & 0xbe00_0000 == 0x0c00_0000 {
        i.rm = m;
        let (single, post) = (bit(24), bit(23));
        // without write-back Rm must be 0; bit 21 is a register count only in the single form
        if !post && bits(16, 5) != 0 || !single && bit(21) {
            return;
        }
        i.op = if single {
            Op::SimdSingle
        } else {
            Op::SimdMulti
        };
        return;
    }
    match bits(27, 3) {
        0b001 if !v => {
            // exclusives, acquire/release, compare and swap
            if bit(24) || bit(25) {
                return;
            }
            let size = bits(30, 2);
            let (o2, l, o1, o0) = (bit(23), bit(22), bit(21), bit(15));
            i.size = 1 << size;
            i.rm = zd(m); // status register, or compare value
            i.ra = bits(10, 5) as u8;
            i.rd = d; // may be data or destination: by op
            match (o2, o1) {
                (false, false) => {
                    i.op = if l { Op::Ldxr } else { Op::Stxr };
                    i.rd = if l { zd(d) } else { z(d) };
                    i.x = o0 as u8;
                }
                (false, true) if size >= 2 => {
                    i.op = if l { Op::Ldxp } else { Op::Stxp };
                    i.size = 1 << size;
                    i.rd = if l { zd(d) } else { z(d) };
                    i.ra = if l { zd(i.ra) } else { z(i.ra) };
                    i.x = o0 as u8;
                }
                (false, true) => {
                    if i.ra != 31 || m & 1 != 0 || d & 1 != 0 {
                        return;
                    }
                    i.op = Op::Casp;
                    i.size = 4 << (size & 1);
                    (i.rm, i.rd) = (m, d);
                }
                (true, false) => {
                    i.op = if l { Op::Ldar } else { Op::Stlr };
                    i.rd = if l { zd(d) } else { z(d) };
                }
                (true, true) => {
                    if i.ra != 31 {
                        return;
                    }
                    i.op = Op::Cas;
                    i.rm = zd(m);
                    i.ra = z(m);
                    i.rd = z(d);
                }
            }
        }
        0b011 if bits(24, 2) == 0 => {
            // literal
            let opc = bits(30, 2);
            i.imm = sext(bits(5, 19) as u64, 19) << 2;
            if v {
                if opc == 3 {
                    return;
                }
                (i.op, i.size, i.rd) = (Op::LoadLitV, 4 << opc, d);
            } else {
                i.rd = zd(d);
                (i.op, i.size, i.x, i.sf) = match opc {
                    0 => (Op::LoadLit, 4, 0, false),
                    1 => (Op::LoadLit, 8, 0, true),
                    2 => (Op::LoadLit, 4, mode::SIGNED, true),
                    _ => (Op::Nop, 0, 0, false), // PRFM
                };
            }
        }
        0b101 => {
            // pairs
            let opc = bits(30, 2);
            let kind = bits(23, 2);
            let load = bit(22);
            if opc == 3 {
                return;
            }
            i.x = match kind {
                1 => mode::POST,
                3 => mode::PRE,
                _ => mode::OFFSET,
            };
            i.ra = bits(10, 5) as u8;
            let scale = if v { 2 + opc } else { 2 + (opc >> 1) };
            i.size = 1 << scale;
            i.imm = sext(bits(15, 7) as u64, 7) << scale;
            if v {
                i.op = if load { Op::LdpV } else { Op::StpV };
                i.rd = d;
            } else {
                if opc == 1 {
                    if !load || kind == 0 {
                        return; // STGP
                    }
                    i.x |= mode::SIGNED; // LDPSW
                }
                i.sf = opc != 0;
                i.op = if load { Op::Ldp } else { Op::Stp };
                i.rd = if load { zd(d) } else { z(d) };
                i.ra = if load { zd(i.ra) } else { z(i.ra) };
                if i.x == mode::OFFSET && i.size == 8 {
                    i.op = if load { Op::LdpX } else { Op::StpX };
                }
            }
        }
        0b111 => {
            let size = bits(30, 2);
            let opc = bits(22, 2);
            let unsigned_off = bit(24);
            if bit(25) {
                return;
            }
            if !unsigned_off && bit(21) && bits(10, 2) == 0 {
                // LSE atomics; LDAPR shares the space
                if v {
                    return;
                }
                i.size = 1 << size;
                i.rm = z(m);
                i.rd = zd(d);
                let (o3, op) = (bit(15), bits(12, 3) as u8);
                match (o3, op) {
                    (false, _) => (i.op, i.x) = (Op::Atomic, op),
                    (true, 0) => (i.op, i.x) = (Op::Atomic, 8), // SWP
                    (true, 4) if m == 31 && bits(22, 2) == 2 => i.op = Op::Ldar, // LDAPR
                    _ => {}
                }
                return;
            }
            // size and direction
            let (load, scale, signed, sf) = if v {
                let scale = (opc >> 1) << 2 | size;
                if scale > 4 {
                    return;
                }
                (opc & 1 != 0, scale, false, false)
            } else {
                match opc {
                    0 => (false, size, false, false),
                    1 => (true, size, false, size == 3),
                    2 if size == 3 => {
                        i.op = Op::Nop; // PRFM
                        return;
                    }
                    2 => (true, size, true, true),
                    _ if size < 2 => (true, size, true, false),
                    _ => return,
                }
            };
            i.size = 1 << scale;
            i.sf = sf;
            i.op = match (v, load) {
                (false, true) => Op::Load,
                (false, false) => Op::Store,
                (true, true) => Op::LoadV,
                (true, false) => Op::StoreV,
            };
            i.rd = if v {
                d
            } else if load {
                zd(d)
            } else {
                z(d)
            };
            if unsigned_off {
                i.x = mode::OFFSET;
                i.imm = (bits(10, 12) as u64) << scale;
            } else if !bit(21) {
                i.x = match bits(10, 2) {
                    1 => mode::POST,
                    3 => mode::PRE,
                    _ => mode::OFFSET, // unscaled, unprivileged
                };
                i.imm = sext(bits(12, 9) as u64, 9);
            } else if bits(10, 2) == 2 {
                let option = bits(13, 3) as u8;
                if option & 2 == 0 {
                    i.op = Op::Undef;
                    return;
                }
                i.x = mode::REG | option << mode::EXT;
                i.rm = z(m);
                i.imm = if bit(12) { scale as u64 } else { 0 };
            } else {
                i.op = Op::Undef; // PAC loads
                return;
            }
            if signed {
                i.x |= mode::SIGNED;
            }
            if i.x == mode::OFFSET {
                i.op = match (i.op, i.size) {
                    (Op::Load, 8) => Op::LdrX,
                    (Op::Load, 4) => Op::LdrW,
                    (Op::Load, 1) => Op::LdrB,
                    (Op::Store, 8) => Op::StrX,
                    (Op::Store, 4) => Op::StrW,
                    (Op::Store, 1) => Op::StrB,
                    (op, _) => op,
                };
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_immediates() {
        // and x0, x1, #0xff / #0x5555555555555555 / w: #0x80000001
        for (word, v) in [
            (0x9240_1c20u32, 0xffu64),
            (0x9200_f020, 0x5555_5555_5555_5555),
            (0x1201_0420, 0x8000_0001),
        ] {
            let i = decode(word);
            assert_eq!((i.op, i.imm), (Op::AndImm, v), "{word:#x}");
        }
    }
}
