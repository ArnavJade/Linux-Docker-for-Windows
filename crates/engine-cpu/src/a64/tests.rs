//! One table per instruction group: an instruction word (from the assembler), the inputs
//! and what the Arm ARM says comes out.
use super::decode::{self, Insn, Op, ZR, decode, mode};
use super::{Cache, Regs, State, exec, fp, jit};
use crate::backend::CpuStopReason;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::Memory::*;

fn step(r: &mut Regs, word: u32) {
    let i = decode(word);
    if let Err(f) = exec::exec(r, &i, 0x1000) {
        panic!("{word:#010x}: fault {:#x} at {:#x}", f.code, f.addr);
    }
}

const ANY: u32 = 16;

#[test]
#[rustfmt::skip]
fn integer() {
    const MAX: u64 = u64::MAX;
    const TOP: u64 = 1 << 63;
    const X0: u64 = 0x1111_2222_3333_4444;
    // (word, x1, x2, x3 (also sp), nzcv before, x0 after, nzcv after)
    let t: &[(u32, u64, u64, u64, u32, u64, u32)] = &[
        (0xab020020, MAX, 1, 0, 0, 0, 6),                   // adds
        (0xab020020, TOP - 1, 1, 0, 0, TOP, 9),
        (0x2b020020, 0xffff_ffff, 1, 0, 0, 0, 6),           // adds w
        (0x2b020020, 0x8000_0000, 0x8000_0000, 0, 0, 0, 7),
        (0xeb020020, 5, 5, 0, 0, 0, 6),                     // subs
        (0xeb020020, 0, 1, 0, 0, MAX, 8),
        (0x9a020020, 1, 2, 0, 2, 4, ANY),                   // adc
        (0xfa020020, 5, 3, 0, 0, 1, 2),                     // sbcs
        (0x910043e0, 0, 0, 0x1000, 0, 0x1010, ANY),         // add x0, sp, #16
        (0x8b228820, 100, 0xff, 0, 0, 96, ANY),             // add, sxtb #2
        (0xcb820c20, 0, -16i64 as u64, 0, 0, 2, ANY),       // sub, asr #3
        (0x92089c20, 0x1234567890abcdef, 0, 0, 0, 0x120056009000cd00, ANY), // and imm
        (0x32010420, 0xffff_ffff_0000_0010, 0, 0, 0, 0x8000_0011, ANY),     // orr w imm
        (0xcae22020, 0, 0xff, 0, 0, 0x00ff_ffff_ffff_ffff, ANY),            // eon, ror #8
        (0x8a221020, 0xff, 3, 0, 0, 0xcf, ANY),             // bic, lsl #4
        (0xd2a24680, 0, 0, 0, 0, 0x1234_0000, ANY),         // movz
        (0x12800000, 0, 0, 0, 0, 0xffff_ffff, ANY),         // movn w
        (0xf2d7dde0, 0, 0, 0, 0, 0x1111_beef_3333_4444, ANY), // movk
        (0xd3485c20, 0x12345678, 0, 0, 0, 0x3456, ANY),     // ubfx
        (0x93483c20, 0x8000, 0, 0, 0, -128i64 as u64, ANY), // sbfx
        (0xb37c1c20, 0xab, 0, 0, 0, 0x1111_2222_3333_4ab4, ANY), // bfi
        (0x531c6c20, 0xf000_0001, 0, 0, 0, 0x10, ANY),      // lsl w
        (0x937cfc20, TOP, 0, 0, 0, -8i64 as u64, ANY),      // asr #60
        (0x93c22020, 0x11, 0xaabbccdd_eeff0011, 0, 0, 0x11aabbcc_ddeeff00, ANY), // extr
        (0x9ac22020, 1, 65, 0, 0, 2, ANY),                  // lslv
        (0x1ac22c20, 1, 1, 0, 0, 0x8000_0000, ANY),         // rorv w
        (0x9ac20820, 7, 0, 0, 0, 0, ANY),                   // udiv by zero
        (0x9ac20820, 100, 7, 0, 0, 14, ANY),
        (0x9ac20c20, -7i64 as u64, 2, 0, 0, -3i64 as u64, ANY), // sdiv
        (0x9ac20c20, TOP, MAX, 0, 0, TOP, ANY),
        (0x1ac20c20, 0x8000_0000, 0xffff_ffff, 0, 0, 0x8000_0000, ANY),
        (0x9b020c20, 3, 4, 5, 0, 17, ANY),                  // madd
        (0x1b028c20, 3, 4, 5, 0, 0xffff_fff9, ANY),         // msub w
        (0x9b220c20, 0xffff_fffe, 3, 10, 0, 4, ANY),        // smaddl
        (0x9ba27c20, 0xffff_ffff, 2, 0, 0, 0x1_ffff_fffe, ANY), // umull
        (0x9b427c20, MAX, 2, 0, 0, MAX, ANY),               // smulh
        (0x9bc27c20, MAX, 2, 0, 0, 1, ANY),                 // umulh
        (0x5ac00020, 1, 0, 0, 0, 0x8000_0000, ANY),         // rbit w
        (0xdac00c20, 0x0102030405060708, 0, 0, 0, 0x0807060504030201, ANY), // rev
        (0xdac00420, 0x0102030405060708, 0, 0, 0, 0x0201040306050807, ANY), // rev16
        (0xdac00820, 0x0102030405060708, 0, 0, 0, 0x0403020108070605, ANY), // rev32
        (0xdac01020, 1, 0, 0, 0, 63, ANY),                  // clz
        (0xdac01020, 0, 0, 0, 0, 64, ANY),
        (0x5ac01420, 0xffff_0000, 0, 0, 0, 15, ANY),        // cls w
        // CRC-32 and CRC-32C without the inversions of the usual checksum
        (0x1ac24020, 0xffff_ffff, 0x61, 0, 0, 0x1748_41bc, ANY), // crc32b "a"
        (0x9ac24c20, 0xffff_ffff, 0x3837363534333231, 0, 0, 0x651f_2550, ANY), // crc32x
        (0x1ac25820, 0xffff_ffff, 0x34333231, 0, 0, 0x09c5_0b11, ANY), // crc32cw "1234"
        (0x9a820020, 1, 2, 0, 4, 1, ANY),                   // csel eq
        (0x9a820020, 1, 2, 0, 0, 2, ANY),
        (0x9a821420, 1, 2, 0, 4, 3, ANY),                   // csinc ne
        (0xda82b020, 1, 2, 0, 8, 1, ANY),                   // csinv lt
        (0xda82b020, 1, 2, 0, 0, !2, ANY),
        (0xda82a420, 1, 2, 0, 8, -2i64 as u64, ANY),        // csneg ge
        (0xfa420024, 5, 3, 0, 0, X0, 4),                    // ccmp, condition false
        (0xfa420024, 5, 3, 0, 4, X0, 2),                    // ccmp, true
        (0x3a431822, 0xffff_fffd, 0, 0, 0, X0, 6),          // ccmn w
        (0x3a431822, 0, 0, 0, 4, X0, 2),
    ];
    for &(word, x1, x2, x3, nzcv, x0, after) in t {
        let mut r = Regs::default();
        r.x[..4].copy_from_slice(&[X0, x1, x2, x3]);
        r.set_sp(x3);
        r.nzcv = nzcv;
        step(&mut r, word);
        assert_eq!(r.x[0], x0, "{word:#010x} x1={x1:#x} x2={x2:#x}");
        if after != ANY {
            assert_eq!(r.nzcv, after, "{word:#010x} x1={x1:#x} flags");
        }
    }
}

#[test]
fn load_store() {
    let mut mem = [0u64; 8];
    let base = mem.as_mut_ptr() as u64 + 16;
    let fill = |mem: &mut [u64; 8]| {
        *mem = [
            1,
            2,
            0x8877_6655_4433_2211,
            0x1122_3344_8000_0000,
            5,
            6,
            7,
            8,
        ]
    };
    let mut go = |word: u32, x2: u64| {
        fill(&mut mem);
        let mut r = Regs::default();
        r.x[1] = base;
        r.x[2] = x2;
        step(&mut r, word);
        (r.x[0], r.x[1].wrapping_sub(base) as i64, r.x[2], mem)
    };
    let q = 0x8877_6655_4433_2211u64;
    assert_eq!(go(0xf9400020, 0).0, q); // ldr x
    assert_eq!(go(0xb9400420, 0).0, 0x8877_6655); // ldr w, #4
    assert_eq!(go(0x39800420, 0).0, 0x22); // ldrsb
    assert_eq!(go(0x79c00420, 0).0, 0x4433); // ldrsh w
    assert_eq!(go(0xb8804420, 0).1, 4); // ldrsw, post-index
    assert_eq!(go(0xf8408c20, 0).0, 0x1122_3344_8000_0000); // ldr, pre-index
    assert_eq!(go(0xf862d820, 1).0, 0x1122_3344_8000_0000); // ldr [x1, w2, sxtw #3]
    assert_eq!(go(0xf85f8020, 0).0, 2); // ldur, #-8
    assert_eq!(go(0xb9000420, 0).3[2], 0x0000_0000_4433_2211); // str w, #4
    let (_, wb, _, m) = go(0x38001420, 0); // strb, post-index
    assert_eq!((wb, m[2]), (1, q & !0xff));
    let r = go(0xa9400820, 0); // ldp
    assert_eq!((r.0, r.2), (q, 0x1122_3344_8000_0000));
    let r = go(0x69400820, 0); // ldpsw
    assert_eq!((r.0, r.2), (0x4433_2211, 0xffff_ffff_8877_6655));
    let (_, wb, _, m) = go(0x29bf0820, 9); // stp w0, w2, pre-index
    assert_eq!((wb, m[1]), (-8, 9 << 32));
    // LSE: the old value comes back, the new one is in memory
    let r = go(0xf8220020, 1); // ldadd x2, x0
    assert_eq!((r.0, r.3[2]), (q, q + 1));
    let r = go(0x38221020, 0x01); // ldclrb
    assert_eq!((r.0, r.3[2]), (0x11, q & !0xff | 0x10));
    let r = go(0xb8e23020, 0x44); // ldsetal w
    assert_eq!((r.0, r.3[2]), (0x4433_2211, q | 0x44));
    let r = go(0x78225020, 0x8000); // ldsminh: signed
    assert_eq!((r.0, r.3[2] as u16), (0x2211, 0x8000));
    let r = go(0xf8226020, 1); // ldumax: unsigned
    assert_eq!((r.0, r.3[2]), (q, q));
    let r = go(0xf8228020, 7); // swp
    assert_eq!((r.0, r.3[2]), (q, 7));
}

#[test]
fn exclusive_and_cas() {
    #[repr(align(16))]
    struct M([u64; 2]);
    let mut mem = M([10, 20]);
    let p = mem.0.as_mut_ptr();
    let mut r = Regs::default();
    r.x[1] = p as u64;
    // SAFETY (all reads and writes below): p points at the two words.
    let read = || unsafe { p.cast::<[u64; 2]>().read_volatile() };
    r.x[2] = 11;
    step(&mut r, 0xc8037c22); // stxr without ldxr fails
    assert_eq!((r.x[3], read()), (1, [10, 20]));
    step(&mut r, 0xc85f7c20); // ldxr
    step(&mut r, 0xc8037c22);
    assert_eq!((r.x[0], r.x[3], read()), (10, 0, [11, 20]));
    step(&mut r, 0xc85f7c20);
    unsafe { p.write_volatile(99) }; // another thread
    step(&mut r, 0xc8037c22);
    assert_eq!((r.x[3], read()), (1, [99, 20]));
    step(&mut r, 0xc87f8820); // ldaxp x0, x2
    assert_eq!((r.x[0], r.x[2]), (99, 20));
    (r.x[4], r.x[5]) = (1, 2);
    step(&mut r, 0xc8239424); // stlxp
    assert_eq!((r.x[3], read()), (0, [1, 2]));
    (r.x[2], r.x[3]) = (5, 6);
    step(&mut r, 0xc8a27c23); // cas x2, x3: not equal, x2 gets the old value
    assert_eq!((r.x[2], read()), (1, [1, 2]));
    step(&mut r, 0xc8a27c23); // equal now
    assert_eq!(read(), [6, 2]);
    (r.x[2], r.x[3], r.x[4], r.x[5]) = (6, 2, 7, 8);
    step(&mut r, 0x48227c24); // casp
    assert_eq!(read(), [7, 8]);
}

#[test]
#[rustfmt::skip]
fn floating_point() {
    let d = f64::to_bits;
    let s = |v: f32| v.to_bits() as u64;
    let nan = 0x7ff8_0000_0000_0000u64;
    // (word, d1, d2, d3, d0 after)
    let t: &[(u32, u64, u64, u64, u64)] = &[
        (0x1e622820, d(1.5), d(2.25), 0, d(3.75)),                  // fadd
        (0x1e223820, s(1.0), s(0.5), 0, s(0.5)),                    // fsub s zeroes above
        (0x1e620820, d(f64::INFINITY), 0, 0, nan),                  // inf * 0: default NaN
        (0x1e621820, d(1.0), 0, 0, d(f64::INFINITY)),               // fdiv
        (0x1e61c020, d(-1.0), 0, 0, nan),                           // fsqrt
        // (1+2^-30)(1-2^-30)-1 is -2^-60 only if not rounded in between
        (0x1f420c20, 0x3ff0_0000_0040_0000, 0x3fef_ffff_ff80_0000, d(-1.0), 0xbc30_0000_0000_0000),
        (0x1f228c20, s(2.0), s(3.0), s(1.0), s(5.0)),               // fnmsub: n*m - a
        (0x1e625820, d(0.0), d(-0.0), 0, d(-0.0)),                  // fmin of zeroes
        (0x1e625820, nan, d(1.0), 0, nan),
        (0x1e627820, nan, d(1.0), 0, d(1.0)),                       // fminnm
        (0x1e224820, s(-0.0), s(0.0), 0, s(0.0)),                   // fmax
        (0x1e625820, 0x7ff0_0000_0000_0001, d(1.0), 0, 0x7ff8_0000_0000_0001), // quieted
        (0x1e614020, d(1.0), 0, 0, d(-1.0)),                        // fneg
        (0x1e20c020, s(-2.0), 0, 0, s(2.0)),                        // fabs
        (0x1e624020, d(0.1), 0, 0, s(0.1)),                         // fcvt s, d
        (0x1e22c020, s(1.5), 0, 0, d(1.5)),                         // fcvt d, s
        (0x1e23c020, s(1.0), 0, 0, 0x3c00),                         // fcvt h, s
        (0x1e23c020, s(65536.0), 0, 0, 0x7c00),
        (0x1ee24020, 0xc000, 0, 0, s(-2.0)),                        // fcvt s, h
        (0x1e644020, d(2.5), 0, 0, d(2.0)),                         // frintn
        (0x1e264020, s(2.5), 0, 0, s(3.0)),                         // frinta
        (0x1e654020, d(-0.5), 0, 0, d(-1.0)),                       // frintm
        (0x1e709000, 0, 0, 0, d(-2.5)),                             // fmov imm
    ];
    for &(word, a, b, c, out) in t {
        let mut r = Regs::default();
        (r.v[0], r.v[1], r.v[2], r.v[3]) = (u128::MAX, a as u128, b as u128, c as u128);
        step(&mut r, word);
        assert_eq!(r.v[0], out as u128, "{word:#010x} {a:#x} {b:#x}");
    }
    // to and from general registers, with saturation
    let to_int = |word: u32, v: u64| {
        let mut r = Regs::default();
        r.v[1] = v as u128 | (77u128 << 64);
        step(&mut r, word);
        r.x[0]
    };
    assert_eq!(to_int(0x1e780020, d(-1.9)), 0xffff_ffff); // fcvtzs w
    assert_eq!(to_int(0x1e780020, d(1e30)), 0x7fff_ffff);
    assert_eq!(to_int(0x1e780020, nan), 0);
    assert_eq!(to_int(0x9e790020, d(-5.0)), 0); // fcvtzu
    assert_eq!(to_int(0x9e640020, d(2.5)), 3); // fcvtas
    assert_eq!(to_int(0x9e640020, d(-2.5)), -3i64 as u64);
    assert_eq!(to_int(0x1e300020, s(-1.5)), 0xffff_fffe); // fcvtms
    assert_eq!(to_int(0x9e58e020, d(1.5)), 384); // fcvtzs #8
    assert_eq!(to_int(0x9e660020, 42), 42); // fmov x0, d1
    assert_eq!(to_int(0x9eae0020, 0), 77); // fmov x0, v1.d[1]
    let from_int = |word: u32, v: u64| {
        let mut r = Regs::default();
        r.x[1] = v;
        step(&mut r, word);
        r.v[0]
    };
    assert_eq!(from_int(0x9e620020, -3i64 as u64), d(-3.0) as u128); // scvtf
    assert_eq!(from_int(0x1e230020, 0xffff_ffff), 0x4f80_0000); // ucvtf s, w
    assert_eq!(from_int(0x1e42f020, 24), d(1.5) as u128); // scvtf #4
    assert_eq!(from_int(0x9e670020, 42), 42); // fmov d0, x1
    let flags = |word: u32, a: u64, b: u64, before: u32| {
        let mut r = Regs::default();
        (r.v[1], r.v[2], r.nzcv) = (a as u128, b as u128, before);
        step(&mut r, word);
        r.nzcv
    };
    assert_eq!(flags(0x1e622020, d(1.0), d(2.0), 0), 8); // fcmp
    assert_eq!(flags(0x1e622020, d(2.0), d(2.0), 0), 6);
    assert_eq!(flags(0x1e622020, d(3.0), d(2.0), 0), 2);
    assert_eq!(flags(0x1e622020, nan, d(2.0), 0), 3);
    assert_eq!(flags(0x1e202038, s(-1.0), 0, 0), 8); // fcmpe #0.0
    assert_eq!(flags(0x1e620428, d(1.0), d(1.0), 0), 8); // fccmp, condition false
    let mut r = Regs::default();
    (r.v[1], r.v[2]) = (1, 2);
    step(&mut r, 0x1e62cc20); // fcsel gt, flags clear
    assert_eq!(r.v[0], 1);
}

fn b16(b: [u8; 16]) -> u128 {
    u128::from_le_bytes(b)
}
fn h8(v: [u16; 8]) -> u128 {
    v.iter().rev().fold(0, |a, &x| a << 16 | x as u128)
}
fn s4(v: [u32; 4]) -> u128 {
    v.iter().rev().fold(0, |a, &x| a << 32 | x as u128)
}
fn d2(v: [u64; 2]) -> u128 {
    v[0] as u128 | (v[1] as u128) << 64
}
fn f4(v: [f32; 4]) -> u128 {
    s4(v.map(f32::to_bits))
}
fn fd(v: [f64; 2]) -> u128 {
    d2(v.map(f64::to_bits))
}
const fn iota(from: u8) -> [u8; 16] {
    let mut b = [0; 16];
    let mut i = 0;
    while i < 16 {
        b[i] = from + i as u8;
        i += 1;
    }
    b
}

#[test]
#[rustfmt::skip]
fn simd() {
    let a = b16(iota(0));
    let b = b16(iota(16));
    let ff = b16([0xff; 16]);
    let n = |v: i32| v as u32;
    // (word, v0 before, v1, v2, v0 after)
    let t: &[(u32, u128, u128, u128, u128)] = &[
        (0x4e228420, 0, a, a, b16(iota(0).map(|x| 2 * x))),                 // add 16b
        (0x6ea28420, 0, 0, s4([1; 4]), ff),                                 // sub 4s
        (0x4e629c20, 0, h8([300; 8]), h8([300; 8]), h8([24464; 8])),        // mul 8h
        (0x4ea29420, s4([1; 4]), s4([2; 4]), s4([3; 4]), s4([7; 4])),       // mla 4s
        (0x0e220c20, ff, b16([0x7f; 16]), b16([1; 16]), d2([0x7f7f7f7f7f7f7f7f, 0])), // sqadd 8b
        (0x2e222c20, ff, b16([1; 16]), b16([2; 16]), 0),                    // uqsub
        (0x6e228c20, 0, a, a, ff),                                          // cmeq
        (0x6ea23420, 0, s4([1, 5, n(-1), 0]), s4([2, 4, 1, 0]), s4([0, !0, !0, 0])), // cmhi
        (0x6e226420, 0, a, b, b),                                           // umax
        (0x0e626c20, 0, h8([0xffff; 8]), h8([1; 8]), d2([!0, 0])),          // smin 4h
        (0x4e22bc20, 0, a, b, b16([1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61])), // addp
        (0x6ea2a420, 0, s4([1, 9, 3, 4]), s4([8, 2, 6, 7]), s4([9, 4, 8, 7])), // umaxp
        (0x4ea24420, 0, s4([n(-8), 8, 1, 1]), s4([n(-1), n(-1), 4, 32]), s4([n(-4), 4, 16, 0])), // sshl
        (0x6ee24420, 0, d2([1, 256]), d2([4, -4i64 as u64]), d2([16, 16])), // ushl
        (0x4e221c20, 0, ff, a, a),                                          // and
        (0x6e221c20, 0, a, a, 0),                                           // eor
        (0x6e621c20, 0x0f, a | 0x5a, 0xa5, 0xaa),                           // bsl
        (0x2ea21c20, 0xf0, 0x0f, 0x0f, 0xff),                               // bit
        (0x2e220020, 0, ff, ff, h8([0x1fe; 8])),                            // uaddl
        (0x4e623020, 0, s4([10; 4]), h8([0, 0, 0, 0, 1, 0xffff, 2, 3]), s4([9, 11, 8, 7])), // ssubw2
        (0x2ea28020, d2([1, 1]), s4([3, 4, 9, 9]), s4([5, 6, 9, 9]), d2([16, 25])), // umlal
        (0x0e22e020, 0, 3, 3, 5),                                           // pmull 8b
        (0x0e224020, ff, h8([0x1200; 8]), h8([0x0134; 8]), d2([0x1313131313131313, 0])), // addhn
        (0x4e200820, 0, a, 0, b16([7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8])), // rev64
        (0x4e205820, 0, ff, 0, b16([8; 16])),                               // cnt
        (0x4ea0b820, 0, s4([n(-5), 5, n(i32::MIN), 0]), 0, s4([5, 5, n(i32::MIN), 0])), // abs
        (0x6ee0b820, 0, d2([1, 0]), 0, d2([!0, 0])),                        // neg
        (0x4e209820, 0, a, 0, 0xff),                                        // cmeq #0
        (0x0e212820, ff, h8([0x1234; 8]), 0, d2([0x3434343434343434, 0])),  // xtn
        (0x2e212820, ff, h8([0xffff, 300, 7, 0, 0, 0, 0, 0]), 0, 0x07ff00), // sqxtun
        (0x2e213820, 0, 0x0201, 0, h8([0x100, 0x200, 0, 0, 0, 0, 0, 0])),   // shll
        (0x6e202820, 0, a, 0, h8([1, 5, 9, 13, 17, 21, 25, 29])),           // uaddlp
        (0x4e303820, ff, ff, 0, 0xfff0),                                    // saddlv
        (0x4eb1b820, ff, s4([1, 2, 3, 4]), 0, 10),                          // addv
        (0x6e30a820, ff, a, 0, 15),                                         // umaxv
        (0x5ef1b820, ff, d2([1, 2]), 0, 3),                                 // addp d
        (0x0e0c0420, ff, s4([1, 2, 3, 4]), 0, d2([0x0000_0002_0000_0002, 0])), // dup 2s
        (0x6e1f0420, 0, 0xab, 0, 0xab << 120),                              // ins b[15], b[0]
        (0x4e023820, 0, a, b, b16([0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23])), // zip1
        (0x4e827820, 0, s4([0, 1, 2, 3]), s4([4, 5, 6, 7]), s4([2, 6, 3, 7])), // zip2
        (0x4e421820, 0, h8([0, 1, 2, 3, 4, 5, 6, 7]), h8([8, 9, 10, 11, 12, 13, 14, 15]), h8([0, 2, 4, 6, 8, 10, 12, 14])), // uzp1
        (0x4e025820, 0, a, b, b16([1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31])), // uzp2
        (0x4e822820, 0, s4([0, 1, 2, 3]), s4([4, 5, 6, 7]), s4([0, 4, 2, 6])), // trn1
        (0x0e026820, ff, a, b, d2([0x17_07_15_05_13_03_11_01, 0])),         // trn2 8b
        (0x6e022820, 0, a, b, b16(iota(5))),                                // ext #5
        (0x4e020020, ff, b, b16([15, 0, 1, 16, 255, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]), b16([31, 16, 17, 0, 0, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18])), // tbl
        (0x4e021020, b16([9; 16]), b, b16([0, 200, 0, 200, 0, 200, 0, 200, 0, 200, 0, 200, 0, 200, 0, 200]), b16([16, 9, 16, 9, 16, 9, 16, 9, 16, 9, 16, 9, 16, 9, 16, 9])), // tbx
        (0x4f02e740, 0, 0, 0, b16([0x5a; 16])),                             // movi 16b
        (0x6f05e4a0, 0, 0, 0, d2([0xff00ff0000ff00ff; 2])),                 // movi 2d
        (0x6f002420, 0, 0, 0, s4([!0x100; 4])),                             // mvni
        (0x4f047400, s4([1; 4]), 0, 0, s4([0x8000_0001; 4])),               // orr imm
        (0x4f03f600, 0, 0, 0, f4([1.0; 4])),                                // fmov imm
        (0x4f235420, 0, s4([1, 2, 3, 0x2000_0001]), 0, s4([8, 16, 24, 8])), // shl
        (0x4f110420, 0, h8([0x8000, 0x7fff, 0, 0, 0, 0, 0, 0]), 0, h8([0xffff, 0, 0, 0, 0, 0, 0, 0])), // sshr
        (0x6f400420, ff, ff, 0, 0),                                         // ushr #64
        (0x6f3c1420, s4([1; 4]), s4([32; 4]), 0, s4([3; 4])),               // usra
        (0x0f0f2420, ff, b16([0xfd; 16]), 0, d2([0xffff_ffff_ffff_ffff, 0])), // srshr: -3 -> -1
        (0x6f485420, d2([0xabcd; 2]), d2([1, 2]), 0, d2([0x1cd, 0x2cd])),   // sli
        (0x6f0c4420, b16([0xab; 16]), b16([0xcd; 16]), 0, b16([0xac; 16])), // sri
        (0x0f0c8420, ff, h8([0x1234; 8]), 0, d2([0x2323232323232323, 0])),  // shrn
        (0x4f088c20, 7, h8([0x1280; 8]), 0, d2([7, 0x1313131313131313])),   // rshrn2
        (0x2f0e8420, 0, h8([0xfff0, 0x4000, 40, 0, 0, 0, 0, 0]), 0, 0x0a_ff_00), // sqshrun
        (0x0f08a420, 0, 0x80, 0, 0xff80),                                   // sshll
        (0x6f21a420, 0, s4([0, 0, 5, 0x8000_0000]), 0, d2([10, 0x1_0000_0000])), // ushll2
        (0x2f0b7420, 0, 0x0140, 0, 0x08ff),                                 // uqshl
        (0x4e22d420, 0, f4([1.0, 2.0, 3.0, 4.0]), f4([0.5; 4]), f4([1.5, 2.5, 3.5, 4.5])), // fadd
        (0x4e62cc20, fd([1.0, 2.0]), fd([3.0, 4.0]), fd([5.0, 6.0]), fd([16.0, 26.0])), // fmla
        (0x6ea2e420, 0, f4([1.0, 0.0, f32::NAN, 2.0]), f4([0.0; 4]), s4([!0, 0, 0, !0])), // fcmgt
        (0x6e22d420, 0, f4([1.0, 2.0, 3.0, 4.0]), f4([5.0, 6.0, 7.0, 8.0]), f4([3.0, 7.0, 11.0, 15.0])), // faddp
        (0x6e30c820, ff, f4([1.0, f32::NAN, 9.0, 2.0]), 0, 9.0f32.to_bits() as u128), // fmaxnmv
        (0x4ea1b820, 0, f4([-1.5, 1e20, f32::NAN, 2.9]), 0, s4([n(-1), 0x7fff_ffff, 0, 2])), // fcvtzs
        (0x4e61d820, 0, d2([-2i64 as u64, 3]), 0, fd([-2.0, 3.0])),         // scvtf
        (0x0e617820, 0, f4([1.5, -2.0, 0.0, 0.0]), 0, fd([1.5, -2.0])),     // fcvtl
        (0x0e616820, ff, fd([1.5, -2.0]), 0, f4([1.5, -2.0, 0.0, 0.0])),    // fcvtn
        (0x4f829820, 0, f4([1.0, 2.0, 3.0, 4.0]), f4([0.0, 0.0, 10.0, 0.0]), f4([10.0, 20.0, 30.0, 40.0])), // fmul elem
        (0x6fa20020, s4([1; 4]), s4([2; 4]), s4([0, 5, 0, 0]), s4([11; 4])), // mla elem
        (0x0f72a820, 0, h8([0xffff, 2, 3, 4, 0, 0, 0, 0]), h8([0, 0, 0, 0, 0, 0, 0, 10]), s4([n(-10), 20, 30, 40])), // smull elem
    ];
    for &(word, before, x, y, out) in t {
        let mut r = Regs::default();
        (r.v[0], r.v[1], r.v[2], r.v[3]) = (before, x, y, y);
        step(&mut r, word);
        assert_eq!(r.v[0], out, "{word:#010x} v1={x:#x} v2={y:#x}: {:#x}", r.v[0]);
    }
    // two table registers, and lanes to and from general registers
    let mut r = Regs::default();
    (r.v[1], r.v[2], r.v[3]) = (a, b, b16([0, 16, 31, 32, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]));
    step(&mut r, 0x0e032020);
    assert_eq!(r.v[0], d2([u64::from_le_bytes([0, 16, 31, 0, 1, 1, 1, 1]), 0]));
    r.x[1] = 0x1_0000_0041;
    step(&mut r, 0x4e010c20); // dup v0.16b, w1
    assert_eq!(r.v[0], b16([0x41; 16]));
    step(&mut r, 0x4e0e1c20); // ins v0.h[3], w1
    assert_eq!((r.v[0] >> 48) as u16, 0x41);
    r.v[1] = h8([0, 0x8000, 0x0580, 0, 0, 0, 0, 0]);
    step(&mut r, 0x0e0b3c20); // umov w0, v1.b[5]
    assert_eq!(r.x[0], 0x05);
    step(&mut r, 0x4e062c20); // smov x0, v1.h[1]
    assert_eq!(r.x[0], 0xffff_ffff_ffff_8000);
}

#[test]
fn simd_load_store() {
    let mut mem: [u8; 64] = std::array::from_fn(|i| i as u8);
    let base = mem.as_mut_ptr() as u64;
    let go = |word: u32, v: [u128; 4]| {
        let mut r = Regs::default();
        r.x[1] = base;
        r.v[..4].copy_from_slice(&v);
        step(&mut r, word);
        ([r.v[0], r.v[1], r.v[2], r.v[3]], r.x[1] - base)
    };
    let a = b16(iota(0));
    assert_eq!(go(0x4c407020, [0; 4]).0[0], a); // ld1 16b
    let v = go(0x0c408020, [u128::MAX; 4]).0; // ld2 8b
    assert_eq!(v[0], d2([0x0e0c_0a08_0604_0200, 0]));
    assert_eq!(v[1], d2([0x0f0d_0b09_0705_0301, 0]));
    let (v, wb) = go(0x0cdf0420, [0; 4]); // ld4 4h, post-index
    assert_eq!(
        (v[0] as u64, v[3] as u64, wb),
        (0x1918_1110_0908_0100, 0x1f1e_1716_0f0e_0706, 32)
    );
    assert_eq!(go(0x4d40c820, [0; 4]).0[0], s4([0x0302_0100; 4])); // ld1r
    assert_eq!(go(0x4d408020, [0; 4]).0[0], 0x0302_0100 << 64); // ld1 {v0.s}[2]
    assert_eq!(go(0x3dc00020, [0; 4]).0[0], a); // ldr q
    assert_eq!(go(0xad400420, [0; 4]).0[1], b16(iota(16))); // ldp q
    assert_eq!(go(0x4d9f4820, [0x1234 << 80, 0, 0, 0]).1, 2); // st1 {v0.h}[5], post-index
    assert_eq!(mem[..2], [0x34, 0x12]);
    let mut r = Regs::default();
    r.x[1] = base;
    (r.v[0], r.v[1], r.v[2]) = (s4([1, 2, 3, 4]), s4([5, 6, 7, 8]), s4([9, 10, 11, 12]));
    step(&mut r, 0x4c004820); // st3 4s
    let w: Vec<u32> = mem[..24]
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(w, [1, 5, 9, 2, 6, 10]);
    step(&mut r, 0xfd000420); // str d0, [x1, #8]
    assert_eq!(mem[8..16], [1, 0, 0, 0, 2, 0, 0, 0]);
}

/// One instruction with v0, v1, v2 as operands; the new v0.
fn op(word: u32, d: u128, n: u128, m: u128) -> u128 {
    let mut r = Regs::default();
    r.v[..3].copy_from_slice(&[d, n, m]);
    step(&mut r, word);
    r.v[0]
}

const AESE: u32 = 0x4e28_4820;
const AESD: u32 = 0x4e28_5820;
const AESMC: u32 = 0x4e28_6820; // v0 from v1
const AESIMC: u32 = 0x4e28_7800;

/// AES-128 round keys, SubWord done by AESE (ShiftRows leaves equal columns alone).
fn round_keys(key: u128) -> [u128; 11] {
    let mut w = [0u32; 44];
    for (i, word) in w.iter_mut().take(4).enumerate() {
        *word = (key >> (32 * i)) as u32;
    }
    let mut rcon = 1u32;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            let four = t.rotate_right(8) as u128 * 0x1_00000001_00000001_00000001;
            t = op(AESE, four, 0, 0) as u32 ^ rcon;
            rcon = (rcon << 1) ^ if rcon & 0x80 != 0 { 0x11b } else { 0 };
        }
        w[i] = w[i - 4] ^ t;
    }
    std::array::from_fn(|r| (0..4).fold(0, |v, k| v | (w[4 * r + k] as u128) << (32 * k)))
}

fn encrypt(key: u128, block: u128) -> u128 {
    let k = round_keys(key);
    let mut s = block;
    for &round in &k[..9] {
        s = op(AESMC, 0, op(AESE, s, round, 0), 0);
    }
    op(AESE, s, k[9], 0) ^ k[10]
}

/// FIPS 197 appendix C.1, both directions.
#[test]
fn aes_fips197() {
    // as written in the standard, first byte first
    let b = |v: u128| v.swap_bytes();
    let key = b(0x00010203_04050607_08090a0b_0c0d0e0f);
    let plain = b(0x00112233_44556677_8899aabb_ccddeeff);
    let cipher = b(0x69c4e0d8_6a7b0430_d8cdb780_70b4c55a);
    assert_eq!(encrypt(key, plain), cipher);
    // the equivalent inverse cipher
    let k = round_keys(key);
    let mut s = cipher;
    for r in (1..11).rev() {
        let rk = if r == 10 {
            k[10]
        } else {
            op(AESIMC, k[r], 0, 0)
        };
        s = op(AESD, s, rk, 0);
        if r > 1 {
            s = op(AESIMC, s, 0, 0);
        }
    }
    assert_eq!(s ^ k[0], plain);
}

fn padded(msg: &[u8]) -> Vec<[u128; 4]> {
    let mut m = msg.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend((msg.len() as u64 * 8).to_be_bytes());
    m.chunks(64)
        .map(|block| {
            std::array::from_fn(|g| {
                // lane k holds big-endian word k of the group
                (0..4).fold(0, |v, k| {
                    let w = &block[16 * g + 4 * k..][..4];
                    v | (u32::from_be_bytes(w.try_into().unwrap()) as u128) << (32 * k)
                })
            })
        })
        .collect()
}

fn add4(a: u128, b: u128) -> u128 {
    s4(std::array::from_fn(|k| {
        ((a >> (32 * k)) as u32).wrapping_add((b >> (32 * k)) as u32)
    }))
}

fn sha1(msg: &[u8]) -> Vec<u32> {
    let mut abcd = s4([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
    let mut e = 0xc3d2e1f0u32 as u128;
    for block in padded(msg) {
        let (abcd0, e0) = (abcd, e);
        let mut w = block.to_vec();
        for g in 4..20 {
            let part = op(0x5e02_3020, w[g - 4], w[g - 3], w[g - 2]); // sha1su0
            w.push(op(0x5e28_1820, part, w[g - 1], 0)); // sha1su1
        }
        for g in 0..20 {
            // sha1c, sha1p, sha1m, sha1p
            let word = [0x5e02_0020, 0x5e02_1020, 0x5e02_2020, 0x5e02_1020][g / 5];
            let k = [0x5a827999u32, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6][g / 5];
            let next = op(0x5e28_0820, 0, abcd, 0); // sha1h
            abcd = op(word, abcd, e, add4(w[g], s4([k; 4])));
            e = next;
        }
        (abcd, e) = (add4(abcd, abcd0), add4(e, e0));
    }
    let mut out: Vec<u32> = (0..4).map(|k| (abcd >> (32 * k)) as u32).collect();
    out.push(e as u32);
    out
}

/// floor of the cube root.
fn cbrt(v: u128) -> u128 {
    let (mut lo, mut hi) = (0u128, 1u128 << 40);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if mid * mid * mid <= v {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

fn sha256(msg: &[u8]) -> Vec<u32> {
    // the constants as the standard defines them: the cube roots of the first 64 primes
    let k: Vec<u32> = (2u32..)
        .filter(|n| (2..*n).all(|d| n % d != 0))
        .take(64)
        .map(|p| cbrt((p as u128) << 96) as u32)
        .collect();
    let mut abcd = s4([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a]);
    let mut efgh = s4([0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    for block in padded(msg) {
        let (a0, e0) = (abcd, efgh);
        let mut w = block.to_vec();
        for g in 4..16 {
            let part = op(0x5e28_2820, w[g - 4], w[g - 3], 0); // sha256su0
            w.push(op(0x5e02_6020, part, w[g - 2], w[g - 1])); // sha256su1
        }
        for g in 0..16 {
            let wk = add4(w[g], s4(k[4 * g..][..4].try_into().unwrap()));
            let old = abcd;
            abcd = op(0x5e02_4020, abcd, efgh, wk); // sha256h
            efgh = op(0x5e02_5020, efgh, old, wk); // sha256h2
        }
        (abcd, efgh) = (add4(abcd, a0), add4(efgh, e0));
    }
    [abcd, efgh]
        .iter()
        .flat_map(|v| (0..4).map(move |k| (v >> (32 * k)) as u32))
        .collect()
}

/// The examples of FIPS 180-4 ("abc" and the 448-bit message).
#[test]
fn sha_fips180() {
    let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        sha1(b"abc"),
        [0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c, 0x9cd0d89d]
    );
    assert_eq!(
        sha1(long),
        [0x84983e44, 0x1c3bd26e, 0xbaae4aa1, 0xf95129e5, 0xe54670f1]
    );
    assert_eq!(
        sha256(b"abc"),
        [
            0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
            0xf20015ad
        ]
    );
    assert_eq!(
        sha256(long),
        [
            0x248d6a61, 0xd20638b8, 0xe5c02693, 0x0c3e6039, 0xa33ce459, 0x64ff2167, 0xf6ecedd4,
            0x19db06c1
        ]
    );
}

/// The GCM specification's test case 2: GHASH by PMULL and PMULL2, the tag with AES.
#[test]
fn gcm_test_case_2() {
    // a field element: bit i is the coefficient of x^i (GCM writes them from the top bit)
    let elem = |block: u128| block.reverse_bits();
    let mul = |a: u128, b: u128| {
        let swapped = b.rotate_left(64);
        let (lo, hi) = (op(0x0ee2_e020, 0, a, b), op(0x4ee2_e020, 0, a, b));
        let mid = op(0x0ee2_e020, 0, a, swapped) ^ op(0x4ee2_e020, 0, a, swapped);
        let (mut low, t) = (lo ^ mid << 64, hi ^ mid >> 64);
        // x^128 = x^7 + x^2 + x + 1, twice
        let over = t >> 127 ^ t >> 126 ^ t >> 121;
        for v in [t, over] {
            low ^= v ^ v << 1 ^ v << 2 ^ v << 7;
        }
        low
    };
    let h = encrypt(0, 0).swap_bytes();
    assert_eq!(h, 0x66e94bd4_ef8a2c3b_884cfa59_ca342b2e);
    let c = 0x0388dace_60b6a392_f328c2b9_71b2fe78_u128;
    let mut y = 0;
    for block in [c, 128] {
        y = mul(y ^ elem(block), elem(h));
    }
    let ghash = y.reverse_bits();
    assert_eq!(ghash, 0xf38cbb1a_d69223dc_c3457ae5_b6b0f885);
    let j0 = 1u128.swap_bytes();
    assert_eq!(
        ghash ^ encrypt(0, j0).swap_bytes(),
        0xab6e47d4_2cec13bd_f53a67b2_1257bddf
    );
}

/// CMP or SUBS joined with its B.cond does what the two do.
#[test]
fn fused_compare_and_branch() {
    use super::decode::fuse;
    let values = [
        0u64,
        1,
        5,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        1 << 63,
        u64::MAX,
    ];
    // subs x0, x1, x2 / w0, w1, w2 / x0, x1, x2, asr #3 / cmp x1, #5 / subs w0, w1, #1, lsl #12
    for word in [
        0xeb02_0020u32,
        0x6b02_0020,
        0xeb82_0c20,
        0xf100_143f,
        0x7140_0420,
    ] {
        for cond in 0..16 {
            let (a, b) = (decode(word), decode(0x54ff_ffc0 | cond)); // b.cond .-8
            let both = fuse(&a, &b).expect("fusible");
            for x1 in values {
                for x2 in values {
                    let mut two = Regs::default();
                    (two.x[1], two.x[2]) = (x1, x2);
                    let mut one = two.clone();
                    step(&mut two, word);
                    let taken = matches!(exec::exec(&mut two, &b, 0x1004), Ok(exec::Step::Jump));
                    let fused = matches!(exec::exec(&mut one, &both, 0x1000), Ok(exec::Step::Jump));
                    assert_eq!(
                        (fused, one.pc, one.x, one.nzcv),
                        (taken, two.pc, two.x, two.nzcv),
                        "{word:#x} cond {cond} x1={x1:#x} x2={x2:#x}"
                    );
                }
            }
        }
    }
}

/// SDOT and UDOT, by vector and by element, on top of what the lane already holds.
#[test]
fn dot_products() {
    // lane k of v1 is four bytes of value k + 1; v2 holds -1, 2, 3, 4 in every lane
    let n = s4([0x0101_0101, 0x0202_0202, 0x0303_0303, 0x0404_0404]);
    let m = s4([0x0403_02ff; 4]);
    let acc = s4([100; 4]);
    let signed = s4([108, 116, 124, 132]); // -1 + 2 + 3 + 4 = 8
    let unsigned = s4([364, 628, 892, 1156]); // 255 + 2 + 3 + 4 = 264
    assert_eq!(op(0x4e82_9420, acc, n, m), signed); // sdot v0.4s, v1.16b, v2.16b
    assert_eq!(op(0x6e82_9420, acc, n, m), unsigned); // udot
    // by element: only group 3 counts
    let last = m & !(u128::MAX >> 32);
    assert_eq!(op(0x4fa2_e820, acc, n, last), signed); // sdot v0.4s, v1.16b, v2.4b[3]
    assert_eq!(op(0x6fa2_e820, acc, n, last), unsigned);
}

// The compiled code against the interpreter.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Often an edge of the arithmetic.
    fn value(&mut self) -> u64 {
        const EDGES: [u64; 8] = [0, 1, !0, 63, 1 << 31, 0xffff_ffff, 1 << 63, (1 << 63) - 1];
        match self.next() % 3 {
            0 => EDGES[self.next() as usize % 8],
            1 => self.next() % 512,
            _ => self.next(),
        }
    }
}

/// Committed pages with nothing mapped around them.
struct Pages {
    at: u64,
    len: usize,
}

impl Pages {
    const ROOM: usize = 1 << 20;

    fn new(len: usize, protect: u32) -> Pages {
        // SAFETY: a reservation of our own with a committed part in its middle.
        let at = unsafe {
            let room = VirtualAlloc(std::ptr::null(), Self::ROOM, MEM_RESERVE, PAGE_NOACCESS);
            assert!(!room.is_null());
            VirtualAlloc(room.add(Self::ROOM / 2), len, MEM_COMMIT, protect) as u64
        };
        assert!(at != 0);
        Pages { at, len }
    }

    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: the committed part, which only this test uses.
        unsafe { std::slice::from_raw_parts_mut(self.at as *mut u8, self.len) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: the reservation of `new`.
        unsafe { VirtualFree((self.at - Self::ROOM as u64 / 2) as _, 0, MEM_RELEASE) };
    }
}

/// The ops that jit.rs has code for, and how many random cases of each at least.
const COMPILED: &[Op] = &[
    Op::Nop,
    Op::Fence,
    Op::Mrs,
    Op::B,
    Op::Bl,
    Op::Br,
    Op::Blr,
    Op::Bcond,
    Op::Cbz,
    Op::Cbnz,
    Op::Tbz,
    Op::Tbnz,
    Op::MovImm,
    Op::MovK,
    Op::Adr,
    Op::Adrp,
    Op::MovReg,
    Op::AddImm,
    Op::SubImm,
    Op::AndImm,
    Op::OrrImm,
    Op::EorImm,
    Op::AddsImm,
    Op::SubsImm,
    Op::AndsImm,
    Op::AddReg,
    Op::SubReg,
    Op::AndReg,
    Op::OrrReg,
    Op::EorReg,
    Op::AddsReg,
    Op::SubsReg,
    Op::AndsReg,
    Op::AddExt,
    Op::SubExt,
    Op::AddsExt,
    Op::SubsExt,
    Op::Sbfm,
    Op::Ubfm,
    Op::Bfm,
    Op::Extr,
    Op::Madd,
    Op::Msub,
    Op::Smaddl,
    Op::Smsubl,
    Op::Umaddl,
    Op::Umsubl,
    Op::Smulh,
    Op::Umulh,
    Op::Lslv,
    Op::Lsrv,
    Op::Asrv,
    Op::Rorv,
    Op::Ccmp,
    Op::Csel,
    Op::Csinc,
    Op::Csinv,
    Op::Csneg,
    Op::LdrX,
    Op::LdrW,
    Op::LdrB,
    Op::StrX,
    Op::StrW,
    Op::StrB,
    Op::Load,
    Op::Store,
    Op::LdpX,
    Op::StpX,
    Op::Ldp,
    Op::Stp,
    Op::LoadV,
    Op::StoreV,
    Op::LdpV,
    Op::StpV,
    Op::LoadLit,
    Op::SubsImmB,
    Op::SubsRegB,
    // and these leave it, or go through `exec`
    Op::Svc,
    Op::Brk,
    Op::Undef,
    Op::Udiv,
    Op::Sdiv,
    Op::Ldar,
    Op::Stlr,
];
const PER_OP: u32 = 150;

/// Forms that random words hardly find.
fn rare_word(rng: &mut Rng) -> u32 {
    let (d, n) = (rng.next() as u32 & 31, rng.next() as u32 & 31);
    match rng.next() % 10 {
        0 => 0xd61f_0000 | n << 5, // br
        1 => 0xd63f_0000 | n << 5, // blr
        2 => 0xd503_201f,          // nop
        3 => 0xd503_3bbf,          // dmb ish
        4 => 0xd53b_d040 | d,      // mrs xd, tpidr_el0
        5 => 0xd400_0001,          // svc
        6 => 0xd420_0000,          // brk
        // add / adds / sub / subs with a byte of x0..x3, which are in host registers
        8 => {
            let extend = [0, 4][rng.next() as usize % 2];
            let rm = rng.next() as u32 & 3;
            0x8b20_0000 | (rng.next() as u32 & 0xe000_1c00) | extend << 13 | rm << 16 | n << 5 | d
        }
        // mov xd, xm / mov wd, wm
        7 => 0x2a00_03e0 | (rng.next() as u32 & 0x801f_0000) | d,
        _ => 0x9bc0_7c00 | (rng.next() as u32 & 0x001f_03ff), // umulh
    }
}

fn reaches_memory(op: Op) -> bool {
    use Op::*;
    matches!(
        op,
        LdrX | LdrW
            | LdrB
            | StrX
            | StrW
            | StrB
            | Load
            | Store
            | LdpX
            | StpX
            | Ldp
            | Stp
            | LoadV
            | StoreV
            | LdpV
            | StpV
            | LoadLit
            | Ldar
            | Stlr
    )
}

/// Registers that make the access of `i` hit `target`; returns the address of the code.
fn aim(r: &mut Regs, i: &Insn, target: u64, rng: &mut Rng) -> Option<u64> {
    use Op::*;
    if i.op == LoadLit {
        return Some((target & !3).wrapping_sub(i.imm));
    }
    let offset = if matches!(i.op, Ldar | Stlr) {
        0
    } else if matches!(i.op, LdrX | LdrW | LdrB | StrX | StrW | StrB) {
        i.imm
    } else {
        match i.x & mode::MASK {
            mode::OFFSET | mode::PRE => i.imm,
            mode::POST => 0,
            _ => {
                // the same register twice would make an address far from the pages
                if i.rm == i.rn {
                    return None;
                }
                if i.rm != ZR {
                    r.x[i.rm as usize] = (rng.next() % 512).wrapping_sub(256);
                }
                let mut at = r.clone();
                at.x[i.rn as usize] = 0;
                let option = i.x >> mode::EXT;
                let v = at.x[i.rm as usize];
                let extended = match option & 7 {
                    2 => v as u32 as u64,
                    6 => v as i32 as u64,
                    _ => v,
                };
                // a zero-extended negative number is 4 GB away: a fault, as it should be
                extended << i.imm
            }
        }
    };
    r.x[i.rn as usize] = target.wrapping_sub(offset);
    Some(0x40_0000 + (rng.next() % 0x1000) * 4)
}

#[test]
fn compiled_code_does_what_the_interpreter_does() {
    super::activate();
    crate::cpu::install_handler();
    let mut pages = Pages::new(1 << 14, PAGE_READWRITE);
    let mut jit = jit::Jit::new().unwrap();
    let kick = AtomicBool::new(false);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut seen: HashMap<&str, u32> = HashMap::new();
    let names: Vec<String> = COMPILED.iter().map(|op| format!("{op:?}")).collect();
    let mut left = COMPILED.len();
    let mut faults = 0;
    for _ in 0..20_000_000 {
        if left == 0 {
            break;
        }
        let word = if rng.next().is_multiple_of(64) {
            rare_word(&mut rng)
        } else {
            rng.next() as u32
        };
        let mut first = decode::decode(word);
        let mut block = vec![first];
        // every fourth compare gets a branch, with which it becomes one instruction
        if matches!(first.op, Op::SubsImm | Op::SubsReg) && rng.next().is_multiple_of(2) {
            let branch = decode::decode(0x5400_0000 | (rng.next() as u32 & 0x00ff_ffef));
            first = decode::fuse(&first, &branch).unwrap();
            block = vec![first, branch];
        }
        let Some(k) = COMPILED.iter().position(|&op| op == first.op) else {
            continue;
        };
        let n = seen.entry(&names[k]).or_default();
        if *n >= PER_OP {
            continue;
        }

        let mut r = Regs::default();
        for k in (0..32).chain([33]) {
            r.x[k] = rng.value();
        }
        for v in &mut r.v {
            *v = rng.value() as u128 | (rng.value() as u128) << 64;
        }
        r.nzcv = rng.next() as u32 & 15;
        r.tpidr = rng.next();
        let mut pc = 0x40_0000 + (rng.next() % 0x1000) * 4;
        if reaches_memory(first.op) {
            // some near the end, where the next page is missing
            let near_end = rng.next().is_multiple_of(4);
            let mut target = if near_end {
                pages.at + pages.len as u64 - rng.next() % 40
            } else {
                pages.at + 64 + rng.next() % (pages.len as u64 - 128)
            };
            if rng.next().is_multiple_of(2) {
                target &= !15;
            }
            match aim(&mut r, &first, target, &mut rng) {
                Some(at) => pc = at,
                None => continue,
            }
        }
        *n += 1;
        if *n == PER_OP {
            left -= 1;
        }
        for b in pages.bytes().chunks_mut(8) {
            b.copy_from_slice(&rng.next().to_le_bytes());
        }
        let before = pages.bytes().to_vec();

        let mut one = r.clone();
        let stop_one = super::one_block(&mut one, &block, pc);
        let after = pages.bytes().to_vec();
        pages.bytes().copy_from_slice(&before);

        jit.clear();
        let code = jit.compile(&block, pc).unwrap();
        let mut two = r.clone();
        let stop_two = jit.run(
            &mut two,
            &kick,
            super::CHANGES.load(Ordering::SeqCst),
            pc,
            code,
        );

        let what = format!(
            "{word:#010x} {first:?} at {pc:#x}\nfrom {:x?} nzcv {}",
            r.x, r.nzcv
        );
        faults += matches!(stop_one, Some(CpuStopReason::Fault { .. })) as u32;
        assert_eq!(stop_one, stop_two, "{what}");
        assert_eq!(one.x[..32], two.x[..32], "{what}");
        assert_eq!(one.save(), two.save(), "{what}");
        assert!(after == pages.bytes(), "memory: {what}");
    }
    let few: Vec<&String> = names
        .iter()
        .filter(|n| seen.get(n.as_str()).is_none_or(|&c| c < 20))
        .collect();
    assert!(few.is_empty(), "too few cases of {few:?}");
    assert!(faults > 200, "{faults} faults");
}

/// A program in executable memory, run by the dispatcher until it stops.
fn program(words: &[u32], x: &[(usize, u64)], compile: bool) -> (Pages, Box<State>, Cache) {
    super::activate();
    crate::cpu::install_handler();
    let mut code = Pages::new(4096, PAGE_EXECUTE_READWRITE);
    for (k, w) in words.iter().enumerate() {
        code.bytes()[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
    }
    let mut s = State::new(Regs::at(code.at, 0, 0));
    for &(n, v) in x {
        s.regs.x[n] = v;
    }
    (code, s, Cache::new(compile))
}

/// Loops, calls, a jump through a register and code that changes itself; all hot enough to
/// be compiled, and linked to each other.
#[test]
fn compiled_programs() {
    // x0 = sum of 1..=x1, then SVC
    let sum = [
        0x8b01_0000, // add x0, x0, x1
        0xf100_0421, // subs x1, x1, #1
        0x54ff_ffc1, // b.ne .-8
        0xd400_0001, // svc #0
    ];
    // calls f 100 times, writes `mov w0, #2` over its first instruction, calls it once more
    let mut patch = vec![
        0xd280_0c93, // mov x19, #100
        0x9400_000f, // bl f
        0xf100_0673, // subs x19, x19, #1
        0x54ff_ffc1, // b.ne .-8
        0xb900_0043, // str w3, [x2]
        0xd50b_7522, // ic ivau, x2
        0xd503_3fdf, // isb
        0x9400_0009, // bl f
        0xd400_0001, // svc #0
    ];
    patch.resize(16, 0);
    patch.extend([0x5280_0020, 0xd65f_03c0]); // f: mov w0, #1; ret
    for compile in [false, true] {
        let (_code, mut s, mut cache) = program(&sum, &[(1, 100_000)], compile);
        let stop = super::blocks(&mut s, &mut cache);
        assert!(matches!(stop, CpuStopReason::Syscall { .. }), "{stop:?}");
        assert_eq!((s.regs.x[0], s.regs.x[1]), (5_000_050_000, 0));
        assert_eq!(cache.blocks.iter().any(|b| b.code != 0), compile);

        let (code, mut s, mut cache) = program(&patch, &[(3, 0x5280_0040)], compile);
        s.regs.x[2] = code.at + 0x40;
        let stop = super::blocks(&mut s, &mut cache);
        assert!(matches!(stop, CpuStopReason::Syscall { .. }), "{stop:?}");
        assert_eq!(s.regs.x[0], 2, "compile {compile}");
    }
}

/// A store that runs off the end of its page, in a loop that is compiled by then: the
/// registers and the pc are those of the instruction that faulted.
#[test]
fn compiled_fault_is_exact() {
    let words = [
        0xf800_8420, // str x0, [x1], #8
        0x9100_0400, // add x0, x0, #1
        0x17ff_fffe, // b .-8
    ];
    let data = Pages::new(4096, PAGE_READWRITE);
    for compile in [false, true] {
        let (code, mut s, mut cache) = program(&words, &[(1, data.at)], compile);
        let stop = super::blocks(&mut s, &mut cache);
        assert_eq!(
            stop,
            CpuStopReason::Fault {
                code: 0xC000_0005,
                addr: data.at + 4096,
                access: 1,
                rip: code.at
            }
        );
        assert_eq!(
            (s.regs.x[0], s.regs.x[1], s.regs.pc),
            (512, data.at + 4096, code.at)
        );
    }
}

/// Loops that never leave compiled code on their own still stop for `interrupt`.
#[test]
fn compiled_loops_can_be_interrupted() {
    for words in [
        &[0x1400_0000u32][..],              // b .
        &[0x1000_0001, 0xd61f_0020][..],    // adr x1, .; br x1
        &[0x9100_0400, 0xb5ff_ffe0, 0][..], // add x0, x0, #1; cbnz x0, .-4
    ] {
        let (_code, mut s, mut cache) = program(words, &[], true);
        let state = &*s as *const State as usize;
        // again if it came before anything was compiled (a busy machine)
        while !cache.blocks.iter().any(|b| b.code != 0) {
            let other = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                // SAFETY: `s` lives until this thread is joined; only its atomics are touched.
                unsafe { (*(state as *const State)).interrupt() };
            });
            let stop = super::blocks(&mut s, &mut cache);
            other.join().unwrap();
            assert_eq!(stop, CpuStopReason::Interrupted);
        }
    }
}

#[test]
fn only_executable_pages_are_run() {
    super::activate();
    crate::cpu::install_handler();
    let mut page = Pages::new(4096, PAGE_READWRITE);
    let protect = |to: u32| {
        let mut old = 0;
        // SAFETY: the page of this test.
        assert!(unsafe { VirtualProtect(page.at as _, 4096, to, &mut old) } != 0);
    };
    for (how, may) in [
        (PAGE_READWRITE, false),
        (PAGE_EXECUTE_READ, true),
        (PAGE_READONLY, false),
        (PAGE_EXECUTE_READWRITE, true),
        (PAGE_NOACCESS, false),
    ] {
        protect(how);
        assert_eq!(super::executable(page.at + 8), may, "{how:#x}");
    }
    // and a page nobody has touched
    protect(PAGE_READWRITE);
    page.bytes()[0] = 0;
    let fresh = Pages::new(4096, PAGE_EXECUTE_READ);
    assert!(super::executable(fresh.at));
}

/// One thread changes a function over and over while another calls it: after ISB the caller
/// runs code at least as new as the number it read before, and the blocks of the loop around
/// the call, on the same page, stay.
#[test]
fn code_changed_by_another_thread() {
    const LAST: u32 = 2000;
    let mut words = vec![
        0x88df_fca6, // ldar w6, [x5]
        0xd503_3fdf, // isb
        0x9400_000e, // bl f
        0x6b06_001f, // cmp w0, w6
        0x5400_0083, // b.lo fail
        0x6b07_00df, // cmp w6, w7
        0x54ff_ff41, // b.ne loop
        0xd400_0001, // svc #0
        0x9280_0000, // fail: mov x0, #-1
        0xd400_0001, // svc #0
    ];
    words.resize(16, 0);
    words.extend([0x5280_0000, 0xd65f_03c0]); // f: mov w0, #0; ret
    for compile in [false, true] {
        let flag = std::sync::atomic::AtomicU32::new(0);
        let (code, mut s, mut cache) = program(&words, &[(7, LAST as u64)], compile);
        s.regs.x[5] = flag.as_ptr() as u64;
        let f = code.at + 0x40;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for k in 1..=LAST {
                    // SAFETY: the first word of f, in the page of `code`.
                    let insn = unsafe { &*(f as *const std::sync::atomic::AtomicU32) };
                    insn.store(0x5280_0000 | k << 5, Ordering::SeqCst); // mov w0, #k
                    super::invalidate(f, 64);
                    flag.store(k, Ordering::SeqCst);
                    for _ in 0..1000 {
                        std::hint::spin_loop();
                    }
                }
            });
            let stop = super::blocks(&mut s, &mut cache);
            assert!(matches!(stop, CpuStopReason::Syscall { .. }), "{stop:?}");
        });
        assert_eq!(s.regs.x[0], LAST as u64, "compile {compile}");
        let around = cache.map[&code.at];
        assert_eq!(cache.blocks[around as usize].code != 0, compile);
    }
}

/// A full buffer says so, and is as good as new after `clear`.
#[test]
fn compiled_code_is_thrown_away_when_full() {
    let block = [decode::decode(0x9100_0400); 64]; // add x0, x0, #1
    let mut jit = jit::Jit::new().unwrap();
    let mut pc = 0;
    while jit.compile(&block, pc).is_some() {
        pc += 0x100;
        assert!(pc < 0x100 << 20, "the buffer never fills");
    }
    jit.clear();
    let code = jit.compile(&block, pc).unwrap();
    let mut r = Regs::default();
    let changes = super::CHANGES.load(Ordering::SeqCst);
    assert_eq!(
        jit.run(&mut r, &AtomicBool::new(false), changes, pc, code),
        None
    );
    assert_eq!((r.x[0], r.pc), (64, pc + 0x100));
}

/// Registers and their fields, to vary in a form.
const RD_RN: u32 = 0x3ff;
const RD_RN_RM: u32 = 0x001f_03ff;
const Q: u32 = 1 << 30;
const U: u32 = 1 << 29;
const SF: u32 = 1 << 31;
/// ptype of scalar FP: single or double.
const D: u32 = 1 << 22;
const SIZE: u32 = 3 << 22;
const VEC: u32 = Q | SIZE | RD_RN_RM;

/// Every instruction that jit/*.rs has a form for: a word and the bits to vary in it.
#[rustfmt::skip]
const FORMS: &[(&str, u32, u32)] = &[
    ("fmul", 0x1e20_0800, D | RD_RN_RM), ("fdiv", 0x1e20_1800, D | RD_RN_RM),
    ("fadd", 0x1e20_2800, D | RD_RN_RM), ("fsub", 0x1e20_3800, D | RD_RN_RM),
    ("fmax", 0x1e20_4800, D | RD_RN_RM), ("fmin", 0x1e20_5800, D | RD_RN_RM),
    ("fmaxnm", 0x1e20_6800, D | RD_RN_RM), ("fminnm", 0x1e20_7800, D | RD_RN_RM),
    ("fnmul", 0x1e20_8800, D | RD_RN_RM),
    ("fmov", 0x1e20_4000, D | RD_RN), ("fabs", 0x1e20_c000, D | RD_RN),
    ("fneg", 0x1e21_4000, D | RD_RN), ("fsqrt", 0x1e21_c000, D | RD_RN),
    ("fcvt s,d", 0x1e62_4000, RD_RN), ("fcvt d,s", 0x1e22_c000, RD_RN),
    ("frintn", 0x1e24_4000, D | RD_RN), ("frintp", 0x1e24_c000, D | RD_RN),
    ("frintm", 0x1e25_4000, D | RD_RN), ("frintz", 0x1e25_c000, D | RD_RN),
    ("frintx", 0x1e27_4000, D | RD_RN), ("frinti", 0x1e27_c000, D | RD_RN),
    ("fcsel", 0x1e20_0c00, D | RD_RN_RM | 0xf000),
    ("fccmp", 0x1e20_0400, D | 0x001f_03e0 | 0xf01f),
    ("fcmp", 0x1e20_2000, D | 0x001f_03e0 | 0x10), ("fcmp #0", 0x1e20_2008, D | 0x3e0 | 0x10),
    ("fmov #", 0x1e20_1000, D | 0x001f_e01f),
    ("fmadd", 0x1f00_0000, D | 0x003f_ffff),
    ("scvtf", 0x1e22_0000, SF | D | RD_RN), ("ucvtf", 0x1e23_0000, SF | D | RD_RN),
    ("cvtf fixed", 0x1e02_0000, SF | D | 0x0001_fc00 | RD_RN),
    ("fcvtns", 0x1e20_0000, SF | D | RD_RN), ("fcvtnu", 0x1e21_0000, SF | D | RD_RN),
    ("fcvtps", 0x1e28_0000, SF | D | RD_RN), ("fcvtpu", 0x1e29_0000, SF | D | RD_RN),
    ("fcvtms", 0x1e30_0000, SF | D | RD_RN), ("fcvtmu", 0x1e31_0000, SF | D | RD_RN),
    ("fcvtzs", 0x1e38_0000, SF | D | RD_RN), ("fcvtzu", 0x1e39_0000, SF | D | RD_RN),
    ("fmov w,s", 0x1e26_0000, RD_RN), ("fmov s,w", 0x1e27_0000, RD_RN),
    ("fmov x,d", 0x9e66_0000, RD_RN), ("fmov d,x", 0x9e67_0000, RD_RN),
    ("fmov x,v1", 0x9eae_0000, RD_RN), ("fmov v1,x", 0x9eaf_0000, RD_RN),
    ("udiv", 0x1ac0_0800, SF | RD_RN_RM), ("sdiv", 0x1ac0_0c00, SF | RD_RN_RM),
    ("rbit", 0x5ac0_0000, SF | RD_RN), ("rev16", 0x5ac0_0400, SF | RD_RN),
    ("rev32", 0x5ac0_0800, SF | RD_RN), ("rev64", 0xdac0_0c00, RD_RN),
    ("clz", 0x5ac0_1000, SF | RD_RN),
    ("dc zva", 0xd50b_7420, 0x1f), ("clrex", 0xd503_3f5f, 0),
    ("ldar", 0x08df_fc00, 3 << 30 | RD_RN), ("stlr", 0x089f_fc00, 3 << 30 | RD_RN),
    ("ldxr", 0x085f_7c00, 3 << 30 | 0x8000 | RD_RN),
    ("stxr", 0x0800_7c00, 3 << 30 | 0x8000 | RD_RN_RM),
    ("logical", 0x0e20_1c00, VEC | U), ("cmgt", 0x0e20_3400, VEC | U),
    ("cmge", 0x0e20_3c00, VEC | U), ("add sub", 0x0e20_8400, VEC | U),
    ("cmtst cmeq", 0x0e20_8c00, VEC | U), ("max", 0x0e20_6400, VEC | U),
    ("min", 0x0e20_6c00, VEC | U), ("mul", 0x0e20_9c00, VEC),
    ("maxp", 0x0e20_a400, VEC | U), ("minp", 0x0e20_ac00, VEC | U),
    ("addp", 0x0e20_bc00, VEC),
    ("add sub d", 0x5ee0_8400, U | RD_RN_RM), ("cmeq d", 0x5ee0_8c00, U | RD_RN_RM),
    ("cmgt d", 0x5ee0_3400, U | RD_RN_RM), ("cmge d", 0x5ee0_3c00, U | RD_RN_RM),
    ("rev64 v", 0x0e20_0800, Q | SIZE | U | RD_RN), ("rev16 v", 0x0e20_1800, Q | SIZE | RD_RN),
    ("not", 0x2e20_5800, Q | RD_RN),
    ("cmgt0 cmge0", 0x0e20_8800, Q | SIZE | U | RD_RN),
    ("cmeq0 cmle0", 0x0e20_9800, Q | SIZE | U | RD_RN),
    ("cmlt0", 0x0e20_a800, Q | SIZE | RD_RN), ("abs neg", 0x0e20_b800, Q | SIZE | U | RD_RN),
    ("cmp0 d", 0x5ee0_9800, U | RD_RN), ("abs neg d", 0x5ee0_b800, U | RD_RN),
    ("xtn", 0x0e21_2800, Q | SIZE | RD_RN),
    ("dup element", 0x0e00_0400, Q | 0x001f_0000 | RD_RN),
    ("dup general", 0x0e00_0c00, Q | 0x001f_0000 | RD_RN),
    ("ins general", 0x4e00_1c00, 0x001f_0000 | RD_RN),
    ("ins element", 0x6e00_0400, 0x001f_7800 | RD_RN),
    ("smov", 0x0e00_2c00, Q | 0x001f_0000 | RD_RN), ("umov", 0x0e00_3c00, Q | 0x001f_0000 | RD_RN),
    ("dup scalar", 0x5e00_0400, 0x001f_0000 | RD_RN),
    ("uzp1", 0x0e00_1800, VEC), ("uzp2", 0x0e00_5800, VEC),
    ("zip1", 0x0e00_3800, VEC), ("zip2", 0x0e00_7800, VEC),
    ("ext", 0x2e00_0000, Q | RD_RN_RM | 0x7800), ("tbl", 0x0e00_0000, Q | RD_RN_RM),
    ("movi", 0x0f00_0400, Q | U | 0x0007_f3ff),
    ("sshr", 0x0f00_0400, Q | U | 0x007f_0000 | RD_RN),
    ("ssra", 0x0f00_1400, Q | U | 0x007f_0000 | RD_RN),
    ("shl", 0x0f00_5400, Q | 0x007f_0000 | RD_RN),
    ("shrn", 0x0f00_8400, Q | 0x007f_0000 | RD_RN),
    ("sshll", 0x0f00_a400, Q | U | 0x007f_0000 | RD_RN),
    ("shr d", 0x5f40_0400, U | 0x003f_0000 | RD_RN), ("shl d", 0x5f40_5400, 0x003f_0000 | RD_RN),
    ("ld1 st1", 0x0c00_0000, Q | 0x0040_fc00 | RD_RN),
    ("ld1 st1 post", 0x0c80_0000, Q | 0x005f_fc00 | RD_RN),
    ("ld1 lane", 0x0d00_0000, Q | 0x0060_fc00 | RD_RN),
    ("ld1 lane post", 0x0d80_0000, Q | 0x007f_fc00 | RD_RN),
];

/// Bits that floating point treats apart, and whole numbers near the ends of the integers.
fn special(rng: &mut Rng, d: bool) -> u64 {
    const NUMBERS: [f64; 22] = [
        0.0,
        1.0,
        0.5,
        1.5,
        2.5,
        3.0,
        7.25,
        100.0,
        1e10,
        1e300,
        1e-300,
        2147483647.0,
        2147483647.5,
        2147483648.0,
        2147483648.5,
        4294967295.5,
        4294967296.0,
        9223372036854775807.0,
        18446744073709551615.0,
        2147483649.0,
        1e-40,
        f64::INFINITY,
    ];
    let sign = (rng.next() & 1) << if d { 63 } else { 31 };
    let pick = rng.next();
    let v = match pick % 6 {
        0 => {
            let n = NUMBERS[rng.next() as usize % NUMBERS.len()];
            if d {
                n.to_bits()
            } else {
                (n as f32).to_bits() as u64
            }
        }
        // NaNs, quiet and signalling, with a payload
        1 if d => 0x7ff0_0000_0000_0000 | (rng.next() & 0x000f_ffff_ffff_ffff) | 1,
        1 => 0x7f80_0000 | (rng.next() & 0x007f_ffff) | 1,
        // denormals
        2 if d => rng.next() & 0x000f_ffff_ffff_ffff,
        2 => rng.next() & 0x007f_ffff,
        3 => {
            let n = (rng.next() % 64) as f64 / 8.0;
            if d {
                n.to_bits()
            } else {
                (n as f32).to_bits() as u64
            }
        }
        _ => rng.next() & if d { !0 } else { 0xffff_ffff },
    };
    if pick % 6 < 4 { v ^ sign } else { v }
}

#[test]
fn compiled_forms_do_what_the_interpreter_does() {
    super::activate();
    crate::cpu::install_handler();
    let host = super::mxcsr_get();
    let mut pages = Pages::new(1 << 13, PAGE_READWRITE);
    let mut jit = jit::Jit::new().unwrap();
    let kick = AtomicBool::new(false);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut bad = Vec::new();
    for &(name, base, vary) in FORMS {
        let mut native = 0;
        for _ in 0..if vary == 0 { 100 } else { 3000 } {
            let word = base | (rng.next() as u32 & vary);
            let insn = decode::decode(word);
            if insn.op == Op::Undef {
                continue;
            }
            let block = [insn];
            let mut r = Regs::default();
            for k in (0..32).chain([33]) {
                r.x[k] = match rng.next() % 4 {
                    0 => special(&mut rng, true),
                    1 => special(&mut rng, false),
                    _ => rng.value(),
                };
            }
            for v in &mut r.v {
                let lane = |rng: &mut Rng| match rng.next() % 4 {
                    0 => special(rng, true),
                    1 => special(rng, false) | special(rng, false) << 32,
                    2 => rng.value(),
                    // bytes that are often equal or at an end
                    _ => (0..8).fold(0, |a, k| {
                        a | [0, 1, 0x7f, 0x80, 0xff, 0x10][rng.next() as usize % 6] << (8 * k)
                    }),
                };
                *v = lane(&mut rng) as u128 | (lane(&mut rng) as u128) << 64;
            }
            // often equal operands, for the comparisons and the zeros of min and max
            if rng.next().is_multiple_of(8) {
                r.v[(word >> 16 & 31) as usize] = r.v[(word >> 5 & 31) as usize];
            }
            r.nzcv = rng.next() as u32 & 15;
            // rounding mode, default NaN, flush to zero
            r.fpcr = (rng.next() as u32 & 0x1f) << 22 & 0x07c0_0000;
            let pc = 0x40_0000 + (rng.next() % 0x1000) * 4;
            // an address for what reaches memory, some near the end of a page or of all
            let mut at = pages.at + 64 + rng.next() % (pages.len as u64 - 256);
            if rng.next().is_multiple_of(4) {
                let end = [4096, pages.len as u64][rng.next() as usize % 2];
                at = pages.at + end - rng.next() % 80;
            }
            if rng.next().is_multiple_of(2) {
                at &= !15;
            }
            let memory = matches!(
                insn.op,
                Op::Ldar | Op::Stlr | Op::Ldxr | Op::Stxr | Op::SimdMulti | Op::SimdSingle
            );
            if memory || insn.op == Op::DcZva {
                r.x[(if insn.op == Op::DcZva {
                    word & 31
                } else {
                    word >> 5 & 31
                }) as usize] = at;
            }
            for b in pages.bytes().chunks_mut(8) {
                b.copy_from_slice(&rng.next().to_le_bytes());
            }
            // a monitor that is open, or set on this address or another
            if insn.op == Op::Stxr && !rng.next().is_multiple_of(4) {
                r.excl_addr = at + if rng.next().is_multiple_of(8) { 8 } else { 0 };
                r.excl_len = if rng.next().is_multiple_of(8) {
                    4
                } else {
                    insn.size as u32
                };
                let off = (at - pages.at) as usize;
                if off + 8 <= pages.len && !rng.next().is_multiple_of(4) {
                    let mut b = [0; 8];
                    b[..insn.size as usize]
                        .copy_from_slice(&pages.bytes()[off..off + insn.size as usize]);
                    r.excl_val = u64::from_le_bytes(b) as u128;
                }
            }
            let before = pages.bytes().to_vec();
            let fpcr = r.fpcr;
            let flags = |r: &mut Regs| {
                r.fpsr |= fp::flags_of(super::mxcsr_get());
                super::mxcsr_set(host);
            };

            let mut one = r.clone();
            super::mxcsr_set(fp::mxcsr(fpcr));
            let stop_one = super::one_block(&mut one, &block, pc);
            flags(&mut one);
            let after = pages.bytes().to_vec();
            pages.bytes().copy_from_slice(&before);

            jit.clear();
            let helped = jit::HELPED.get();
            let code = jit.compile(&block, pc).unwrap();
            native += (jit::HELPED.get() == helped) as u32;
            let mut two = r.clone();
            super::mxcsr_set(fp::mxcsr(fpcr));
            let changes = super::CHANGES.load(Ordering::SeqCst);
            let stop_two = jit.run(&mut two, &kick, changes, pc, code);
            flags(&mut two);

            let same = stop_one == stop_two
                && one.save() == two.save()
                && (one.excl_addr, one.excl_len, one.excl_val)
                    == (two.excl_addr, two.excl_len, two.excl_val)
                && after == pages.bytes();
            if !same {
                let (rn, rm, rd) = (word >> 5 & 31, word >> 16 & 31, word & 31);
                let regs = |r: &Regs| {
                    let k = rd as usize;
                    format!(
                        "v{:032x} x{:x} nzcv {} fpsr {:x}",
                        r.v[k], r.x[k], r.nzcv, r.fpsr
                    )
                };
                bad.push(format!(
                    "{name} {word:#010x} fpcr {fpcr:#x}\n  n {:032x} x {:x}\n  m {:032x} x {:x}\n  \
                     d {:032x}\n  want {} {stop_one:?}\n  got  {} {stop_two:?}",
                    r.v[rn as usize],
                    r.x[rn as usize],
                    r.v[rm as usize],
                    r.x[rm as usize],
                    r.v[rd as usize],
                    regs(&one),
                    regs(&two),
                ));
                break;
            }
        }
        // FMA needs the host's, the rest what every CPU that Windows 11 runs on has
        if native < 100 {
            bad.push(format!("{name}: only {native} cases compiled"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Flags that only the guest's operation raises, and an unsigned zero that is positive.
#[test]
fn no_flags_from_the_host_s_own_instructions() {
    let host = super::mxcsr_get();
    let run = |word: u32, fpcr: u32, x1: u64, d1: u64| {
        let mut r = Regs {
            fpcr,
            ..Default::default()
        };
        r.x[1] = x1;
        (r.v[1], r.v[2]) = (d1 as u128, d1 as u128);
        super::mxcsr_set(fp::mxcsr(fpcr));
        step(&mut r, word);
        let flags = fp::flags_of(super::mxcsr_get()) | r.fpsr;
        super::mxcsr_set(host);
        (r.x[0], r.v[0] as u64, flags)
    };
    // fmul d0, d1, d2 of doubles whose low halves look like signalling NaNs
    let d = 0x3ff0_0000_7f80_0001;
    assert_eq!(run(0x1e62_0820, 0, 0, d).2 & fp::IOC, 0);
    // fcvtzu x0, d1 of 1.0 is exact
    assert_eq!(run(0x9e79_0020, 0, 0, 1.0f64.to_bits()), (1, 0, 0));
    // ucvtf d0, x1 of zero, rounding down
    assert_eq!(run(0x9e63_0020, 2 << 22, 0, 0).1, 0);
}
