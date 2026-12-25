//! Classic BPF as socket filters use it (SO_ATTACH_FILTER): big-endian loads of a packet.
//! seccomp.rs has its own, which loads words of its own record only.
//! shortcut: no ancillary or negative offsets (SO_BPF_EXTENSIONS says 0: libpcap asks for none).
use crate::R;
use engine_abi::errno::*;

/// BPF_MAXINSNS
pub(crate) const MOST: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// The `struct sock_filter`s of `b`, checked as Linux's bpf_check_classic does.
pub(crate) fn parse(b: &[u8]) -> R<Vec<Insn>> {
    let (words, rest) = b.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(EINVAL);
    }
    let p: Vec<Insn> = words
        .iter()
        .map(|c| Insn {
            code: u16::from_le_bytes([c[0], c[1]]),
            jt: c[2],
            jf: c[3],
            k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect();
    let returns = p.last().is_some_and(|i| matches!(i.code, 0x06 | 0x16));
    if p.len() > MOST || !returns {
        return Err(EINVAL);
    }
    let fine = p.iter().enumerate().all(|(pc, i)| {
        let inside = |off: usize| off < p.len() - pc - 1;
        match i.code {
            0x20 | 0x28 | 0x30 => (i.k as i32) >= 0, // LD W, H, B ABS
            0x40 | 0x48 | 0x50 | 0xb1 => true,       // LD IND, LDX MSH
            0x00 | 0x01 | 0x80 | 0x81 | 0x07 | 0x87 => true, // IMM, LEN, TAX, TXA
            0x60 | 0x61 | 0x02 | 0x03 => i.k < 16,   // LD/LDX MEM, ST, STX
            0x34 | 0x94 => i.k != 0,                 // DIV, MOD K
            0x64 | 0x74 => i.k < 32,                 // LSH, RSH K
            0x04 | 0x14 | 0x24 | 0x44 | 0x54 | 0x84 | 0xa4 => true,
            0x0c | 0x1c | 0x2c | 0x3c | 0x4c | 0x5c | 0x6c | 0x7c | 0x9c | 0xac => true,
            0x05 => inside(i.k as usize),
            0x15 | 0x25 | 0x35 | 0x45 | 0x1d | 0x2d | 0x3d | 0x4d => {
                inside(i.jt as usize) && inside(i.jf as usize)
            }
            0x06 | 0x16 => true,
            _ => false,
        }
    });
    if fine { Ok(p) } else { Err(EINVAL) }
}

/// How many bytes of `packet` the checked program keeps; 0 = none.
pub(crate) fn run(p: &[Insn], packet: &[u8]) -> u32 {
    let (mut a, mut x, mut mem) = (0u32, 0u32, [0u32; 16]);
    let len = packet.len() as u32;
    let load = |at: u64, size: usize| -> Option<u32> {
        let at = usize::try_from(at).ok()?;
        let b = packet.get(at..at.checked_add(size)?)?;
        Some(b.iter().fold(0, |v, &b| v << 8 | b as u32))
    };
    let mut pc = 0;
    while let Some(&i) = p.get(pc) {
        pc += 1;
        let src = if i.code & 0x08 != 0 { x } else { i.k };
        let k = i.k as u64;
        let size = match i.code & 0x18 {
            0x00 => 4,
            0x08 => 2,
            _ => 1,
        };
        let slot = i.k as usize % 16;
        match i.code & 7 {
            0 => {
                a = match i.code & 0xe0 {
                    0x00 => i.k,
                    0x60 => mem[slot],
                    0x80 => len,
                    mode => {
                        let from = if mode == 0x40 { x as u64 } else { 0 };
                        match load(from + k, size) {
                            Some(v) => v,
                            None => return 0,
                        }
                    }
                }
            }
            1 => {
                x = match i.code & 0xe0 {
                    0x00 => i.k,
                    0x60 => mem[slot],
                    0x80 => len,
                    _ => match load(k, 1) {
                        Some(v) => 4 * (v & 0xf),
                        None => return 0,
                    },
                }
            }
            2 => mem[slot] = a,
            3 => mem[slot] = x,
            4 => {
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    0x30 if src == 0 => return 0,
                    0x30 => a / src,
                    0x40 => a | src,
                    0x50 => a & src,
                    0x60 => a.checked_shl(src).unwrap_or(0),
                    0x70 => a.checked_shr(src).unwrap_or(0),
                    0x80 => a.wrapping_neg(),
                    0x90 if src == 0 => return 0,
                    0x90 => a % src,
                    _ => a ^ src,
                }
            }
            5 => {
                let t = match i.code & 0xf0 {
                    0x00 => {
                        pc += i.k as usize;
                        continue;
                    }
                    0x10 => a == src,
                    0x20 => a > src,
                    0x30 => a >= src,
                    _ => a & src != 0,
                };
                pc += usize::from(if t { i.jt } else { i.jf });
            }
            6 => return if i.code & 0x18 == 0x10 { a } else { i.k },
            _ if i.code & 0xf8 == 0 => x = a, // TAX
            _ => a = x,                       // TXA
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::Segment;
    use std::net::Ipv4Addr;

    fn bytes(p: &[(u16, u8, u8, u32)]) -> Vec<u8> {
        p.iter()
            .flat_map(|&(code, jt, jf, k)| {
                let c = code.to_le_bytes();
                [&[c[0], c[1], jt, jf][..], &k.to_le_bytes()].concat()
            })
            .collect()
    }

    /// `tcpdump -d 'tcp port 8000'` of libpcap 1.10.4, as it attaches it.
    const TCP_PORT_8000: [(u16, u8, u8, u32); 20] = [
        (0x28, 0, 0, 12),
        (0x15, 0, 6, 0x86dd),
        (0x30, 0, 0, 20),
        (0x15, 0, 15, 6),
        (0x28, 0, 0, 54),
        (0x15, 12, 0, 8000),
        (0x28, 0, 0, 56),
        (0x15, 10, 11, 8000),
        (0x15, 0, 10, 0x800),
        (0x30, 0, 0, 23),
        (0x15, 0, 8, 6),
        (0x28, 0, 0, 20),
        (0x45, 6, 0, 0x1fff),
        (0xb1, 0, 0, 14),
        (0x48, 0, 0, 14),
        (0x15, 2, 0, 8000),
        (0x48, 0, 0, 16),
        (0x15, 0, 1, 8000),
        (0x06, 0, 0, 0x40000),
        (0x06, 0, 0, 0),
    ];

    #[test]
    fn what_tcpdump_attaches() {
        let p = parse(&bytes(&TCP_PORT_8000)).unwrap();
        let frame = |from, to| {
            let mut f = Vec::new();
            Segment {
                from: (Ipv4Addr::LOCALHOST, from),
                to: (Ipv4Addr::LOCALHOST, to),
                seq: 1,
                ack: 1,
                flags: 0x10,
                window: 64,
                options: &[],
                data: b"",
            }
            .frame(1, &mut f);
            f
        };
        assert_eq!(run(&p, &frame(40000, 8000)), 0x40000);
        assert_eq!(run(&p, &frame(8000, 40000)), 0x40000);
        assert_eq!(run(&p, &frame(40000, 8001)), 0);
        assert_eq!(run(&p, &frame(40000, 8000)[..30]), 0, "cut off");
    }

    #[test]
    fn refuses_what_linux_refuses() {
        let bad = |p: &[(u16, u8, u8, u32)]| parse(&bytes(p)).is_err();
        assert!(bad(&[]));
        assert!(bad(&[(0x28, 0, 0, 12)]), "no return");
        assert!(bad(&[(0x15, 1, 0, 0), (0x06, 0, 0, 0)]), "jumps out");
        assert!(bad(&[(0x05, 0, 0, u32::MAX), (0x06, 0, 0, 0)]));
        assert!(bad(&[(0x34, 0, 0, 0), (0x06, 0, 0, 0)]), "divides by 0");
        assert!(bad(&[(0x02, 0, 0, 16), (0x06, 0, 0, 0)]), "memory");
        assert!(bad(&[(0x20, 0, 0, 0xffff_f000), (0x06, 0, 0, 0)]));
        let p = parse(&bytes(&[(0x40, 0, 0, u32::MAX), (0x16, 0, 0, 0)])).unwrap();
        assert_eq!(run(&p, &[1, 2, 3]), 0, "no overflow");
    }
}
