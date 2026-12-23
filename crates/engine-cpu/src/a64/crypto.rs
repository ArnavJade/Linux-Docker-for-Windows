//! AES, SHA-1, SHA-256 and the 64-bit carry-less product, after the Arm ARM's pseudo code.
//! A V register is a u128; lane 0 is the low end.

/// The AES S-box and its inverse: inverse in GF(2^8), then the affine transform.
const fn sboxes() -> ([u8; 256], [u8; 256]) {
    let (mut s, mut inv) = ([0u8; 256], [0u8; 256]);
    let mut x = 0;
    while x < 256 {
        // x^254 is the inverse (and 0 stays 0)
        let (mut b, mut k) = (1u8, 0);
        while k < 254 {
            b = gmul(b, x as u8);
            k += 1;
        }
        let v =
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        s[x] = v;
        inv[v as usize] = x as u8;
        x += 1;
    }
    (s, inv)
}

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

const fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0x1b * (a >> 7))
}

static SBOX: ([u8; 256], [u8; 256]) = sboxes();

/// ShiftRows (or its inverse) and SubBytes; byte 4*c+r of the register is row r, column c.
fn shift_sub(v: u128, table: &[u8; 256], step: usize) -> u128 {
    let b = v.to_le_bytes();
    u128::from_le_bytes(std::array::from_fn(|i| {
        table[b[(i + step * (i % 4)) % 16] as usize]
    }))
}

pub fn aese(state: u128, key: u128) -> u128 {
    shift_sub(state ^ key, &SBOX.0, 4)
}

pub fn aesd(state: u128, key: u128) -> u128 {
    shift_sub(state ^ key, &SBOX.1, 12)
}

pub fn aesmc(v: u128) -> u128 {
    columns(v, |[a, b, c, d]| {
        let all = a ^ b ^ c ^ d;
        [
            a ^ all ^ xtime(a ^ b),
            b ^ all ^ xtime(b ^ c),
            c ^ all ^ xtime(c ^ d),
            d ^ all ^ xtime(d ^ a),
        ]
    })
}

pub fn aesimc(v: u128) -> u128 {
    // the inverse is MixColumns after this small one
    aesmc(columns(v, |[a, b, c, d]| {
        let (x, y) = (xtime(xtime(a ^ c)), xtime(xtime(b ^ d)));
        [a ^ x, b ^ y, c ^ x, d ^ y]
    }))
}

fn columns(v: u128, f: impl Fn([u8; 4]) -> [u8; 4]) -> u128 {
    (0..4).fold(0, |r, k| {
        let col = f(((v >> (32 * k)) as u32).to_le_bytes());
        r | (u32::from_le_bytes(col) as u128) << (32 * k)
    })
}

fn lanes(v: u128) -> [u32; 4] {
    std::array::from_fn(|k| (v >> (32 * k)) as u32)
}

fn join(l: [u32; 4]) -> u128 {
    (0..4).fold(0, |r, k| r | (l[k] as u128) << (32 * k))
}

/// SHA1C, SHA1P, SHA1M (`op` 0, 1, 2): four rounds on abcd with e and four w + k.
pub fn sha1(op: u32, abcd: u128, e: u32, wk: u128) -> u128 {
    let (mut x, mut y) = (lanes(abcd), e);
    for w in lanes(wk) {
        let [a, b, c, d] = x;
        let f = match op {
            0 => ((c ^ d) & b) ^ d,
            1 => b ^ c ^ d,
            _ => (b & c) | ((b | c) & d),
        };
        let t = y
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(f)
            .wrapping_add(w);
        (x, y) = ([t, a, b.rotate_left(30), c], d);
    }
    join(x)
}

pub fn sha1su0(d: u128, n: u128, m: u128) -> u128 {
    (d >> 64 | n << 64) ^ d ^ m
}

pub fn sha1su1(d: u128, n: u128) -> u128 {
    let t = lanes(d ^ (n >> 32));
    let mut r = t.map(|x| x.rotate_left(1));
    r[3] ^= t[0].rotate_left(2);
    join(r)
}

/// SHA256H and SHA256H2 are the two halves of this.
pub fn sha256(abcd: u128, efgh: u128, wk: u128) -> (u128, u128) {
    let (mut x, mut y) = (lanes(abcd), lanes(efgh));
    for w in lanes(wk) {
        let [a, b, c, d] = x;
        let [e, f, g, h] = y;
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t = h
            .wrapping_add(s1)
            .wrapping_add(((f ^ g) & e) ^ g)
            .wrapping_add(w);
        let top = t.wrapping_add(s0).wrapping_add((a & b) | ((a | b) & c));
        (x, y) = ([top, a, b, c], [d.wrapping_add(t), e, f, g]);
    }
    (join(x), join(y))
}

pub fn sha256su0(d: u128, n: u128) -> u128 {
    let (d, next) = (lanes(d), lanes(d >> 32 | n << 96));
    join(std::array::from_fn(|k| {
        let x = next[k];
        (x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)).wrapping_add(d[k])
    }))
}

pub fn sha256su1(d: u128, n: u128, m: u128) -> u128 {
    let (d, t0, m) = (lanes(d), lanes(n >> 32 | m << 96), lanes(m));
    let mut r = [0u32; 4];
    for k in 0..4 {
        let x = if k < 2 { m[k + 2] } else { r[k - 2] };
        r[k] = (x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10))
            .wrapping_add(d[k])
            .wrapping_add(t0[k]);
    }
    join(r)
}

/// The 127-bit carry-less product of two 64-bit values.
pub fn pmull64(x: u64, mut y: u64) -> u128 {
    let mut r = 0;
    while y != 0 {
        r ^= (x as u128) << y.trailing_zeros();
        y &= y - 1;
    }
    r
}
