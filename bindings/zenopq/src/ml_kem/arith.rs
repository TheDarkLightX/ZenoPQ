//! Coefficients stay in [0, 3329) in both polynomial domains.
use super::super::sponge::{shake128, shake256};
use zeroize::Zeroizing;

pub(super) type Poly = [u16; 256];
pub(super) const Q: u32 = 3329;
pub(super) const PACKED: usize = 384;

// floor(2^32/q) yields a quotient at most one short for every u32.
// Its remainder is in [0, 2q), so the high bit detects borrowing.
#[inline(always)]
fn div_q(a: u32) -> u32 {
    const RECIPROCAL: u64 = (1u64 << 32) / Q as u64;
    let approx = ((a as u64 * RECIPROCAL) >> 32) as u32;
    let r = a - approx * Q;
    approx + ((Q - 1).wrapping_sub(r) >> 31)
}

#[inline(always)]
fn reduce(a: u32) -> u16 {
    (a - Q * div_q(a)) as u16
}

#[inline(always)]
fn fold(a: u32) -> u16 {
    // Input is below 2q. Subtract q and add it back only on borrow.
    let x = a.wrapping_sub(Q);
    x.wrapping_add((x >> 31) * Q) as u16
}

#[inline(always)]
pub(super) fn add(a: u16, b: u16) -> u16 {
    fold(a as u32 + b as u32)
}

#[inline(always)]
pub(super) fn sub(a: u16, b: u16) -> u16 {
    fold(a as u32 + Q - b as u32)
}

#[inline(always)]
fn mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

const fn roots(odd: bool) -> [u16; 128] {
    let mut table = [0; 128];
    let mut i = 0;
    while i < 128 {
        let e = (i as u8).reverse_bits() as u32 >> 1;
        let mut exponent = if odd { 2 * e + 1 } else { e };
        let mut x = 1u32;
        while exponent > 0 {
            x = x * 17 % Q;
            exponent -= 1;
        }
        table[i] = x as u16;
        i += 1;
    }
    table
}

const ZETA: [u16; 128] = roots(false);
const GAMMA: [u16; 128] = roots(true);

pub(super) fn ntt(a: &mut Poly) {
    let mut root = 1;
    let mut span = 128;
    while span >= 2 {
        for group in a.chunks_exact_mut(2 * span) {
            let z = ZETA[root];
            root += 1;
            let (lo, hi) = group.split_at_mut(span);
            for (x, y) in lo.iter_mut().zip(hi) {
                let t = mul(z, *y);
                *y = sub(*x, t);
                *x = add(*x, t);
            }
        }
        span /= 2;
    }
}

pub(super) fn inv_ntt(a: &mut Poly) {
    let mut root = 127;
    let mut span = 2;
    while span <= 128 {
        for group in a.chunks_exact_mut(2 * span) {
            let z = ZETA[root];
            root -= 1;
            let (lo, hi) = group.split_at_mut(span);
            for (x, y) in lo.iter_mut().zip(hi) {
                let t = *x;
                *x = add(t, *y);
                *y = mul(z, sub(*y, t));
            }
        }
        span *= 2;
    }
    for x in a {
        *x = mul(*x, 3303); // inverse of 128 mod q
    }
}

/// Sum of up to four products in the transformed domain. At each
/// coordinate pair multiplication is modulo X² - gamma. Each accumulator
/// stays below 8 * 3329². Reduce once after the vector contraction.
pub(super) fn dot(out: &mut Poly, lhs: &[Poly], rhs: &[Poly]) {
    debug_assert_eq!(lhs.len(), rhs.len());
    debug_assert!(lhs.len() <= 4);
    let mut acc = Zeroizing::new([0u32; 256]);
    for (a, b) in lhs.iter().zip(rhs) {
        for (i, &g) in GAMMA.iter().enumerate() {
            let j = 2 * i;
            acc[j] += a[j] as u32 * b[j] as u32 + mul(g, a[j + 1]) as u32 * b[j + 1] as u32;
            acc[j + 1] += a[j] as u32 * b[j + 1] as u32 + a[j + 1] as u32 * b[j] as u32;
        }
    }
    for (c, &x) in out.iter_mut().zip(acc.iter()) {
        *c = reduce(x);
    }
}

/// Public matrix in row-major order. FIPS 203 indexes A[i,j] by (j,i).
pub(super) fn matrix(seed: &[u8], k: usize, transpose: bool) -> Vec<Poly> {
    let mut result = vec![[0; 256]; k * k];
    for (index, poly) in result.iter_mut().enumerate() {
        let (i, j) = ((index / k) as u8, (index % k) as u8);
        let suffix = if transpose { [i, j] } else { [j, i] };
        let mut xof = shake128(&[seed, &suffix]);
        let mut used = 0;
        let mut buf = [0; 168];
        'fill: loop {
            xof.read(&mut buf);
            for triple in buf.chunks_exact(3) {
                for value in unpack_pair(triple) {
                    if value < Q as u16 {
                        poly[used] = value;
                        used += 1;
                        if used == 256 {
                            break 'fill;
                        }
                    }
                }
            }
        }
    }
    result
}

pub(super) fn noise(poly: &mut Poly, seed: &[u8], nonce: usize) {
    let mut bytes = Zeroizing::new([0; 128]);
    shake256(&[seed, &[nonce as u8]]).read(&mut *bytes);
    for (&x, pair) in bytes.iter().zip(poly.chunks_exact_mut(2)) {
        // CBD(2) consumes four bits per coefficient.
        let counts = (x & 0x55) + ((x >> 1) & 0x55);
        pair[0] = sub((counts & 3) as u16, ((counts >> 2) & 3) as u16);
        pair[1] = sub(((counts >> 4) & 3) as u16, (counts >> 6) as u16);
    }
}

#[inline]
pub(super) fn unpack_pair(bytes: &[u8]) -> [u16; 2] {
    let y = bytes[1] as u16;
    [
        bytes[0] as u16 | (y & 15) << 8,
        y >> 4 | (bytes[2] as u16) << 4,
    ]
}

pub(super) fn decode_vector(words: &mut [Poly], bytes: &[u8]) {
    debug_assert_eq!(words.len() * PACKED, bytes.len());
    for (p, block) in words.iter_mut().zip(bytes.chunks_exact(PACKED)) {
        for (pair, packed) in p.chunks_exact_mut(2).zip(block.chunks_exact(3)) {
            let [x, y] = unpack_pair(packed);
            pair[0] = fold(x as u32);
            pair[1] = fold(y as u32);
        }
    }
}

pub(super) fn encode_poly(bytes: &mut [u8], poly: &Poly) {
    debug_assert_eq!(bytes.len(), PACKED);
    for (dst, src) in bytes.chunks_exact_mut(3).zip(poly.chunks_exact(2)) {
        dst[0] = src[0] as u8;
        dst[1] = ((src[0] >> 8) | (src[1] << 4)) as u8;
        dst[2] = (src[1] >> 4) as u8;
    }
}

#[inline(always)]
fn quantize(x: u16, width: usize) -> u32 {
    div_q(((x as u32) << width) + Q / 2) & ((1 << width) - 1)
}

#[inline(always)]
fn expand(x: u32, width: usize) -> u16 {
    ((x * Q + (1 << (width - 1))) >> width) as u16
}

pub(super) fn compress(bytes: &mut [u8], poly: &Poly, width: usize) {
    debug_assert_eq!(bytes.len(), 32 * width);
    let mut acc = 0;
    let mut bits = 0;
    let mut dest = bytes.iter_mut();
    for &x in poly {
        acc |= quantize(x, width) << bits;
        bits += width;
        while bits >= 8 {
            *dest.next().unwrap() = acc as u8;
            bits -= 8;
            acc >>= 8;
        }
    }
}

pub(super) fn decompress(poly: &mut Poly, bytes: &[u8], width: usize) {
    debug_assert_eq!(bytes.len(), 32 * width);
    let mut acc = 0;
    let mut bits = 0;
    let mut source = bytes.iter();
    for x in poly {
        while bits < width {
            acc |= (*source.next().unwrap() as u32) << bits;
            bits += 8;
        }
        *x = expand(acc & ((1 << width) - 1), width);
        bits -= width;
        acc >>= width;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounded_residue_and_code_domains() {
        for width in [1, 4, 5, 10, 11] {
            let levels = 1u32 << width;
            for x in 0..Q {
                assert_eq!(
                    quantize(x as u16, width),
                    ((2 * x * levels + Q) / (2 * Q)) % levels
                );
            }
            for code in 0..levels {
                assert_eq!(
                    expand(code, width),
                    ((2 * Q * code + levels) / (2 * levels)) as u16
                );
                assert_eq!(quantize(expand(code, width), width), code);
            }
        }
        for a in [0, Q - 1, Q, Q + 1, 8 * Q * Q, u32::MAX] {
            assert_eq!(div_q(a), a / Q);
        }
        for x in 0..2 * Q {
            assert_eq!(fold(x), (x % Q) as u16);
        }
    }

    #[test]
    fn product_matches_direct_negacyclic_convolution() {
        let a: Poly = std::array::from_fn(|i| ((i * i + 17 * i + 3093) % Q as usize) as u16);
        let b: Poly = std::array::from_fn(|i| ((901 * i + 257) % Q as usize) as u16);
        let mut a_ntt = a;
        let mut b_ntt = b;
        ntt(&mut a_ntt);
        ntt(&mut b_ntt);
        let mut product = [0; 256];
        dot(&mut product, &[a_ntt], &[b_ntt]);
        inv_ntt(&mut product);
        inv_ntt(&mut a_ntt);
        assert_eq!(a_ntt, a);
        let mut direct = [0i64; 256];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let t = x as i64 * y as i64;
                if i + j < 256 {
                    direct[i + j] += t;
                } else {
                    direct[i + j - 256] -= t;
                }
            }
        }
        assert_eq!(product, direct.map(|x| x.rem_euclid(Q as i64) as u16));
    }
}
