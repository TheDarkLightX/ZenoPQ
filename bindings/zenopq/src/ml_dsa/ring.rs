//! Scalar NTT arithmetic with ordinary (non-Montgomery) residues.
use zeroize::Zeroizing;

pub(super) const N: usize = 256;
pub(super) type Poly = [i32; N];
pub(super) const Q: i32 = 8_380_417;
const N_INV: i32 = Q - (Q - 1) / N as i32;

const fn roots() -> Poly {
    let mut z = [0; N];
    let mut x = 1_i64;
    let mut i = 0;
    while i < N {
        z[(i as u8).reverse_bits() as usize] = x as i32;
        x = x * 1753 % (Q as i64);
        i += 1;
    }
    z
}

const ZETA: Poly = roots();

// u = a - b for canonical residues, or a small signed coefficient.
#[inline]
fn positive(u: i32) -> i32 {
    u + ((u >> 31) & Q)
}

#[inline]
pub(super) fn residue(x: i32) -> i32 {
    positive(x % Q)
}

#[inline]
pub(super) fn centered(x: i32) -> i32 {
    let r = residue(x);
    r - i32::from(r > Q / 2) * Q
}

#[inline]
fn mul(a: i32, b: i32) -> i32 {
    (i64::from(a) * i64::from(b) % i64::from(Q)) as i32
}

pub(super) fn ntt(a: &mut Poly) {
    for x in a.iter_mut() {
        *x = residue(*x);
    }
    let mut k = 1;
    let mut width = N / 2;
    while width > 0 {
        for pair in a.chunks_exact_mut(2 * width) {
            let z = ZETA[k];
            k += 1;
            let (left, right) = pair.split_at_mut(width);
            for (l, r) in left.iter_mut().zip(right) {
                let t = mul(z, *r);
                *r = positive(*l - t);
                *l = positive(*l + t - Q);
            }
        }
        width /= 2;
    }
}

pub(super) fn inverse(a: &mut Poly) {
    let mut k = N;
    let mut width = 1;
    while width < N {
        for pair in a.chunks_exact_mut(2 * width) {
            k -= 1;
            let z = Q - ZETA[k];
            let (left, right) = pair.split_at_mut(width);
            for (l, r) in left.iter_mut().zip(right) {
                let t = *l;
                *l = positive(t + *r - Q);
                *r = mul(z, positive(t - *r));
            }
        }
        width *= 2;
    }
    for x in a.iter_mut() {
        *x = mul(*x, N_INV);
    }
}

/// Multiply two NTT-domain polynomials and return canonical coefficients.
pub(super) fn product(a: &Poly, b: &Poly) -> Zeroizing<Poly> {
    let mut p = Zeroizing::new([0; N]);
    for i in 0..N {
        p[i] = mul(a[i], b[i]);
    }
    inverse(&mut p);
    p
}

/// One matrix row times a vector in the transform domain. At most seven
/// products of residues below 2^23 fit in 49 unsigned bits.
pub(super) fn dot(row: &[Poly], v: &[Poly]) -> Zeroizing<Poly> {
    debug_assert_eq!(row.len(), v.len());
    debug_assert!(row.len() <= 7);
    let mut acc = Zeroizing::new([0i64; N]);
    for (a, b) in row.iter().zip(v) {
        for j in 0..N {
            acc[j] += i64::from(a[j]) * i64::from(b[j]);
        }
    }
    let mut p = Zeroizing::new([0; N]);
    for j in 0..N {
        p[j] = (acc[j] % i64::from(Q)) as i32;
    }
    inverse(&mut p);
    p
}
