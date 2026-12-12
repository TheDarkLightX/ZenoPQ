//! FIPS 204 rejection sampling, deterministic masks and sparse challenges.
use super::Params;
use super::encoding::unpack;
use super::ring::{N, Poly, Q, ntt};
use crate::sponge::{shake128, shake256};
use zeroize::Zeroizing;

/// ExpandA emits NTT-domain values directly.
pub(super) fn matrix(p: Params, rho: &[u8]) -> Vec<Poly> {
    let mut a = vec![[0; N]; p.k * p.l];
    for (i, poly) in a.iter_mut().enumerate() {
        let mut stream = shake128(&[rho, &[(i % p.l) as u8, (i / p.l) as u8]]);
        let mut block = [0; 168];
        let mut out = poly.iter_mut();
        'fill: loop {
            stream.read(&mut block);
            for x in block.chunks_exact(3) {
                let candidate = i32::from_le_bytes([x[0], x[1], x[2] & 127, 0]);
                if candidate < Q {
                    let Some(next) = out.next() else { break 'fill };
                    *next = candidate;
                }
            }
            if out.len() == 0 {
                break;
            }
        }
    }
    a
}

pub(super) fn sample_small(dst: &mut Poly, seed: &[u8], index: u16, eta: i32) {
    let mut stream = shake256(&[seed, &index.to_le_bytes()]);
    let mut block = Zeroizing::new([0u8; 136]);
    let mut written = 0;
    loop {
        stream.read(&mut *block);
        for &b in block.iter() {
            for v in [b & 15, b >> 4] {
                let t = if eta == 2 {
                    if v >= 15 {
                        continue;
                    }
                    v % 5
                } else {
                    if v >= 9 {
                        continue;
                    }
                    v
                };
                dst[written] = eta - i32::from(t);
                written += 1;
                if written == N {
                    return;
                }
            }
        }
    }
}

pub(super) fn mask(p: Params, seed: &[u8], start: usize, y: &mut [Poly]) {
    let mut buf = Zeroizing::new([0u8; 640]);
    let bytes = &mut buf[..N * p.z_bits() / 8];
    for (i, poly) in y.iter_mut().enumerate() {
        // The caller only submits complete groups of l nonces.
        let ctr = u16::try_from(start + i).expect("complete nonce group");
        shake256(&[seed, &ctr.to_le_bytes()]).read(bytes);
        unpack(poly, bytes, p.z_bits(), p.gamma1());
    }
}

pub(super) fn challenge(seed: &[u8], tau: usize) -> Zeroizing<Poly> {
    let mut stream = shake256(&[seed]);
    let mut signs = Zeroizing::new([0u8; 8]);
    stream.read(&mut *signs);
    let mut c = Zeroizing::new([0; N]);
    for (i, pos) in (N - tau..N).enumerate() {
        let mut b = [0u8];
        let j = loop {
            stream.read(&mut b);
            if usize::from(b[0]) <= pos {
                break usize::from(b[0]);
            }
        };
        c[pos] = c[j];
        c[j] = 1 - 2 * i32::from((signs[i / 8] >> (i % 8)) & 1);
    }
    ntt(&mut c);
    c
}
