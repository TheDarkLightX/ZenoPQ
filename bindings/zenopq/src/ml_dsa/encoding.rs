//! Little-endian coefficient and sparse hint encodings.
use super::ring::{N, Poly};
use zeroize::Zeroizing;

/// Each width is at most 20, leaving at most 27 live bits in the accumulator.
pub(super) fn pack(out: &mut [u8], p: &Poly, bits: usize, offset: i32) {
    debug_assert_eq!(out.len(), N * bits / 8);
    let mut i = 0;
    let mut buf = 0u32;
    let mut avail = 0;
    for &x in p {
        let u = if offset == 0 { x } else { offset - x };
        debug_assert!((0..(1 << bits)).contains(&u));
        buf |= (u as u32) << avail;
        avail += bits;
        while avail >= 8 {
            out[i] = buf as u8;
            buf >>= 8;
            avail -= 8;
            i += 1;
        }
    }
}

pub(super) fn unpack(p: &mut Poly, bytes: &[u8], bits: usize, offset: i32) {
    debug_assert_eq!(bytes.len(), N * bits / 8);
    let mut buf = 0u32;
    let mut avail = 0;
    let mut i = 0;
    for x in p {
        while avail < bits {
            buf |= u32::from(bytes[i]) << avail;
            avail += 8;
            i += 1;
        }
        let u = (buf & ((1 << bits) - 1)) as i32;
        *x = if offset == 0 { u } else { offset - u };
        buf >>= bits;
        avail -= bits;
    }
}

pub(super) fn decode_hints(bytes: &[u8], omega: usize, k: usize) -> Option<Vec<Poly>> {
    if bytes.len() != omega + k {
        return None;
    }
    let mut h = vec![[0; N]; k];
    let mut cursor = 0;
    for (poly, &end) in h.iter_mut().zip(&bytes[omega..]) {
        let end = usize::from(end);
        if end < cursor || end > omega {
            return None;
        }
        let row = &bytes[cursor..end];
        if row.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        for &x in row {
            poly[usize::from(x)] = 1;
        }
        cursor = end;
    }
    if bytes[cursor..omega].iter().any(|&x| x != 0) {
        return None;
    }
    Some(h)
}

/// The signing loop proves the weight fits before exposing the hint positions.
pub(super) fn encode_hints(out: &mut [u8], omega: usize, h: &[Poly]) {
    debug_assert_eq!(out.len(), omega + h.len());
    out.fill(0);
    let mut cursor = 0;
    for (i, p) in h.iter().enumerate() {
        for (pos, &v) in p.iter().enumerate() {
            if v != 0 {
                out[cursor] = pos as u8;
                cursor += 1;
            }
        }
        out[omega + i] = cursor as u8;
    }
}

pub(super) fn packed_high(high: &[Poly], width: usize) -> Zeroizing<Vec<u8>> {
    let size = N * width / 8;
    let mut bytes = Zeroizing::new(vec![0; size * high.len()]);
    for (poly, out) in high.iter().zip(bytes.chunks_exact_mut(size)) {
        pack(out, poly, width, 0);
    }
    bytes
}
