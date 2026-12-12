//! These bodies are checked verbatim by proofs/mldsa/verify.py.
//! Callers reduce inputs to [0,q) and decode hints into 0 or 1.

/// LowBits is centered in (-gamma2, gamma2], except at the wrap where
/// high becomes zero and low may be -gamma2.
pub(super) fn decompose(a: u32, short: bool) -> (i32, i32) {
    if short {
        let hi = ((a + 95231) / 190464) as i32;
        let carry = (hi == 44) as i32;
        (hi - 44 * carry, a as i32 - hi * 190464 - carry)
    } else {
        let hi = ((a + 261887) / 523776) as i32;
        let carry = (hi == 16) as i32;
        (hi - 16 * carry, a as i32 - hi * 523776 - carry)
    }
}

/// Power2Round with d=13.
pub(super) fn power2(a: u32) -> (i32, i32) {
    let h = ((a + 4095) / 8192) as i32;
    (h, a as i32 - h * 8192)
}

/// Move one high digit in the direction specified by the low digit.
pub(super) fn adjust(hi: i32, lo: i32, h: i32, short: bool) -> i32 {
    let d = if lo > 0 { h } else { -h };
    if short {
        ((hi + d + 44) as u32 % 44) as i32
    } else {
        ((hi + d + 16) as u32 % 16) as i32
    }
}
