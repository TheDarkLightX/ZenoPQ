//! Byte-oriented FIPS 202. See spec/Sponge.md for padding and stream semantics.
use zeroize::Zeroizing;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

#[inline(always)]
fn chi([a, b, c, d, e]: [u64; 5]) -> [u64; 5] {
    [
        a ^ (!b & c),
        b ^ (!c & d),
        c ^ (!d & e),
        d ^ (!e & a),
        e ^ (!a & b),
    ]
}

#[inline(always)]
fn parity(a: &[u64; 25], i: usize) -> u64 {
    a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20]
}

#[inline(always)]
fn round(a: &[u64; 25], rc: u64) -> [u64; 25] {
    let [c0, c1, c2, c3, c4] = [
        parity(a, 0),
        parity(a, 1),
        parity(a, 2),
        parity(a, 3),
        parity(a, 4),
    ];
    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);

    // Fuse theta, rho and pi by building the five rows for chi directly.
    // At (x,y) after pi the source lane is ((x + 3y) mod 5, x).
    let r0 = chi([
        a[0] ^ d0,
        (a[6] ^ d1).rotate_left(44),
        (a[12] ^ d2).rotate_left(43),
        (a[18] ^ d3).rotate_left(21),
        (a[24] ^ d4).rotate_left(14),
    ]);
    let r1 = chi([
        (a[3] ^ d3).rotate_left(28),
        (a[9] ^ d4).rotate_left(20),
        (a[10] ^ d0).rotate_left(3),
        (a[16] ^ d1).rotate_left(45),
        (a[22] ^ d2).rotate_left(61),
    ]);
    let r2 = chi([
        (a[1] ^ d1).rotate_left(1),
        (a[7] ^ d2).rotate_left(6),
        (a[13] ^ d3).rotate_left(25),
        (a[19] ^ d4).rotate_left(8),
        (a[20] ^ d0).rotate_left(18),
    ]);
    let r3 = chi([
        (a[4] ^ d4).rotate_left(27),
        (a[5] ^ d0).rotate_left(36),
        (a[11] ^ d1).rotate_left(10),
        (a[17] ^ d2).rotate_left(15),
        (a[23] ^ d3).rotate_left(56),
    ]);
    let r4 = chi([
        (a[2] ^ d2).rotate_left(62),
        (a[8] ^ d3).rotate_left(55),
        (a[14] ^ d4).rotate_left(39),
        (a[15] ^ d0).rotate_left(41),
        (a[21] ^ d1).rotate_left(2),
    ]);
    [
        r0[0] ^ rc,
        r0[1],
        r0[2],
        r0[3],
        r0[4],
        r1[0],
        r1[1],
        r1[2],
        r1[3],
        r1[4],
        r2[0],
        r2[1],
        r2[2],
        r2[3],
        r2[4],
        r3[0],
        r3[1],
        r3[2],
        r3[3],
        r3[4],
        r4[0],
        r4[1],
        r4[2],
        r4[3],
        r4[4],
    ]
}

fn permute(a: &mut [u64; 25]) {
    let mut i = 0usize;
    while i < 24 {
        *a = round(a, ROUND_CONSTANTS[i]);
        i += 1;
    }
}

#[derive(Clone)]
pub(crate) struct Xof {
    lanes: Zeroizing<[u64; 25]>,
    rate: usize,
    pos: usize,
}

impl Xof {
    fn new(parts: &[&[u8]], rate: usize, suffix: u8) -> Self {
        let mut lanes = Zeroizing::new([0u64; 25]);
        let mut pos = 0;
        for mut part in parts.iter().copied() {
            while !part.is_empty() {
                let take = (rate - pos).min(part.len());
                let mut block = &part[..take];
                part = &part[take..];
                while pos % 8 != 0 && !block.is_empty() {
                    lanes[pos / 8] ^= (block[0] as u64) << (8 * (pos % 8));
                    pos += 1;
                    block = &block[1..];
                }
                let (words, tail) = block.as_chunks::<8>();
                for (dst, src) in lanes[pos / 8..].iter_mut().zip(words) {
                    *dst ^= u64::from_le_bytes(*src);
                }
                pos += words.len() * 8;
                for &byte in tail {
                    lanes[pos / 8] ^= (byte as u64) << (8 * (pos % 8));
                    pos += 1;
                }
                if pos == rate {
                    permute(&mut lanes);
                    pos = 0;
                }
            }
        }
        lanes[pos / 8] ^= (suffix as u64) << (8 * (pos % 8));
        lanes[rate / 8 - 1] ^= 1u64 << 63;
        permute(&mut lanes);
        Self {
            lanes,
            rate,
            pos: 0,
        }
    }

    pub(crate) fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == self.rate {
                permute(&mut self.lanes);
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            let (mut block, rest) = out.split_at_mut(take);
            out = rest;
            let mut lane = self.pos / 8;
            let skip = self.pos % 8;
            self.pos += take;
            if skip != 0 {
                let n = block.len().min(8 - skip);
                block[..n].copy_from_slice(&self.lanes[lane].to_le_bytes()[skip..skip + n]);
                block = &mut block[n..];
                lane += 1;
            }
            let (words, tail) = block.as_chunks_mut::<8>();
            for (dst, src) in words.iter_mut().zip(&self.lanes[lane..]) {
                *dst = src.to_le_bytes();
            }
            if !tail.is_empty() {
                tail.copy_from_slice(&self.lanes[lane + words.len()].to_le_bytes()[..tail.len()]);
            }
        }
    }
}

pub(crate) fn shake128(parts: &[&[u8]]) -> Xof {
    Xof::new(parts, 168, 0x1f)
}

pub(crate) fn shake256(parts: &[&[u8]]) -> Xof {
    Xof::new(parts, 136, 0x1f)
}

fn hash<const BYTES: usize>(parts: &[&[u8]]) -> [u8; BYTES] {
    let mut out = [0; BYTES];
    Xof::new(parts, 200 - 2 * BYTES, 0x06).read(&mut out);
    out
}

pub(crate) fn sha3_224(parts: &[&[u8]]) -> [u8; 28] {
    hash(parts)
}
pub(crate) fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    hash(parts)
}
pub(crate) fn sha3_384(parts: &[&[u8]]) -> [u8; 48] {
    hash(parts)
}
pub(crate) fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    hash(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(actual: &[u8], expected: &str) {
        assert_eq!(2 * actual.len(), expected.len());
        for (i, &byte) in actual.iter().enumerate() {
            assert_eq!(
                byte,
                u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap()
            );
        }
    }

    #[test]
    fn sha3_known_answers() {
        let abc: &[&[u8]] = &[b"a", b"", b"bc"];
        check(
            &sha3_224(abc),
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
        );
        check(
            &sha3_256(abc),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        );
        check(
            &sha3_384(abc),
            concat!(
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2",
                "98d88cea927ac7f539f1edf228376d25"
            ),
        );
        check(
            &sha3_512(abc),
            concat!(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e",
                "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            ),
        );
    }

    #[test]
    fn shake_known_answers() {
        let mut out = [0; 64];
        shake128(&[]).read(&mut out[..32]);
        check(
            &out[..32],
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
        );
        shake256(&[&[]]).read(&mut out);
        check(
            &out,
            concat!(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            ),
        );

        // hashlib.shake_{128,256}(bytes(range(r))).digest(2*r+16)[2*r:]
        let msg: Vec<_> = (0u8..168).collect();
        for (mut stream, rate, expected) in [
            (shake128(&[&msg]), 168, "99de950d068db0d188b4a141ee7bf9ce"),
            (
                shake256(&[&msg[..136]]),
                136,
                "aa95eb700ce10e88cfa3b7911a24d648",
            ),
        ] {
            stream.read(&mut vec![0; rate * 2]);
            stream.read(&mut []);
            stream.read(&mut out[..16]);
            check(&out[..16], expected);
        }
    }

    #[test]
    fn split_input_output_and_clone() {
        let msg = (0..520).map(|i| i as u8).collect::<Vec<_>>();
        for (rate, suffix) in [(72, 6), (104, 6), (136, 6), (144, 6), (136, 31), (168, 31)] {
            for len in [
                0,
                1,
                7,
                8,
                9,
                rate - 1,
                rate,
                rate + 1,
                2 * rate - 1,
                2 * rate,
                2 * rate + 1,
            ] {
                let input = &msg[..len];
                let mut whole = [0; 356];
                Xof::new(&[input], rate, suffix).read(&mut whole);
                for chunk in [1, 3, 7, 8, 9, rate - 1, rate, rate + 1] {
                    let parts: Vec<_> = input.chunks(chunk).collect();
                    let mut xof = Xof::new(&parts, rate, suffix);
                    let mut split = [0; 356];
                    xof.read(&mut split[..chunk]);
                    let mut copy = xof.clone();
                    for bytes in split[chunk..].chunks_mut(chunk) {
                        xof.read(&mut []);
                        xof.read(bytes);
                    }
                    assert_eq!(whole, split);
                    let mut tail = vec![0; whole.len() - chunk];
                    copy.read(&mut tail);
                    assert_eq!(&whole[chunk..], tail);
                }
            }
        }
    }
}
