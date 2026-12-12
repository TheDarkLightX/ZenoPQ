//! Experimental portable SLH-DSA implementation. See ../spec/SLH-DSA.md.
//! Public metadata and parsing adapted from clever-pq (copyright 2026
//! betterclever). ZenoPQ replaces the foreign calls with Rust algorithms.

use crate::{Error, Randomness, Result, SecretKey, check_ctx, check_len};
use core::{fmt, str::FromStr};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

mod hash;
mod trees;
use hash::{Address, Hasher, Message, Mode};

/// An SLH-DSA parameter set (FIPS 205 Table 2).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlhDsaParam {
    /// SLH-DSA-SHA2-128s
    Sha2_128s,
    /// SLH-DSA-SHA2-128f
    Sha2_128f,
    /// SLH-DSA-SHA2-192s
    Sha2_192s,
    /// SLH-DSA-SHA2-192f
    Sha2_192f,
    /// SLH-DSA-SHA2-256s
    Sha2_256s,
    /// SLH-DSA-SHA2-256f
    Sha2_256f,
    /// SLH-DSA-SHAKE-128s
    Shake_128s,
    /// SLH-DSA-SHAKE-128f
    Shake_128f,
    /// SLH-DSA-SHAKE-192s
    Shake_192s,
    /// SLH-DSA-SHAKE-192f
    Shake_192f,
    /// SLH-DSA-SHAKE-256s
    Shake_256s,
    /// SLH-DSA-SHAKE-256f
    Shake_256f,
}

impl SlhDsaParam {
    /// All 12 parameter sets, SHA2 first, in FIPS 205 order.
    pub const ALL: [SlhDsaParam; 12] = [
        Self::Sha2_128s,
        Self::Sha2_128f,
        Self::Sha2_192s,
        Self::Sha2_192f,
        Self::Sha2_256s,
        Self::Sha2_256f,
        Self::Shake_128s,
        Self::Shake_128f,
        Self::Shake_192s,
        Self::Shake_192f,
        Self::Shake_256s,
        Self::Shake_256f,
    ];

    /// The FIPS 205 name, e.g. `"SLH-DSA-SHA2-128s"`.
    pub const fn name(self) -> &'static str {
        [
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ][self as usize]
    }

    /// The C ABI tag, e.g. `"sha2_128s"` (as in `pq_slhdsa_sha2_128s_sign`).
    pub const fn tag(self) -> &'static str {
        [
            "sha2_128s",
            "sha2_128f",
            "sha2_192s",
            "sha2_192f",
            "sha2_256s",
            "sha2_256f",
            "shake_128s",
            "shake_128f",
            "shake_192s",
            "shake_192f",
            "shake_256s",
            "shake_256f",
        ][self as usize]
    }

    /// The security parameter `n` in bytes (16, 24 or 32).
    pub const fn n(self) -> usize {
        [16, 16, 24, 24, 32, 32][self as usize % 6]
    }
    /// Public key length (`2n`).
    pub const fn public_key_len(self) -> usize {
        2 * self.n()
    }
    /// Secret key length (`4n`).
    pub const fn secret_key_len(self) -> usize {
        4 * self.n()
    }
    /// Signature length.
    pub const fn signature_len(self) -> usize {
        [7856, 17088, 16224, 35664, 29792, 49856][self as usize % 6]
    }
}
impl fmt::Display for SlhDsaParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Error returned when parsing an unknown parameter-set or pre-hash name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownName(pub String);

impl fmt::Display for UnknownName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown name {:?}", self.0)
    }
}

impl std::error::Error for UnknownName {}

impl FromStr for SlhDsaParam {
    type Err = UnknownName;
    /// Accepts `"SLH-DSA-SHA2-128s"`, `"sha2_128s"`, `"SHA2-128S"`, ...
    fn from_str(s: &str) -> core::result::Result<Self, UnknownName> {
        let norm = s.to_ascii_lowercase().replace('-', "_");
        let norm = norm.strip_prefix("slh_dsa_").unwrap_or(&norm);
        Self::ALL
            .into_iter()
            .find(|p| p.tag() == norm)
            .ok_or_else(|| UnknownName(s.to_owned()))
    }
}

/// The pre-hash function of HashSLH-DSA (the `ph_id` of the C ABI).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PreHash {
    /// SHA-256
    Sha2_256 = 1,
    /// SHA-512
    Sha2_512 = 2,
    /// SHAKE128 with 256-bit output
    Shake128 = 3,
    /// SHAKE256 with 512-bit output
    Shake256 = 4,
    /// SHA-224
    Sha2_224 = 5,
    /// SHA-384
    Sha2_384 = 6,
    /// SHA-512/224
    Sha2_512_224 = 7,
    /// SHA-512/256
    Sha2_512_256 = 8,
    /// SHA3-224
    Sha3_224 = 9,
    /// SHA3-256
    Sha3_256 = 10,
    /// SHA3-384
    Sha3_384 = 11,
    /// SHA3-512
    Sha3_512 = 12,
}

impl PreHash {
    /// All 12 pre-hash functions in `ph_id` order.
    pub const ALL: [PreHash; 12] = [
        Self::Sha2_256,
        Self::Sha2_512,
        Self::Shake128,
        Self::Shake256,
        Self::Sha2_224,
        Self::Sha2_384,
        Self::Sha2_512_224,
        Self::Sha2_512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
    ];

    /// The ACVP `hashAlg` name, e.g. `"SHA2-512/256"`.
    pub const fn name(self) -> &'static str {
        [
            "SHA2-256",
            "SHA2-512",
            "SHAKE-128",
            "SHAKE-256",
            "SHA2-224",
            "SHA2-384",
            "SHA2-512/224",
            "SHA2-512/256",
            "SHA3-224",
            "SHA3-256",
            "SHA3-384",
            "SHA3-512",
        ][self as usize - 1]
    }

    /// The `ph_id` passed to the C ABI (1..=12).
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// The inverse of [`id`](Self::id).
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.get((id as usize).wrapping_sub(1)).copied()
    }
}

impl FromStr for PreHash {
    type Err = UnknownName;
    /// Accepts ACVP names (`"SHA2-256"`, `"SHAKE-128"`, `"SHA3-512"`, ...), case-insensitively.
    fn from_str(s: &str) -> core::result::Result<Self, UnknownName> {
        Self::ALL
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(s))
            .ok_or_else(|| UnknownName(s.to_owned()))
    }
}

#[derive(Clone, Copy)]
struct Shape {
    d: usize,
    h: usize,
    k: usize,
    a: usize,
}

impl Shape {
    fn digest_len(self) -> usize {
        (self.k * self.a).div_ceil(8) + ((self.d - 1) * self.h).div_ceil(8) + self.h.div_ceil(8)
    }

    fn address(self, digest: &[u8]) -> Address {
        let bits = (self.d - 1) * self.h;
        let (tree, leaf) = digest[(self.k * self.a).div_ceil(8)..].split_at(bits.div_ceil(8));
        let read = |src: &[u8]| src.iter().fold(0u64, |x, &b| (x << 8) | u64::from(b));
        Address {
            layer: 0,
            tree: read(tree) & (u64::MAX >> (64 - bits)),
            pair: (read(leaf) as u32) & ((1 << self.h) - 1),
        }
    }

    fn next(self, address: &mut Address) {
        address.layer += 1;
        address.pair = (address.tree as u32) & ((1 << self.h) - 1);
        address.tree >>= self.h;
    }
}

impl SlhDsaParam {
    fn shape(self) -> Shape {
        let (d, h, k, a) = [
            (7, 9, 14, 12),
            (22, 3, 33, 6),
            (7, 9, 17, 14),
            (22, 3, 33, 8),
            (8, 8, 22, 14),
            (17, 4, 35, 9),
        ][self as usize % 6];
        Shape { d, h, k, a }
    }

    /// Derive the key pair from three independent n-byte seeds.
    pub fn keygen_internal(
        self,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<(Vec<u8>, SecretKey)> {
        let n = self.n();
        check_len("SK.seed", sk_seed, n)?;
        check_len("SK.prf", sk_prf, n)?;
        check_len("PK.seed", pk_seed, n)?;
        let p = self.shape();
        let top = Address {
            layer: (p.d - 1) as u8,
            tree: 0,
            pair: 0,
        };
        let mut pk = Vec::with_capacity(2 * n);
        pk.extend_from_slice(pk_seed);
        match n {
            16 => pk
                .extend_from_slice(&Hasher::<16>::new(self, pk_seed).xmss(sk_seed, top, p.h, None)),
            24 => pk
                .extend_from_slice(&Hasher::<24>::new(self, pk_seed).xmss(sk_seed, top, p.h, None)),
            32 => pk
                .extend_from_slice(&Hasher::<32>::new(self, pk_seed).xmss(sk_seed, top, p.h, None)),
            _ => unreachable!(),
        }
        let mut sk = Zeroizing::new(Vec::with_capacity(4 * n));
        sk.extend_from_slice(sk_seed);
        sk.extend_from_slice(sk_prf);
        sk.extend_from_slice(&pk);
        Ok((pk, SecretKey::from_bytes(&sk)))
    }

    /// Generate a key pair using fresh OS randomness.
    #[cfg(feature = "os-rng")]
    pub fn keygen(self) -> Result<(Vec<u8>, SecretKey)> {
        let mut seeds = Zeroizing::new([0u8; 96]);
        let n = self.n();
        crate::random(&mut seeds[..3 * n])?;
        self.keygen_internal(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n])
    }

    /// Sign the unframed internal message.
    pub fn sign_internal(self, sk: &[u8], msg: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        self.sign_with(sk, msg, Mode::Internal, rnd, Error::SigningFailed)
    }

    /// Sign in pure mode with at most 255 bytes of context.
    pub fn sign(self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        self.sign_with(sk, msg, Mode::Pure(ctx), rnd, Error::SigningFailed)
    }

    /// Sign in pure mode and report a self-check failure as `FaultDetected`.
    /// All portable modes use the same redundant computations and check
    /// before release. No physical fault resistance claim is made.
    pub fn sign_hardened(
        self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rnd: Randomness<'_>,
    ) -> Result<Vec<u8>> {
        self.sign_with(sk, msg, Mode::Pure(ctx), rnd, Error::FaultDetected)
    }

    /// Sign the raw message with the indicated prehash and context.
    pub fn sign_prehash(
        self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ph: PreHash,
        rnd: Randomness<'_>,
    ) -> Result<Vec<u8>> {
        self.sign_with(sk, msg, Mode::Prehashed(ctx, ph), rnd, Error::SigningFailed)
    }

    fn sign_with(
        self,
        sk: &[u8],
        msg: &[u8],
        mode: Mode<'_>,
        rnd: Randomness<'_>,
        fail: Error,
    ) -> Result<Vec<u8>> {
        check_len("secret key", sk, self.secret_key_len())?;
        check_ctx(mode.context())?;
        let n = self.n();
        #[cfg(feature = "os-rng")]
        let mut random = Zeroizing::new([0u8; 32]);
        let opt = match rnd {
            Randomness::Deterministic => &sk[2 * n..3 * n],
            Randomness::Hedged(v) => {
                check_len("addrnd", v, n)?;
                v
            }
            #[cfg(feature = "os-rng")]
            Randomness::Os => {
                crate::random(&mut random[..n])?;
                &random[..n]
            }
        };
        let mut candidate = Zeroizing::new(vec![0u8; self.signature_len()]);
        let message = Message::new(mode, msg);
        let passed = match n {
            16 => self.create::<16>(sk, opt, &message, &mut candidate),
            24 => self.create::<24>(sk, opt, &message, &mut candidate),
            32 => self.create::<32>(sk, opt, &message, &mut candidate),
            _ => unreachable!(),
        };
        if !passed {
            return Err(fail);
        }
        let mut snapshot = Zeroizing::new(candidate.to_vec());
        if !self.verify_with(&sk[2 * n..], msg, mode, &snapshot)
            || !bool::from(snapshot[..].ct_eq(&candidate[..]))
        {
            return Err(fail);
        }
        Ok(std::mem::take(&mut *snapshot))
    }

    fn create<const N: usize>(
        self,
        sk: &[u8],
        opt: &[u8],
        msg: &Message<'_>,
        out: &mut [u8],
    ) -> bool {
        let p = self.shape();
        let seed = &sk[..N];
        let key = &sk[N..2 * N];
        let root = &sk[3 * N..];
        let hash = Hasher::<N>::new(self, &sk[2 * N..3 * N]);
        let (randomizer, body) = out.split_at_mut(N);
        let r = hash.prf_msg(key, opt, msg);
        randomizer.copy_from_slice(&r);
        if !bool::from(r.ct_eq(&hash.prf_msg(std::hint::black_box(key), opt, msg))) {
            return false;
        }
        let mut digest = [0u8; 49];
        let digest = &mut digest[..p.digest_len()];
        hash.digest(&r, root, msg, digest);
        let mut address = p.address(digest);
        let (fors, layers) = body.split_at_mut(p.k * (p.a + 1) * N);
        let mut node = hash.fors(p, seed, address, digest, Some(fors));
        let twin = hash.fors(p, std::hint::black_box(seed), address, digest, None);
        if !bool::from(node.ct_eq(&twin)) {
            return false;
        }
        for record in layers.chunks_exact_mut((2 * N + 3 + p.h) * N) {
            node = hash.xmss(seed, address, p.h, Some((&node, record)));
            if address.layer as usize + 1 == p.d {
                if !bool::from(node.ct_eq(root)) {
                    return false;
                }
            } else {
                let twin = hash.xmss(std::hint::black_box(seed), address, p.h, None);
                if !bool::from(node.ct_eq(&twin)) {
                    return false;
                }
            }
            p.next(&mut address);
        }
        address.layer as usize == p.d && bool::from(randomizer.ct_eq(&r))
    }

    /// Verify an unframed internal message.
    pub fn verify_internal(self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        self.verify_with(pk, msg, Mode::Internal, sig)
    }

    /// Verify a pure-mode signature.
    pub fn verify(self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        self.verify_with(pk, msg, Mode::Pure(ctx), sig)
    }

    /// Verify a prehashed signature from the raw message.
    pub fn verify_prehash(
        self,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ph: PreHash,
        sig: &[u8],
    ) -> bool {
        self.verify_with(pk, msg, Mode::Prehashed(ctx, ph), sig)
    }

    fn verify_with(self, pk: &[u8], msg: &[u8], mode: Mode<'_>, sig: &[u8]) -> bool {
        if pk.len() != self.public_key_len()
            || sig.len() != self.signature_len()
            || mode.context().len() > 255
        {
            return false;
        }
        let message = Message::new(mode, msg);
        match self.n() {
            16 => self.recover::<16>(pk, &message, sig),
            24 => self.recover::<24>(pk, &message, sig),
            32 => self.recover::<32>(pk, &message, sig),
            _ => unreachable!(),
        }
    }

    fn recover<const N: usize>(self, pk: &[u8], msg: &Message<'_>, sig: &[u8]) -> bool {
        let p = self.shape();
        let (seed, root) = pk.split_at(N);
        let hash = Hasher::<N>::new(self, seed);
        let mut digest = [0u8; 49];
        let digest = &mut digest[..p.digest_len()];
        hash.digest(&sig[..N], root, msg, digest);
        let mut address = p.address(digest);
        let (fors, layers) = sig[N..].split_at(p.k * (p.a + 1) * N);
        let mut node = hash.recover_fors(p, address, digest, fors);
        for record in layers.chunks_exact((2 * N + 3 + p.h) * N) {
            node = hash.recover_xmss(address, p.h, &node, record);
            p.next(&mut address);
        }
        address.layer as usize == p.d && bool::from(node.ct_eq(root))
    }
}

#[cfg(test)]
mod vectors;
