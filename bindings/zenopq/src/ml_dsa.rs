//! Experimental safe Rust ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! See `spec/ML-DSA.md` for the control and encoding contract. The signing
//! API validates secret key consistency before use and checks each result
//! with the corresponding public key. This module has not been audited.
mod digits;
mod encoding;
mod ring;
mod sampling;
#[cfg(test)]
mod tests;

use crate::sponge::shake256;
use crate::{Error, Randomness, Result, SecretBytes, SecretKey, check_ctx, check_len};
use encoding::{decode_hints, encode_hints, pack, packed_high, unpack};
use ring::{N, Poly, centered, dot, ntt, product, residue};
use sampling::{challenge, mask, matrix, sample_small};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Length of an externally computed message representative in bytes.
pub const MU_LEN: usize = 64;
const T1_SIZE: usize = 320;
const T0_SIZE: usize = 416;
const HEADER: usize = 128;

/// Selects the ML-DSA parameter set for all key, signature and cache operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaParam {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

#[derive(Clone, Copy)]
struct Params {
    k: usize,
    l: usize,
    eta: i32,
    tau: usize,
    omega: usize,
    challenge: usize,
}

impl Params {
    const fn beta(self) -> i32 {
        self.tau as i32 * self.eta
    }
    const fn z_bits(self) -> usize {
        if self.k == 4 { 18 } else { 20 }
    }
    const fn gamma1(self) -> i32 {
        1 << (self.z_bits() - 1)
    }
    const fn gamma2(self) -> i32 {
        if self.k == 4 { 95232 } else { 261888 }
    }
    const fn high_bits(self) -> usize {
        if self.k == 4 { 6 } else { 4 }
    }
    const fn eta_bits(self) -> usize {
        if self.eta == 2 { 3 } else { 4 }
    }
    const fn t0_start(self) -> usize {
        HEADER + (self.l + self.k) * 32 * self.eta_bits()
    }
    const fn hints_start(self) -> usize {
        self.challenge + self.l * 32 * self.z_bits()
    }

    fn decompose(self, x: i32) -> (i32, i32) {
        digits::decompose(residue(x) as u32, self.k == 4)
    }

    fn use_hint(self, x: i32, h: i32) -> i32 {
        let (hi, lo) = self.decompose(x);
        digits::adjust(hi, lo, h, self.k == 4)
    }
}

impl MlDsaParam {
    /// All parameter sets supported by the portable backend.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    const fn params(self) -> Params {
        match self {
            Self::MlDsa44 => Params {
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                omega: 80,
                challenge: 32,
            },
            Self::MlDsa65 => Params {
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                omega: 55,
                challenge: 48,
            },
            Self::MlDsa87 => Params {
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                omega: 75,
                challenge: 64,
            },
        }
    }

    pub const fn name(self) -> &'static str {
        ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"][self as usize]
    }
    pub const fn public_key_len(self) -> usize {
        32 + self.params().k * T1_SIZE
    }
    pub const fn secret_key_len(self) -> usize {
        self.params().t0_start() + self.params().k * T0_SIZE
    }
    pub const fn signature_len(self) -> usize {
        let p = self.params();
        p.hints_start() + p.omega + p.k
    }

    /// Generate a fresh key pair using 32 bytes from the OS.
    #[cfg(feature = "os-rng")]
    pub fn keygen(self) -> Result<(Vec<u8>, SecretKey)> {
        let mut xi = Zeroizing::new([0; 32]);
        crate::random(&mut *xi)?;
        self.keygen_internal(&*xi)
    }

    /// Derive a key pair deterministically from a 32-byte seed.
    pub fn keygen_internal(self, xi: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        check_len("xi", xi, 32)?;
        let p = self.params();
        let mut seed = Zeroizing::new([0u8; 128]);
        shake256(&[xi, &[p.k as u8, p.l as u8]]).read(&mut *seed);
        let rho = &seed[..32];
        let a = matrix(p, rho);
        let mut s = Zeroizing::new(vec![[0; N]; p.l + p.k]);
        let mut sk = Zeroizing::new(vec![0u8; self.secret_key_len()]);
        sk[..32].copy_from_slice(rho);
        sk[32..64].copy_from_slice(&seed[96..]);
        let chunks = sk[HEADER..p.t0_start()].chunks_exact_mut(32 * p.eta_bits());
        for (i, (poly, out)) in s.iter_mut().zip(chunks).enumerate() {
            sample_small(poly, &seed[32..96], i as u16, p.eta);
            pack(out, poly, p.eta_bits(), p.eta);
        }
        let pk = self.derive_public(&a, rho, &mut s, &mut sk[p.t0_start()..]);
        shake256(&[&pk]).read(&mut sk[64..HEADER]);
        Ok((pk, SecretBytes::from_bytes(&sk)))
    }

    /// Compute (t1,t0) and leave s1 transformed in place for prepared signing.
    fn derive_public(self, a: &[Poly], rho: &[u8], s: &mut [Poly], t0: &mut [u8]) -> Vec<u8> {
        let p = self.params();
        let (s1, s2) = s.split_at_mut(p.l);
        for poly in s1.iter_mut() {
            ntt(poly);
        }
        let mut pk = vec![0u8; self.public_key_len()];
        pk[..32].copy_from_slice(rho);
        for (i, row) in a.chunks_exact(p.l).enumerate() {
            let mut t = dot(row, s1);
            let mut high = Zeroizing::new([0; N]);
            for j in 0..N {
                (high[j], t[j]) = digits::power2(residue(t[j] + s2[i][j]) as u32);
            }
            let dst = 32 + i * T1_SIZE;
            pack(&mut pk[dst..dst + T1_SIZE], &high, 10, 0);
            pack(&mut t0[i * T0_SIZE..(i + 1) * T0_SIZE], &t, 13, 4096);
        }
        pk
    }

    /// Cache the public matrix, tr and NTT(t1 · 2^13) for repeated verification.
    pub fn prepare_public_key(self, pk: &[u8]) -> Result<PreparedPublicKey> {
        check_len("public key", pk, self.public_key_len())?;
        Ok(self.expand_public(pk, matrix(self.params(), &pk[..32])))
    }

    fn expand_public(self, pk: &[u8], a: Vec<Poly>) -> PreparedPublicKey {
        let mut t1 = vec![[0; N]; self.params().k];
        for (poly, bytes) in t1.iter_mut().zip(pk[32..].chunks_exact(T1_SIZE)) {
            unpack(poly, bytes, 10, 0);
            for x in poly.iter_mut() {
                *x <<= 13;
            }
            ntt(poly);
        }
        let mut tr = [0; 64];
        shake256(&[pk]).read(&mut tr);
        PreparedPublicKey {
            param: self,
            a,
            t1,
            tr,
        }
    }

    /// Validate the small coefficients and recompute both t0 and the public
    /// key digest. The independent signing seed K cannot be validated here.
    pub fn prepare_secret_key(self, sk: &[u8]) -> Result<PreparedSecretKey> {
        check_len("secret key", sk, self.secret_key_len())?;
        let p = self.params();
        let mut s = Zeroizing::new(vec![[0; N]; p.l + p.k]);
        let chunks = sk[HEADER..p.t0_start()].chunks_exact(32 * p.eta_bits());
        let mut invalid = false;
        for (poly, bytes) in s.iter_mut().zip(chunks) {
            unpack(poly, bytes, p.eta_bits(), p.eta);
            for &x in poly.iter() {
                invalid |= x.abs() > p.eta;
            }
        }
        let a = matrix(p, &sk[..32]);
        let mut low = Zeroizing::new(vec![0u8; p.k * T0_SIZE]);
        let pk = self.derive_public(&a, &sk[..32], &mut s, &mut low);
        let pk = self.expand_public(&pk, a);
        let valid = low.ct_eq(&sk[p.t0_start()..]) & pk.tr.ct_eq(&sk[64..HEADER]);
        if invalid || !bool::from(valid) {
            return Err(Error::InvalidKey);
        }
        for poly in &mut s[p.l..] {
            ntt(poly);
        }
        let mut t0 = Zeroizing::new(vec![[0; N]; p.k]);
        for (poly, bytes) in t0.iter_mut().zip(low.chunks_exact(T0_SIZE)) {
            unpack(poly, bytes, 13, 4096);
            ntt(poly);
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&sk[32..64]);
        Ok(PreparedSecretKey { pk, key, s, t0 })
    }

    /// Sign the internal byte string M' without adding a domain prefix.
    pub fn sign_internal(self, sk: &[u8], msg: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        self.prepare_secret_key(sk)?.sign_internal(msg, rnd)
    }

    /// Sign the pure, context-bound external message.
    pub fn sign(self, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        check_len("secret key", sk, self.secret_key_len())?;
        check_ctx(ctx)?;
        self.prepare_secret_key(sk)?.sign(msg, ctx, rnd)
    }

    /// Sign a caller-supplied 64-byte message representative directly.
    pub fn sign_mu(self, sk: &[u8], mu: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        check_len("secret key", sk, self.secret_key_len())?;
        check_len("mu", mu, MU_LEN)?;
        self.prepare_secret_key(sk)?.sign_mu(mu, rnd)
    }

    pub fn verify_internal(self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        sig.len() == self.signature_len()
            && self
                .prepare_public_key(pk)
                .is_ok_and(|key| key.verify_internal(msg, sig))
    }

    pub fn verify(self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        ctx.len() <= 255
            && sig.len() == self.signature_len()
            && self
                .prepare_public_key(pk)
                .is_ok_and(|key| key.verify(msg, ctx, sig))
    }

    pub fn verify_mu(self, pk: &[u8], mu: &[u8], sig: &[u8]) -> bool {
        mu.len() == MU_LEN
            && sig.len() == self.signature_len()
            && self
                .prepare_public_key(pk)
                .is_ok_and(|key| key.verify_mu(mu, sig))
    }
}

fn repr(parts: &[&[u8]]) -> Zeroizing<[u8; MU_LEN]> {
    let mut mu = Zeroizing::new([0u8; MU_LEN]);
    shake256(parts).read(&mut *mu);
    mu
}

/// Expanded public cache, including the public matrix in the NTT domain.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedPublicKey {
    param: MlDsaParam,
    a: Vec<Poly>,
    t1: Vec<Poly>,
    tr: [u8; 64],
}

impl core::fmt::Debug for PreparedPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PreparedPublicKey({})", self.param.name())
    }
}

impl PreparedPublicKey {
    pub fn param(&self) -> MlDsaParam {
        self.param
    }

    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if ctx.len() > 255 || sig.len() != self.param.signature_len() {
            return false;
        }
        let mu = repr(&[&self.tr, &[0, ctx.len() as u8], ctx, msg]);
        self.verify_mu(&*mu, sig)
    }

    pub fn verify_internal(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != self.param.signature_len() {
            return false;
        }
        self.verify_mu(&*repr(&[&self.tr, msg]), sig)
    }

    pub fn verify_mu(&self, mu: &[u8], sig: &[u8]) -> bool {
        if mu.len() != MU_LEN || sig.len() != self.param.signature_len() {
            return false;
        }
        let p = self.param.params();
        let Some(hints) = decode_hints(&sig[p.hints_start()..], p.omega, p.k) else {
            return false;
        };
        let mut z = vec![[0; N]; p.l];
        for (poly, bytes) in z
            .iter_mut()
            .zip(sig[p.challenge..p.hints_start()].chunks_exact(32 * p.z_bits()))
        {
            unpack(poly, bytes, p.z_bits(), p.gamma1());
            if poly.iter().any(|x| x.abs() >= p.gamma1() - p.beta()) {
                return false;
            }
            ntt(poly);
        }
        let c = challenge(&sig[..p.challenge], p.tau);
        let mut w1 = vec![[0; N]; p.k];
        for (i, row) in self.a.chunks_exact(p.l).enumerate() {
            let az = dot(row, &z);
            let ct = product(&c, &self.t1[i]);
            for j in 0..N {
                w1[i][j] = p.use_hint(az[j] - ct[j], hints[i][j]);
            }
        }
        let packed = packed_high(&w1, p.high_bits());
        let mut hash = [0; 64];
        shake256(&[mu, &packed]).read(&mut hash[..p.challenge]);
        bool::from(hash[..p.challenge].ct_eq(&sig[..p.challenge]))
    }
}

/// Expanded signing cache. All secret vectors and K have zeroizing owners.
pub struct PreparedSecretKey {
    pk: PreparedPublicKey,
    key: Zeroizing<[u8; 32]>,
    s: Zeroizing<Vec<Poly>>,
    t0: Zeroizing<Vec<Poly>>,
}

impl core::fmt::Debug for PreparedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PreparedSecretKey({}, [REDACTED])", self.param().name())
    }
}

impl PreparedSecretKey {
    pub fn param(&self) -> MlDsaParam {
        self.pk.param
    }
    pub fn public_key(&self) -> &PreparedPublicKey {
        &self.pk
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        check_ctx(ctx)?;
        let mu = repr(&[&self.pk.tr, &[0, ctx.len() as u8], ctx, msg]);
        self.sign_mu(&*mu, rnd)
    }

    pub fn sign_internal(&self, msg: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        self.sign_mu(&*repr(&[&self.pk.tr, msg]), rnd)
    }

    pub fn sign_mu(&self, mu: &[u8], rnd: Randomness<'_>) -> Result<Vec<u8>> {
        check_len("mu", mu, MU_LEN)?;
        let mut salt = Zeroizing::new([0; 32]);
        match rnd {
            Randomness::Deterministic => {}
            Randomness::Hedged(x) => {
                check_len("rnd", x, 32)?;
                salt.copy_from_slice(x);
            }
            #[cfg(feature = "os-rng")]
            Randomness::Os => crate::random(&mut *salt)?,
        }
        let seed = repr(&[&*self.key, &*salt, mu]);
        self.sample_signature(mu, &seed)
    }

    fn sample_signature(&self, mu: &[u8], seed: &[u8; 64]) -> Result<Vec<u8>> {
        let p = self.param().params();
        let (s1, s2) = self.s.split_at(p.l);
        let mut y = Zeroizing::new(vec![[0; N]; p.l]);
        let mut z = Zeroizing::new(vec![[0; N]; p.l]);
        let mut w = Zeroizing::new(vec![[0; N]; p.k]);
        let mut high = Zeroizing::new(vec![[0; N]; p.k]);
        let mut hints = Zeroizing::new(vec![[0; N]; p.k]);
        let mut hash = Zeroizing::new([0; 64]);

        for attempt in 0..(1usize << 16) / p.l {
            mask(p, seed, attempt * p.l, &mut y);
            z.copy_from_slice(&y);
            for a in z.iter_mut() {
                ntt(a);
            }
            for (i, row) in self.pk.a.chunks_exact(p.l).enumerate() {
                let value = dot(row, &z);
                w[i].copy_from_slice(&*value);
                for j in 0..N {
                    high[i][j] = p.decompose(value[j]).0;
                }
            }
            let packed = packed_high(&high, p.high_bits());
            let commitment = &mut hash[..p.challenge];
            shake256(&[mu, &packed]).read(commitment);
            let c = challenge(commitment, p.tau);

            let mut bad = false;
            for (i, poly) in s1.iter().enumerate() {
                let cs = product(&c, poly);
                for j in 0..N {
                    let v = centered(y[i][j] + cs[j]);
                    bad |= v.abs() >= p.gamma1() - p.beta();
                    z[i][j] = v;
                }
            }
            if bad {
                continue;
            }
            let mut weight = 0usize;
            for i in 0..p.k {
                let cs = product(&c, &s2[i]);
                let ct = product(&c, &self.t0[i]);
                for j in 0..N {
                    let r = w[i][j] - cs[j];
                    let (u, lo) = p.decompose(r);
                    bad |= lo.abs() >= p.gamma2() - p.beta();
                    bad |= centered(ct[j]).abs() >= p.gamma2();
                    let h = u != p.decompose(r + ct[j]).0;
                    hints[i][j] = i32::from(h);
                    weight += usize::from(h);
                }
            }
            if bad || weight > p.omega {
                continue;
            }
            let mut sig = Zeroizing::new(vec![0; self.param().signature_len()]);
            sig[..p.challenge].copy_from_slice(commitment);
            let out = sig[p.challenge..p.hints_start()].chunks_exact_mut(32 * p.z_bits());
            for (buf, poly) in out.zip(z.iter()) {
                pack(buf, poly, p.z_bits(), p.gamma1());
            }
            encode_hints(&mut sig[p.hints_start()..], p.omega, &hints);
            if !self.pk.verify_mu(mu, &sig) {
                return Err(Error::SigningFailed);
            }
            return Ok(core::mem::take(&mut *sig));
        }
        Err(Error::SigningFailed)
    }
}
