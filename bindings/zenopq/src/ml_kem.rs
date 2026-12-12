//! Portable ML-KEM for the two sets in the clever-pq Rust API.
//! See the byte and validation contract in ../spec/ML-KEM.md.

use crate::sponge::{sha3_256, sha3_512, shake256};
use crate::{Error, Result, SecretBytes, SecretKey, SharedSecret, check_len};
use core::fmt;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

mod arith;
use arith::{
    PACKED, Poly, Q, add, compress, decode_vector, decompress, dot, encode_poly, inv_ntt, matrix,
    noise, ntt, sub, unpack_pair,
};

/// Number of bytes in each shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

/// ML-KEM parameter sets supported by both backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlKemParam {
    /// ML-KEM-768, rank 3.
    MlKem768,
    /// ML-KEM-1024, rank 4.
    MlKem1024,
}

impl MlKemParam {
    /// All supported sets, in increasing rank.
    pub const ALL: [Self; 2] = [Self::MlKem768, Self::MlKem1024];

    const fn rank(self) -> usize {
        match self {
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    const fn widths(self) -> (usize, usize) {
        match self {
            Self::MlKem768 => (10, 4),
            Self::MlKem1024 => (11, 5),
        }
    }

    /// Standard parameter name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Byte length of the encoded encapsulation key.
    pub const fn encaps_key_len(self) -> usize {
        PACKED * self.rank() + 32
    }

    /// Byte length of the encoded decapsulation key.
    pub const fn decaps_key_len(self) -> usize {
        PACKED * self.rank() + self.encaps_key_len() + 64
    }

    /// Byte length of a ciphertext.
    pub const fn ciphertext_len(self) -> usize {
        let (du, dv) = self.widths();
        32 * (self.rank() * du + dv)
    }

    /// Generate a key pair from independent, uniformly random 32-byte seeds.
    pub fn keygen_internal(self, d: &[u8], z: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        check_len("d", d, 32)?;
        check_len("z", z, 32)?;
        let k = self.rank();
        let expanded = Zeroizing::new(sha3_512(&[d, &[k as u8]]));
        let (rho, sigma) = expanded.split_at(32);
        let a = matrix(rho, k, false);
        let s = sample_vector(sigma, k);
        let mut ek = vec![0; self.encaps_key_len()];
        let mut dk = Zeroizing::new(vec![0; self.decaps_key_len()]);
        let mut error = Zeroizing::new([0; 256]);
        let mut value = Zeroizing::new([0; 256]);
        for i in 0..k {
            noise(&mut error, sigma, k + i);
            ntt(&mut error);
            dot(&mut value, &a[i * k..(i + 1) * k], &s);
            for (x, &e) in value.iter_mut().zip(error.iter()) {
                *x = add(*x, e);
            }
            let offset = i * PACKED;
            encode_poly(&mut ek[offset..offset + PACKED], &value);
            encode_poly(&mut dk[offset..offset + PACKED], &s[i]);
        }
        ek[k * PACKED..].copy_from_slice(rho);
        let hash_pos = k * PACKED + ek.len();
        dk[k * PACKED..hash_pos].copy_from_slice(&ek);
        dk[hash_pos..hash_pos + 32].copy_from_slice(&sha3_256(&[&ek]));
        dk[hash_pos + 32..].copy_from_slice(z);
        Ok((ek, SecretBytes::from_bytes(&dk)))
    }

    /// Generate a fresh pair using OS entropy.
    #[cfg(feature = "os-rng")]
    pub fn keygen(self) -> Result<(Vec<u8>, SecretKey)> {
        let mut seeds = Zeroizing::new([0; 64]);
        crate::random(&mut *seeds)?;
        self.keygen_internal(&seeds[..32], &seeds[32..])
    }

    /// FIPS 203 §7.2 length and coefficient checks.
    pub fn check_encaps_key(self, ek: &[u8]) -> bool {
        ek.len() == self.encaps_key_len() && canonical(&ek[..PACKED * self.rank()])
    }

    /// FIPS 203 §7.3 length and embedded hash checks.
    pub fn check_decaps_key(self, dk: &[u8]) -> bool {
        if dk.len() != self.decaps_key_len() {
            return false;
        }
        let offset = dk.len() - 64;
        let hash = sha3_256(&[&dk[PACKED * self.rank()..offset]]);
        bool::from(hash.ct_eq(&dk[offset..offset + 32]))
    }

    /// Encapsulate with 32 bytes of caller-supplied fresh randomness.
    pub fn encaps_internal(self, ek: &[u8], m: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        check_len("encapsulation key", ek, self.encaps_key_len())?;
        check_len("m", m, 32)?;
        self.prepare_encaps_key(ek)?.encaps_internal(m)
    }

    /// Encapsulate using OS entropy.
    #[cfg(feature = "os-rng")]
    pub fn encaps(self, ek: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        let mut m = Zeroizing::new([0; 32]);
        crate::random(&mut *m)?;
        self.encaps_internal(ek, &*m)
    }

    /// Decapsulate after the §7.3 checks. Invalid ciphertexts of the
    /// correct length yield the implicit-rejection secret.
    pub fn decaps(self, dk: &[u8], ct: &[u8]) -> Result<SharedSecret> {
        check_len("decapsulation key", dk, self.decaps_key_len())?;
        check_len("ciphertext", ct, self.ciphertext_len())?;
        self.expand_private(dk, false)?.decaps(ct)
    }

    /// Validate and cache the public matrix, transformed vector and hash.
    pub fn prepare_encaps_key(self, ek: &[u8]) -> Result<PreparedEncapsKey> {
        check_len("encapsulation key", ek, self.encaps_key_len())?;
        if !self.check_encaps_key(ek) {
            return Err(Error::InvalidKey);
        }
        Ok(self.expand_public(ek, sha3_256(&[ek])))
    }

    /// Validate the private key and the encoding of its embedded public key.
    pub fn prepare_decaps_key(self, dk: &[u8]) -> Result<PreparedDecapsKey> {
        check_len("decapsulation key", dk, self.decaps_key_len())?;
        self.expand_private(dk, true)
    }

    fn expand_public(self, ek: &[u8], hash: [u8; 32]) -> PreparedEncapsKey {
        let k = self.rank();
        let (encoded, rho) = ek.split_at(k * PACKED);
        let mut t = vec![[0; 256]; k];
        decode_vector(&mut t, encoded);
        PreparedEncapsKey {
            param: self,
            t,
            at: matrix(rho, k, true),
            hash,
        }
    }

    fn expand_private(self, dk: &[u8], prepared: bool) -> Result<PreparedDecapsKey> {
        let k = self.rank();
        let (encoded, tail) = dk.split_at(k * PACKED);
        let (ek, tail) = tail.split_at(self.encaps_key_len());
        let (expected, z) = tail.split_at(32);
        let hash = sha3_256(&[ek]);
        // Upstream explicitly requires the additional §7.2 check for
        // prepared imports. Ordinary decapsulation uses §7.3 alone.
        if !bool::from(hash.ct_eq(expected)) || (prepared && !self.check_encaps_key(ek)) {
            return Err(Error::InvalidKey);
        }
        let mut s = Zeroizing::new(vec![[0; 256]; k]);
        decode_vector(&mut s, encoded);
        Ok(PreparedDecapsKey {
            ek: self.expand_public(ek, hash),
            s,
            z: SecretBytes::from_bytes(z),
        })
    }
}

fn canonical(encoded: &[u8]) -> bool {
    let mut invalid = 0u32;
    for triple in encoded.chunks_exact(3) {
        for x in unpack_pair(triple) {
            invalid |= (Q - 1).wrapping_sub(x as u32);
        }
    }
    invalid >> 31 == 0
}

/// The private key vector and ephemeral encryption vector have the same
/// noise parameter and nonce range in both supported parameter sets.
fn sample_vector(seed: &[u8], k: usize) -> Zeroizing<Vec<Poly>> {
    let mut vector = Zeroizing::new(vec![[0; 256]; k]);
    for (nonce, p) in vector.iter_mut().enumerate() {
        noise(p, seed, nonce);
        ntt(p);
    }
    vector
}

/// Public state for repeated encapsulations. Local representation only.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedEncapsKey {
    param: MlKemParam,
    t: Vec<Poly>,
    at: Vec<Poly>,
    hash: [u8; 32],
}

impl fmt::Debug for PreparedEncapsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PreparedEncapsKey({})", self.param.name())
    }
}

impl PreparedEncapsKey {
    /// Parameter set fixed at preparation.
    pub fn param(&self) -> MlKemParam {
        self.param
    }

    /// Encapsulate with 32 bytes of fresh caller-supplied randomness.
    pub fn encaps_internal(&self, m: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        check_len("m", m, 32)?;
        let g = Zeroizing::new(sha3_512(&[m, &self.hash]));
        let ct = self.encrypt(m, &g[32..]);
        Ok((ct, SecretBytes::from_bytes(&g[..32])))
    }

    /// Encapsulate using OS entropy.
    #[cfg(feature = "os-rng")]
    pub fn encaps(&self) -> Result<(Vec<u8>, SharedSecret)> {
        let mut m = Zeroizing::new([0; 32]);
        crate::random(&mut *m)?;
        self.encaps_internal(&*m)
    }

    fn encrypt(&self, m: &[u8], coins: &[u8]) -> Vec<u8> {
        let k = self.param.rank();
        let (du, dv) = self.param.widths();
        let mut ct = vec![0; self.param.ciphertext_len()];
        let (u, v) = ct.split_at_mut(k * 32 * du);
        let y = sample_vector(coins, k);
        let mut p = Zeroizing::new([0; 256]);
        let mut error = Zeroizing::new([0; 256]);
        for (i, row) in u.chunks_exact_mut(32 * du).enumerate() {
            dot(&mut p, &self.at[i * k..(i + 1) * k], &y);
            inv_ntt(&mut p);
            noise(&mut error, coins, k + i);
            for (x, &e) in p.iter_mut().zip(error.iter()) {
                *x = add(*x, e);
            }
            compress(row, &p, du);
        }
        dot(&mut p, &self.t, &y);
        inv_ntt(&mut p);
        noise(&mut error, coins, 2 * k);
        let mut message = Zeroizing::new([0; 256]);
        decompress(&mut message, m, 1);
        for i in 0..256 {
            p[i] = add(add(p[i], error[i]), message[i]);
        }
        compress(v, &p, dv);
        ct
    }
}

/// Cached public and secret state. Private data is wiped on drop.
pub struct PreparedDecapsKey {
    ek: PreparedEncapsKey,
    s: Zeroizing<Vec<Poly>>,
    z: SecretBytes,
}

impl fmt::Debug for PreparedDecapsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PreparedDecapsKey({}, [REDACTED])", self.param().name())
    }
}

impl PreparedDecapsKey {
    /// Parameter set fixed at preparation.
    pub fn param(&self) -> MlKemParam {
        self.ek.param
    }

    /// Public half of this prepared pair.
    pub fn encaps_key(&self) -> &PreparedEncapsKey {
        &self.ek
    }

    /// Decapsulate using the cached key, retaining implicit rejection.
    pub fn decaps(&self, ct: &[u8]) -> Result<SharedSecret> {
        check_len("ciphertext", ct, self.param().ciphertext_len())?;
        let mut m = Zeroizing::new([0; 32]);
        self.decrypt(ct, &mut m);
        let g = Zeroizing::new(sha3_512(&[&*m, &self.ek.hash]));
        let candidate = Zeroizing::new(self.ek.encrypt(&*m, &g[32..]));
        let mut key = Zeroizing::new([0; 32]);
        shake256(&[self.z.as_bytes(), ct]).read(&mut *key);
        let valid = candidate.as_slice().ct_eq(ct);
        for (dst, &src) in key.iter_mut().zip(&g[..32]) {
            dst.conditional_assign(&src, valid);
        }
        Ok(SecretBytes::from_bytes(&*key))
    }

    fn decrypt(&self, ct: &[u8], m: &mut [u8; 32]) {
        let k = self.param().rank();
        let (du, dv) = self.param().widths();
        let (u, v) = ct.split_at(k * 32 * du);
        let mut u_hat = Zeroizing::new(vec![[0; 256]; k]);
        for (p, chunk) in u_hat.iter_mut().zip(u.chunks_exact(32 * du)) {
            decompress(p, chunk, du);
            ntt(p);
        }
        let mut w = Zeroizing::new([0; 256]);
        dot(&mut w, &self.s, &u_hat);
        inv_ntt(&mut w);
        let mut value = Zeroizing::new([0; 256]);
        decompress(&mut value, v, dv);
        for i in 0..256 {
            w[i] = sub(value[i], w[i]);
        }
        compress(m, &w, 1);
    }
}

#[cfg(test)]
mod tests;
