#![forbid(unsafe_code)]
//! Experimental portable post-quantum primitives. See spec/Scope.md.
//! Common API adapted from clever-pq, copyright 2026 betterclever.
//! ZenoPQ changes the backend, equality, randomness and erasure.

use core::{fmt, ops::Deref};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub mod ml_dsa;
pub mod ml_kem;
pub mod slh_dsa;
mod sponge;

/// Optional Clever-backed checked signing and scheduling.
#[cfg(feature = "clever-scheduler")]
pub use scheduler as clever;

/// Errors reported by the safe API. Verification never errors: it returns `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An input had the wrong length for the selected parameter set.
    InvalidLength {
        /// Which input (`"secret key"`, `"addrnd"`, ...).
        what: &'static str,
        /// The length the parameter set requires.
        expected: usize,
        /// The length that was passed.
        actual: usize,
    },
    /// A context string longer than the 255 bytes FIPS 204/205 allow.
    ContextTooLong(usize),
    /// The fault-hardened signer's self-check failed (a fault, or an inconsistent secret key).
    /// No signature is released.
    FaultDetected,
    /// The signer reported failure.
    SigningFailed,
    /// The key encoding or consistency check failed.
    InvalidKey,
    /// The OS random number generator failed.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidLength {
                what,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "invalid {what} length: expected {expected} bytes, got {actual}"
                )
            }
            Error::ContextTooLong(n) => write!(f, "context is {n} bytes and exceeds 255"),
            Error::FaultDetected => f.write_str("signing fault detected"),
            Error::SigningFailed => f.write_str("signing failed"),
            Error::InvalidKey => f.write_str("key encoding or consistency check failed"),
            Error::Rng => f.write_str("OS random number generator failed"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Where a signer's randomness comes from.
///
/// For SLH-DSA this is `opt_rand` (`n` bytes) and for ML-DSA it is `rnd` (32 bytes).
#[derive(Clone, Copy, Default)]
pub enum Randomness<'a> {
    /// The deterministic variant: SLH-DSA uses `opt_rand = PK.seed`, ML-DSA uses `rnd = 0^32`.
    Deterministic,
    /// The hedged variant with caller-supplied randomness (known-answer tests, ACVP).
    Hedged(&'a [u8]),
    /// The hedged variant with fresh OS randomness. This is the recommended default.
    #[default]
    Os,
}

/// Secret bytes (a secret key or shared secret). They are wiped when dropped, and `Debug`
/// does not print them.
#[derive(Clone)]
pub struct SecretBytes(pub(crate) Box<[u8]>);

/// A secret key.
pub type SecretKey = SecretBytes;

/// An ML-KEM shared secret.
pub type SharedSecret = SecretBytes;

impl SecretBytes {
    #[allow(dead_code)]
    pub(crate) fn zeroed(len: usize) -> Self {
        SecretBytes(vec![0u8; len].into_boxed_slice())
    }
    /// Wraps existing secret bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        SecretBytes(bytes.into())
    }
    /// The raw secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {}])", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }
}
impl Eq for SecretBytes {}

impl fmt::Debug for Randomness<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deterministic => "Deterministic",
            Self::Hedged(_) => "Hedged([REDACTED])",
            Self::Os => "Os",
        })
    }
}

pub(crate) fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| {
        buf.zeroize();
        Error::Rng
    })
}

pub(crate) fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<()> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what,
            expected,
            actual: bytes.len(),
        })
    }
}

pub(crate) fn check_ctx(ctx: &[u8]) -> Result<()> {
    if ctx.len() <= 255 {
        Ok(())
    } else {
        Err(Error::ContextTooLong(ctx.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secrets_and_randomness() {
        let key = SecretBytes::from_bytes(&[13, 14, 15]);
        assert_eq!(key, key.clone());
        assert_ne!(key, SecretBytes::from_bytes(&[13, 14, 16]));
        assert_ne!(key, SecretBytes::from_bytes(&[13, 14]));
        assert_eq!(format!("{key:?}"), "SecretBytes([REDACTED; 3])");
        assert_eq!(
            format!("{:?}", Randomness::Hedged(&key)),
            "Hedged([REDACTED])"
        );
        assert!(matches!(Randomness::default(), Randomness::Os));
    }
}
