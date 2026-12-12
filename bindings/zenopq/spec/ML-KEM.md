# Portable ML-KEM contract

The scope is the two parameter sets exposed by the existing Rust binding.
The normative algorithms and byte encodings are those of
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), Algorithms 1–21.
The interface follows [the upstream binding](../../rust/src/ml_kem.rs).
There is no native dependency in this module.

| Set | Rank k | dᵤ | dᵥ | Encapsulation key | Decapsulation key | Ciphertext |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 | 3 | 10 | 4 | 1,184 | 2,400 | 1,088 |
| ML-KEM-1024 | 4 | 11 | 5 | 1,568 | 3,168 | 1,568 |

Lengths are in bytes. The two noise parameters both equal 2. All seeds,
message randomness, shared secrets and rejection secrets are 32 bytes.
The polynomial ring is Z₃₃₂₉[X]/(X²⁵⁶ + 1). The transform uses the root 17
and bit reversal of seven bits. Store canonical residues, including after
decoding a 12-bit value modulo 3329. Byte encodings use low bits first.
Compress by rounding 2ᵈx/3329 to nearest and reducing modulo 2ᵈ. Decompress
by rounding 3329x/2ᵈ to nearest, resolving halves upward.

## Inputs and results

1. Key generation takes independent uniform seeds d and z. Expand G(d ‖ k)
   into the public matrix seed and private sampling seed. Use nonces
   0 through k−1 for the secret vector and k through 2k−1 for the error.
   Generate the matrix entry A[i,j] from SHAKE128(seed ‖ j ‖ i) with
   12-bit rejection sampling. All index and rank suffixes are single bytes.
   Encode the transformed public vector and seed as ek. Return dk as the
   encoded transformed secret vector, ek, H(ek) and z in order.
2. An encapsulation key must have the exact length and canonical encoded
   coefficients below 3329. Check its length and then the explicit message
   randomness length before reporting an invalid key. Derive K and coins
   from G(m ‖ H(ek)). Encrypt m using the transposed matrix, the public
   vector and noise nonces 0 through 2k inclusive. Return ciphertext and K.
3. An ordinary decapsulation key must have the exact length and correct
   embedded H(ek). Check the key and ciphertext lengths before comparing
   the hash. For an admitted ciphertext decrypt m′, derive K′ and coins
   from G(m′ ‖ H(ek)), then re-encrypt. Compute J(z ‖ ciphertext)
   unconditionally. Select K′ for full ciphertext equality and J otherwise.
   Every admitted ciphertext returns exactly one shared secret. The result
   type has no ciphertext validity flag.
4. H is SHA3-256, G is SHA3-512, and J is 32 bytes from SHAKE256. Sample
   each polynomial of centered binomial noise from 128 SHAKE256 bytes of
   the private seed and its one-byte nonce. Use OS randomness in the
   convenience methods, propagating failures. Explicit seeds are for
   callers who control the required randomness, including test fixtures.
5. Return InvalidLength with the upstream field name, expected length and
   actual length for the first length violation. Failed key checks yield
   InvalidKey. The boolean key-check APIs return false on length mismatch.
   Prepared decapsulation additionally validates the embedded encapsulation
   key, as the upstream prepared API does. A correct embedded hash alone
   does not establish canonical encoding or prove a key pair corresponds.
6. Prepared operations must reproduce ordinary outputs byte for byte on
   all admitted inputs. Cache the transformed public vector, expanded matrix
   and public hash. For a prepared private key also cache the secret vector
   and z. Opaque prepared state stays local, immutable and reusable.

## Implementation and acceptance

Use safe Rust. Guard private expansion buffers and secret polynomial vectors
for wiping on drop. Do not print prepared secret material. Avoid variable
division on secret data and secret-indexed lookups. Public matrix rejection
sampling may vary with the public seed. Use a full comparison and masked
selection for implicit rejection. Compiler spills, timing of machine code,
OS randomness quality and cryptographic security require separate review.

Check both sets against all 160 supplied ACVP cases, matching every output
byte. Include rejection and prepared paths. Test all supported compression
widths over their complete residue and code ranges. Check inverse transform
and multiplication against a direct negacyclic product. Cover incorrect
lengths, the canonical boundary, an incorrect embedded hash, modified
ciphertexts, prepared reuse and OS-random round trips. These are executable
tests of the implementation. They do not establish a formal proof of the
cryptographic primitives or validation of the resulting module.
