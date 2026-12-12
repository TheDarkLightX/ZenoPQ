# Portable ML-DSA contract

The reference is [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), algorithms
1–3 and 6–8, including external 64-byte message representatives. The Rust API
tracks the ML-DSA operations of the original Rust binding at `cf5b35d`.
The portable implementation must work without calling that binding or linking
the generated kernels. HashML-DSA is outside this API.

## Parameters and encoding

Compute in the ring of polynomials modulo X^256 + 1 with coefficients modulo
8,380,417. NTT evaluation uses powers of 1753 in bit-reversed order. The
coefficient split for public keys drops 13 bits.

| Set | k | l | eta | tau | beta | gamma1 | gamma2 | omega | Challenge bytes | Public key | Secret key | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 4 | 4 | 2 | 39 | 78 | 131072 | 95232 | 80 | 32 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 6 | 5 | 4 | 49 | 196 | 524288 | 261888 | 55 | 48 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 8 | 7 | 2 | 60 | 120 | 524288 | 261888 | 75 | 64 | 2592 | 4896 | 4627 |

Pack coefficients in index order, low bit first. Use 10 unsigned bits for
`t1`, 13 bits for `4096 - t0`, 3 or 4 bits for `eta - s`, and 18 or 20
bits for `gamma1 - z`. High bits for the challenge hash use 6 bits for set
44 and 4 bits otherwise. A packed hint has omega position bytes followed by
k cumulative counts. Within a row, positions strictly increase. Counts are
nondecreasing and bounded by omega. Unused positions must be zero.

## API obligations

1. A 32-byte seed and bytes k, l expand with SHAKE256 to rho (32 bytes),
   rho-prime (64) and K (32). Expand the public matrix directly in NTT form
   with SHAKE128 from rho, column and row. Sample bounded s1 and s2 from
   rho-prime and 16-bit little-endian indices. Split A s1 + s2 into t1 and
   t0. Encode pk as rho and t1, and sk as rho, K, SHAKE256(pk,64), s1, s2,
   t0. Random key generation draws the seed from the OS.
2. Raw internal signing hashes tr and the message. Pure external signing
   inserts 0, the byte length of the context, and the context between tr
   and the message. Empty contexts still add the two-byte prefix. The mu
   interface consumes exactly 64 bytes directly. Verification must use the
   same encoding. Deterministic randomness is 32 zero bytes. Hedged signing
   consumes 32 bytes from the caller or OS.
3. Prepare secret keys only when the small coefficients are canonical and
   recomputing A s1 + s2 yields matching t0 and tr. K is independent of
   this consistency check. Plain signing applies the same validation, which
   can reject malformed keys accepted by the upstream plain interface.
   Batch use of prepared keys must preserve the public key, parameter,
   signature bytes, and verification result. Cache the expanded public
   matrix and transformed fixed operands. Prepared secrets have redacted
   debug output. Wipe owned secret caches and sensitive work buffers on drop.
4. Derive the mask seed from K, randomness and mu. Attempt counter j uses
   nonces l*j through l*j+l-1. Never reuse a nonce. Stop with SigningFailed
   when no complete group remains in the 16-bit space. Use the first group
   satisfying all strict norm bounds and the inclusive hint-weight bound
   in algorithm 7. Encode exactly the challenge, z vector and canonical hints.
5. Reject incorrect byte lengths, contexts over 255 bytes, noncanonical
   hints, out-of-range z or failure to reproduce the challenge. Verification
   returns a Boolean. Signing and key-generation errors return no output.
   Require exact equality with every applicable ACVP answer for all three
   modes and all three sets.
6. Check NTT round trips and multiplication against independent literal
   negacyclic convolution. Check packing boundaries, decomposition boundaries,
   malformed encodings, context and length limits and prepared-key reuse.

## Assurance limits

This is experimental cryptographic code. Safe Rust checks memory access.
The tests establish agreement on the recorded inputs. No proof of full
cryptographic correctness, constant-time execution or physical fault
resistance is implied. Sampling and signing use rejection loops. Secret
erasure at the machine level, internal compiler copies and RNG quality
are outside these checks.
