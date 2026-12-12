# Portable SLH-DSA contract

The portable backend implements [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf)
algorithms 18–25 in safe Rust. Its reference for observable behavior is the
SLH-DSA surface in `bindings/rust` at clever-pq revision `cf5b35d`.
The portable path does not call the native signer. The optimized native
signer, its worker schedules, caches and release protocol are separate.

Each geometry has a SHA2 and a SHAKE instantiation. Sizes below are bytes.
The hypertree has d layers of XMSS height h. FORS contains k trees of
height a. The digest is m bytes.

| Shape | n | d | h | k | a | m | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|
| 128s | 16 | 7 | 9 | 14 | 12 | 30 | 7856 |
| 128f | 16 | 22 | 3 | 33 | 6 | 34 | 17088 |
| 192s | 24 | 7 | 9 | 17 | 14 | 39 | 16224 |
| 192f | 24 | 22 | 3 | 33 | 8 | 42 | 35664 |
| 256s | 32 | 8 | 8 | 22 | 14 | 47 | 29792 |
| 256f | 32 | 17 | 4 | 35 | 9 | 49 | 49856 |

## Inputs and encodings

1. A secret key contains SK.seed, SK.prf, PK.seed and the root at layer
   d−1, in that order. Each field contains n bytes. The last two fields
   are the public key. Seeded generation must exactly reproduce these bytes.
   Random generation requests 3n bytes from the OS.
2. Internal mode processes the exact input. Pure mode prefixes zero, the
   one-byte context length and the context. Prehash mode prefixes one,
   the one-byte context length, the context and the 11-byte DER encoding
   of the selected hash OID to the prehashed raw message. The ABI selectors
   1–12 map to OID final arcs 1, 3, 11, 12, 4, 2, 5, 6, 7, 8, 9, 10.
   SHAKE128 and SHAKE256 prehash outputs are 32 and 64 bytes respectively.
3. Deterministic signing uses PK.seed as opt_rand. Hedged mode requires
   exactly n additional random bytes. OS mode samples n bytes. Fail on
   entropy errors. Validate the secret key size, then context (0–255),
   then additional randomness. Verification rejects malformed lengths.
4. Encode an n-byte randomizer, k FORS records of (1+a)n bytes and d
   XMSS records of (2n+3+h)n bytes. Parse the digest as k big-endian
   a-bit digits, then the low (d−1)h bits of the next whole bytes, then
   the low h bits of the remainder. A 64-bit tree index retains every bit.
   WOTS+ uses base 16 and a three-digit checksum. SHA2 uses compressed
   22-byte addresses with preseeded hash blocks. SHAKE uses full addresses.
   FORS node indices include the tree offset. XMSS parent addresses have
   a cleared key-pair field.

## Refusal and checks

Compute the randomizer twice. Confirm the FORS public key by repeating
the computation before using it as a WOTS+ input. Recompute every
nonterminal XMSS root before advancing. The top root must equal the one
in the key. Verify a private copy of the signature against the original
request, check its equality to the candidate and release only on success.
Return FaultDetected for a failed hardened call and SigningFailed for the
other modes. Internal signing also reports a failed self-check. Key
generation and signing do not expose partially constructed secret keys
or signatures. Guard seed buffers, randomness and signature candidates
with zeroization on drop. Compute full WOTS+ chains for signing and
select private digits with masks.

Compare seeded key generation, signatures and verification outcomes with
external ACVP cases, including both randomness choices and all input
modes. Exercise malformed signatures, contexts, inconsistent keys and
cross-mode rejection. Use fixed seeds only in tests.

This is a research implementation. Redundant source computations and
self-verification do not prove independent machine execution, physical
fault resistance, constant-time behavior, compiler erasure, FIPS validation
or parity with the native implementation's hardening. No Verus or Lean
proof of these cryptographic functions is claimed.

## Replay

The [Lean model](../proofs/SlhBounds.lean) covers the shape table,
digest partition, FORS bit and absolute leaf ranges, per-layer record
bounds, tree index decomposition, convergence to the top tree and the
three-digit WOTS+ checksum. Both hash families share these arithmetic
obligations. The model uses natural numbers and a list of bytes. Equality
with the compiled Rust implementation is outside its scope.

With Lean 4.30.0 and the vector directory produced by
[the upstream importer](../../../tools/import_slhdsa_acvp.py), run the
following commands from `bindings/zenopq`. The external suite requires
`PQ_VECTORS` to name that directory. It checks 120 key generation cases,
624 signatures and 504 verification decisions.

```sh
lean proofs/SlhBounds.lean
cargo test --release --locked --lib slh_dsa::
cargo test --release --locked --lib slh_dsa:: -- --ignored --nocapture
```

The default tests include compact known answers derived from NIST
ACVP-Server [sigGen test cases 117 and 371](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205).
Default tests compare digests of the signatures. The full imported
suite checks the exact signature bytes.
