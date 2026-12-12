# ML-KEM arithmetic check

Run from the portable crate root with Python 3.10+ and Verus
0.2026.12.06.d8ac11a on PATH, or set VERUS to the executable.

```sh
python3 proofs/mlkem/check.py
cargo test --release --locked --lib ml_kem
```

The harness extracts the actual nine Rust function bodies and modulus
from [arith.rs](../../src/ml_kem/arith.rs), adds Verus contracts and inserts
proof-only blocks. It compares the bodies after removing those blocks
and prints both source and proof-input hashes. Verus runs with
`--no-cheating`. The Rust library has no verifier dependency. The proof
counts include intermediate bit-vector and arithmetic assertions. They
are separate from the seven Rust tests.

| Function | Quantified domain | Postcondition |
|---|---|---|
| div_q | Every u32 | Exact floor division by 3329 |
| reduce | Every u32 | Canonical residue modulo 3329 |
| fold | 0 through 6657 | Canonical residue modulo 3329 |
| add, sub, mul | Every pair of canonical residues | Canonical sum, difference or product modulo 3329 |
| unpack_pair | Every three-byte input | Two 12-bit values that reconstruct the input in little-endian order |
| quantize | Every canonical residue, widths 1, 4, 5, 10 and 11 | Rounded compression modulo 2ᵈ |
| expand | Every in-range code at those widths | Rounded decompression to a canonical residue |

For the reciprocal computation, the shifted product is within one of
the exact quotient. This bounds the tentative remainder below 6658.
An unsigned borrow distinguishes the two possible corrections. The
argument covers all 32-bit inputs, including the largest accumulator.

The script also changes the quotient correction, the high coefficient
alignment and the compression rounding term one at a time. Each variant
must fail its intended postcondition. A build error alone fails the replay.

The harness relies on source extraction, Rust and Verus integer semantics
and their toolchains. Callers must meet the given preconditions. The
result does not verify all call sites, the NTT loops, the hash functions,
sampling, ciphertext handling, constant-time behavior, or complete ML-KEM.
See the [module contract](../../spec/ML-KEM.md) for test coverage.
