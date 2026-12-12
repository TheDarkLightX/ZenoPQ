# ZenoPQ for Rust

The portable crate implements the public cryptographic operations of the
[upstream Rust binding at cf5b35d](https://github.com/cleverlang/clever-pq/tree/cf5b35d21b350a293f1af6ff85c27abaeea2b3b7/bindings/rust).
It is an experimental, unpublished library. Start in `bindings/zenopq`.

```sh
cargo run --release --locked --example portable
cargo test --release --locked
```

The [portable example](examples/portable.rs) checks an encapsulated shared
secret, signs with a prepared ML-DSA key and verifies a hardened SLH-DSA
signature. Use the crate as a Cargo path dependency with the name `zenopq`.
Existing consumers of `clever-pq` keep their original implementation.

## What the portable build provides

| Default feature | Parameter sets | Operations |
|---|---|---|
| [ml-kem](spec/ML-KEM.md) | 768, 1024 | Key generation, key checks, encapsulation, decapsulation with implicit rejection and prepared keys |
| [ml-dsa](spec/ML-DSA.md) | 44, 65, 87 | Key generation, prepared keys, internal signing and verification, pure messages with context and external 64-byte μ |
| [slh-dsa](spec/SLH-DSA.md) | SHA2 and SHAKE, each with 128s/f, 192s/f and 256s/f | Key generation, internal and pure messages, hardened signing, all 12 prehash identifiers and verification |
| `os-rng` | All enabled families | OS-backed key generation, encapsulation and hedged signing |

The [common contract](spec/Scope.md) covers input validation, randomness
and return values. All families support explicit inputs for reproducible
tests. Disable defaults to select families or supply your own entropy.

```sh
cargo check --release --locked --no-default-features --features ml-kem,ml-dsa
```

Plain ML-DSA signing checks secret key consistency as strictly as prepared
signing and can reject malformed keys that upstream accepts. SLH-DSA
repeats intermediate computations and verifies the candidate before
release. Compiler behavior and physical fault resistance require separate
evaluation. The scope follows the Rust binding and excludes ML-KEM-512
and a separate HashML-DSA interface.

## Optional Clever signing

`clever-scheduler` exposes [the native-backed signer](../rust-signer/README.md)
as `zenopq::clever`. With `slh-dsa` enabled, `SlhDsaParam::clever_parameters()`
maps a portable set to its scheduler parameters. Portable methods keep
their Rust implementation. The scheduler uses the generated kernels and
requires the native toolchain. Its native dependency contains the FFI.

```sh
cargo run --release --locked --features single-scope --example checked_batch
```

The [batch example](examples/checked_batch.rs) signs and verifies 256
synthetic requests. It illustrates two decisions with example profiles.
Collect measurements on the intended host before using [the selector](../rust-signer/BATCH.md).
It chooses the first eligible minimum under the supplied limits. Each
independent signer holds another copy of the key. A service-time limit
on measured samples cannot guarantee future request latency.

`single-scope` opts into one worker scope for uncached SHA2-128f with
eight threads. `all-scopes` extends it to all 648 supported combinations.
`staged-wots` changes only the uncached eight-thread SHA2-128f case.
See [the dispatch table](../rust-signer/ALL-SCOPES.md) and
[batch measurements](../rust-signer/measurements/batch/README.md).

## Reproducing the checks

The recorded run used Linux x86-64, Rust 1.100.1 and GCC 14.2. Use
Python 3.10 or later with assertions enabled. The short suite above skips
the slow tests. For the complete suite set `FASTSLHDSA` to a checkout of
[the pinned vector source](https://github.com/gakonst/fastslhdsa/tree/12003f01c43f0cac9bc1a644b477d8da9a3cc650/vectors/acvp).

```sh
python3 ../../tools/import_slhdsa_acvp.py "$FASTSLHDSA/vectors/acvp" ../../tests/vectors/slhdsa
export PQ_VECTORS="$(cd ../../tests/vectors/slhdsa && pwd)"
cargo test --release --locked --lib -- --include-ignored --test-threads=3
python3 upstream.py --full
```

The portable vector suite checks 160 ML-KEM, 480 ML-DSA and 1,248 SLH-DSA
cases. SLH-DSA includes 120 key generations, 624 exact signing outputs
and 504 verification results. [upstream.py](upstream.py) builds the two
unchanged upstream integration test files against the portable library
under the original crate name. The full run passed 7 lattice and 25
hash-based tests. They reuse some of the same vectors.

The following checks also require the native toolchain.

```sh
python3 features.py
cargo test --locked --release --all-features --lib -- --include-ignored --test-threads=3
bash oracle/run.sh
```

[features.py](features.py) builds all 16 combinations of the portable
switches, checks four scheduler features and runs interoperability tests.
[The comparison suite](oracle/tests/compare.rs) calls both implementations
in one process for all 17 parameter sets and exercises the 12 prehash
identifiers. The standard build compiles the bundled generated source.
To reuse an object built from that same source, set `PQ_CLEVER_OBJECT`
to its absolute path. The comparison script prints its SHA-256 digest.
The qualification run reused a local object with digest
`2b8cf35990aefb369843b553dca47a9c3ad488ea385ccaecc649907ab417a5a2`.
Build for the intended CPU. Follow the [scheduler replay instructions](../rust-signer/README.md#replay)
for the signing matrix and native bridge tests.

## Proof coverage

Run `bash prove.sh` with Verus 0.2026.12.06.d8ac11a and Lean 4.30.0
on PATH, or set `VERUS` and `LEAN` to the corresponding executables.
The scripts deliberately require the verifier to reject altered code.
Expected diagnostics from those controls appear in the log.

| Source and model | Verus checks reported | Deliberate changes rejected |
|---|---:|---:|
| [ML-KEM reduction, arithmetic and packing](proofs/mlkem/README.md) | 62 | 3 |
| [ML-DSA decomposition, rounding and hints](proofs/mldsa/README.md) | 4 | 3 |
| [Keccak round and permutation loop](spec/Sponge.md) | 9 | 1 |
| [Scheduler controls and profile selection](../rust-signer/README.md#scope-of-verification) | 71 | 6 |

The portable checks extract Rust bodies and add contracts and proof steps.
The scheduler uses its verified control source in Cargo. Lean checks
[permutation coordinates](proofs/sponge/Keccak.lean),
[SLH-DSA layout bounds](proofs/SlhBounds.lean), workspace size, job
accounting, assembly and [worker leases](../rust-signer/LEASES.md).

These results leave the full algorithms, extraction scripts, dependencies,
native kernels, OS entropy, synchronization implementation, compiler and
machine behavior in the trust boundary. They establish neither end-to-end
cryptographic security nor constant-time behavior, complete erasure,
FIPS validation or readiness for production. The code has no independent
security audit.

The common API and tests draw on the original work, copyright 2026
betterclever. See [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).
