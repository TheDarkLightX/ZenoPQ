# ZenoPQ

ZenoPQ is an independent research fork of [cleverlang/clever-pq](https://github.com/cleverlang/clever-pq).
The new [zenopq crate](bindings/zenopq/README.md) implements all 17 parameter sets
exposed by the upstream Rust binding in portable Rust. It forbids unsafe
Rust in the crate and builds without the generated C kernels by default.
The original bindings and kernels remain unchanged.

| Use | Entry point |
|---|---|
| Key exchange, signing and verification | [Portable example](bindings/zenopq/examples/portable.rs) and [API contracts](bindings/zenopq/spec/Scope.md) |
| SLH-DSA signing with the original Clever kernels | [Rust scheduler](bindings/rust-signer/README.md) and [all 648 configurations](bindings/rust-signer/ALL-SCOPES.md) |
| Multiple independent signing requests | [Batch example](bindings/zenopq/examples/checked_batch.rs), [resource limits](bindings/rust-signer/BATCH.md) and [measurements](bindings/rust-signer/measurements/batch/README.md) |
| Reproduce the checks | [Vector tests, upstream comparisons and proof coverage](bindings/zenopq/README.md#reproducing-the-checks) |

```sh
cd bindings/zenopq
cargo run --release --locked --example portable
```

In the measured uncached SHA2-128f workload with 256 queued requests and
eight signing threads, the optional four-signer Rust batch configuration
delivered 28.29% higher paired throughput than one Rust signer. It held
four copies of the key and signer state. The comparison with four C
signers was inconclusive. These measurements apply to the Clever-backed
scheduler only.

This is experimental, unaudited software. Verus checks selected arithmetic,
permutation and scheduling code. Lean checks mathematical models of layout,
job accounting and publication. End-to-end cryptographic correctness,
machine-level timing and physical fault resistance remain open.

ZenoPQ contributors modified this README and added `bindings/zenopq`
and `bindings/rust-signer`. The original code is copyright 2026 betterclever.
See [LICENSE](LICENSE) and [NOTICE](NOTICE) for attribution and terms.
ZenoPQ has no affiliation with the upstream developers.

## Original upstream README

The following installation instructions, package names and measurements
describe the original project. They do not measure ZenoPQ.

# clever-pq

Fast, formally verified **ML-KEM**, **ML-DSA** and **SLH-DSA** (FIPS 203 / 204 / 205) written in Clever, shipped as one zero-dependency C file plus prebuilt WebAssembly for 11 languages.
160/160 `@noabort(strict)` exports, 0 `unsafe`, 542 Lean 4 theorems and compiler-enforced `Secret<..>` constant-time types, with fault-hardened SLH-DSA signing by default.

## Benchmarks

Interactive charts (all 12 SLH-DSA sets, Wasm, linear/log views): **[cleverlang.org/pq](https://cleverlang.org/pq)** · full tables and raw logs: **[BENCHMARKS.md](BENCHMARKS.md)**.

<img alt="ML-KEM and ML-DSA: geomean speedup vs OpenSSL for clever-pq, libcrux, liboqs and RustCrypto" src="docs/charts/mlkem-mldsa.png" width="920">

ML-KEM 3.52× / 4.46× and ML-DSA 3.90× / 2.05× OpenSSL (M5 Max / Zen 5), ahead of every other library in all four cards.

**Prepared keys (new in 0.2.0).** A key used many times can be expanded once (`prepare_*`), so later operations skip the matrix sampling and hashing. Prepared ML-KEM encaps is 2.7–3.0× faster than plain, and prepared ML-DSA verify is 2.4–3.7× faster. clever-pq is faster than [rscrypto](https://github.com/loadingalias/rscrypto) in both modes on M5 Max and Zen 5: plain clever-pq vs typed rscrypto on all 15 operations (geomean 1.49× / 1.76×), and prepared vs prepared on all 10 (geomean 1.38× / 1.58×). [Details](BENCHMARKS.md#ml-kem-and-ml-dsa-vs-rscrypto-with-prepared-keys).

<img alt="SLH-DSA-SHA2-128s on AMD EPYC Zen 5: speed vs OpenSSL, library to library" src="docs/charts/slhdsa-zen5.png" width="920">

<img alt="SLH-DSA-SHA2-128s on Apple M5 Max: speed vs OpenSSL, library to library" src="docs/charts/slhdsa-m5.png" width="920">

SLH-DSA-SHA2-128s, fault-hardened clever-pq Signer: 4.83× OpenSSL on Zen 5 (21.9× on 8 threads), 1.31× on M5 Max (18.9× on 16 threads).

> [!WARNING]
> One bit-flip during unhardened SLH-DSA signing can leak the secret key. rust-pq, OpenSSL, RustCrypto, liboqs and the benchmark-only "no self-checks" builds skip fault checks, so don't use them for hardware wallets, HSMs, validator keys, code signing or long-lived keys. clever-pq always signs fault-hardened.

## Install

| Language | Install / build |
|---|---|
| **C** | Copy [`dist/clever_pq.{c,h}`](dist/) · or `make && make install` · or CMake |
| **C++20** | `#include "clever_pq.hpp"` · [bindings/cpp](bindings/cpp/README.md) |
| **Rust** | `cargo add clever-pq --git https://github.com/cleverlang/clever-pq` |
| **Python** | `pip install 'clever-pq @ git+https://github.com/cleverlang/clever-pq#subdirectory=bindings/python'` |
| **JS / TS / Wasm** | Zero-build Wasm · [bindings/node](bindings/node/README.md) |
| **Go** | cgo · [bindings/go](bindings/go/README.md) |
| **Zig** | `zig fetch --save git+https://github.com/cleverlang/clever-pq` |
| **Swift** | SwiftPM `https://github.com/cleverlang/clever-pq.git` · [bindings/swift](bindings/swift/README.md) |
| **Ruby** | `gem "clever_pq", git: "https://github.com/cleverlang/clever-pq", glob: "bindings/ruby/*.gemspec"` |
| **Java / Kotlin** | JNI · [bindings/java](bindings/java/README.md) |
| **C# / .NET** | [bindings/dotnet](bindings/dotnet/README.md) |

## Quick start

```python
import clever_pq

pk, sk = clever_pq.SLH_DSA_SHA2_128F.keygen()
sig = clever_pq.SLH_DSA_SHA2_128F.sign_hardened(sk, b"message", b"ctx")
assert clever_pq.SLH_DSA_SHA2_128F.verify(pk, b"message", sig, b"ctx")
```

```rust
use clever_pq::{slh_dsa::SlhDsaParam, Randomness};

let p = SlhDsaParam::Sha2_128f;
let (pk, sk) = p.keygen()?;
let sig = p.sign_hardened(&sk, b"message", b"ctx", Randomness::Os)?;
assert!(p.verify(&pk, b"message", b"ctx", &sig));
```

Reusing a key? Prepare it once (C: `pq_mldsa65_prepare_pk` / `pq_mldsa65_verify_prepared`, and the same for ML-KEM):

```rust
use clever_pq::{ml_dsa::MlDsaParam, Randomness};

let p = MlDsaParam::MlDsa65;
let (pk, sk) = p.keygen()?;
let (psk, ppk) = (p.prepare_secret_key(&sk)?, p.prepare_public_key(&pk)?); // once per key
let sig = psk.sign(b"message", b"ctx", Randomness::Os)?;
assert!(ppk.verify(b"message", b"ctx", &sig)); // ~3× faster than p.verify(&pk, ..)
```

Every other language: [`bindings/`](bindings/). Prepared keys are in C/C++, Wasm and Rust so far.

## Docs & License

- [cleverlang.org/pq](https://cleverlang.org/pq): interactive benchmarks.
- [BENCHMARKS.md](BENCHMARKS.md): every table, the method and the raw logs.
- [proofs/](proofs/) and [tests/run.sh](tests/run.sh): the Lean 4 proofs and the full verification gate (ACVP, fuzzing, fault injection).

**License:** [Apache-2.0 WITH LLVM-exception](LICENSE).
