# ZenoPQ experimental Rust SLH-DSA signer

The [specification](SPECIFICATION.md) describes the external pure signing API,
job dependencies, cache format, faults, memory ownership and publication rule.
This crate is opt-in. Existing consumers of [the Rust binding](../rust) keep
the upstream implementation. This crate is unpublished and unaudited.

## Scope of verification

Verus checks [the executable control core](control/src/lib.rs) against
[the mathematical predicates](control/src/contract.rs). Cargo links that
same source. A negative control deliberately removes the snapshot check and
requires Verus to reject the weakened implementation at the publication
postcondition.

| Property | Evidence | Boundary |
|---|---|---|
| Key shape, context, randomness, capacity and allowed prefix | Verus plus status and sentinel tests | Caller supplies randomness. Rust borrows enforce disjointness. |
| Parameter table, signature and cache lengths | Verus over integer arithmetic and machine bounds | The wrapper selects the set and supplies leaf counts. |
| Unique range ownership, balanced cuts, nonoverlap of successive splits and ticket inversion | Verus plus 648 exhaustive set/depth/thread layouts | The queue mutex, Rayon scheduling and kernel writes are trusted. |
| Bytewise merge | Verus proves OR and zero identity for both inputs | The upstream packed-tree ABI supplies a single contributing path. |
| Phase order, refusal, exact slot count, every byte zero, candidate equality | Verus over the state transitions and actual comparison loops | Native success bits and the shell's calls of these transitions are assumed truthful. |
| Signature release | A move-only permit borrows the approved bytes through native release. Verus checks the final equality decision. | Native release, the zeroing guard and the ABI are tested separately. |
| Cache choice | Verus proves feasibility, minimum modeled cost and ties for all u64 costs and counts | Supplied measurements need to represent future calls. |

The scheduler crate forbids unsafe Rust. Its [native dependency](native/src/lib.rs)
isolates C calls and the test oracle. The kernel source, C ABI, Rayon,
compiler, solver and platform form part of the trusted base. The proof
does not cover the complete multithreaded execution, cryptographic primitives,
physical fault resistance, side-channel behavior or erasure at machine level.
Run the published bindings for applications that need the upstream API.

## Design

Workers and the caller claim disjoint ranges from a short-lived queue.
They run the kernels outside its mutex. A ticket determines the tree family,
tile and primary or twin role without a heap record per job. Tree roots and
paths stay private until the phase joins. A second phase writes WOTS records.
The verification phase reads an immutable copy of the entire candidate.
The original must still equal that copy after verification. Publication uses
the copy and the exact verification evidence borrowed by the permit.

At cache depth zero with at least eight threads and eight XMSS parts, the
constructor validates the key using independent top-tree tiles and both
reductions. Other uncached cases use key generation as in the C reference.
The pool joins before persistent buffers are destroyed. Each private byte
buffer has a fixed used length and invokes the upstream wipe at drop.

The optional `plan_cache` takes three optional `Profile` values in depth
order, a request count and a budget for the cache alone. Measure first use
and warm signing on the target hardware. Pass the chosen depth explicitly to
`Signer::new`. Only public workload data belongs in this decision.

## Replay

Run in this directory on Linux x86-64 with GCC, Python 3, Rust 1.100.1
and [Verus 0.2026.12.06.d8ac11a](https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.12.06.d8ac11a).
Place the release's verus executable on PATH or set VERUS to its path.
Use the generated source shipped at upstream commit
[cf5b35d](https://github.com/cleverlang/clever-pq/tree/cf5b35d21b350a293f1af6ff85c27abaeea2b3b7).
The local native build uses the current CPU. Do not distribute this binary
across machines with different CPU features.

```sh
export RUSTFLAGS="-C target-cpu=native"
./verify.sh
cargo fmt --all --check
cargo test --release --locked --lib -- --test-threads=1
cargo build --release --locked --bin bench
```

To run all external pure signing vectors, check out the
[vector source](https://github.com/gakonst/fastslhdsa/tree/12003f01c43f0cac9bc1a644b477d8da9a3cc650/vectors/acvp)
and set FASTSLHDSA to its root. The test requires 14 applicable cases for
each of the 12 sets. The unwind test catches a deliberate panic and checks
the poisoned-handle path.

```sh
python3 ../../tools/import_slhdsa_acvp.py "$FASTSLHDSA/vectors/acvp" ../../tests/vectors/slhdsa
export PQ_VECTORS="$(cd ../../tests/vectors/slhdsa && pwd)"
cargo test --release --locked --lib -- --include-ignored --test-threads=1
./sanitize.sh glue
```

The sanitizer command instruments the C bridge and reference scheduler.
Use `./sanitize.sh full` to include the generated kernel file. On a traced
host, LeakSanitizer may be unavailable. The recorded bridge run used
`ASAN_OPTIONS=detect_leaks=0` and makes no leak-detection claim.

[Measurement plan](BENCHMARK.md) and [results](RESULTS.md) cover the paired
benchmark. The commands assume CPU IDs 0 through 7 are available.

```sh
mkdir -p evidence
python3 run_pairs.py target/release/bench fresh-a evidence/fresh-a.csv
python3 run_pairs.py target/release/bench fresh-b evidence/fresh-b.csv
python3 run_pairs.py target/release/bench controls evidence/controls.csv
```
