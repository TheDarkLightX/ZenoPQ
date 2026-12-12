# ZenoPQ experimental Rust SLH-DSA signer

The [specification](SPECIFICATION.md) describes the external pure signing API,
job dependencies, cache format, faults, memory ownership and publication rule.
This crate is opt-in. Existing consumers of [the Rust binding](../rust) keep
the upstream implementation. This crate is unpublished and unaudited.

The optional [single-scope scheduler](SCHEDULING.md) keeps helpers available
across phases on uncached SHA2-128f with eight threads. Enable it with
`--features single-scope`. The compact scheduler remains the default for
this crate. The research feature `staged-wots` enables `single-scope` and
selects early preparation on that same configuration. It missed the
[performance target](SCHEDULING.md#measurements).

Enable [all-scopes](ALL-SCOPES.md) to run one scope for every set,
worker count and cache depth. Adding `staged-wots` to that build changes
only the uncached eight-thread SHA2-128f case. The [lease model](LEASES.md)
describes worker ownership through completion and withdrawal.

For independent requests, [BatchSigner](BATCH.md) chooses the fastest
eligible profile supplied by the caller under thread, signer payload,
service and CPU limits. See [the working example](../zenopq/examples/checked_batch.rs)
and [paired measurements](measurements/batch/README.md). Each signer
retains a separate copy of the secret key.

## Scope of verification

Verus checks [the executable control core](control/src/lib.rs) against
[the mathematical predicates](control/src/contract.rs). Cargo links that
same source. The proof script requires rejection of six deliberately
incorrect variants. They skip snapshot comparison, leave a nonzero byte
after a snapshot, accept an incomplete write count, omit the pending
record check, change the tie rule or bypass a service limit.

| Property | Evidence | Boundary |
|---|---|---|
| Key shape, context, randomness, capacity and allowed prefix | Verus plus status and sentinel tests | Caller supplies randomness. Rust borrows enforce disjointness. |
| Parameter table, signature and cache lengths | Verus over integer arithmetic and machine bounds | The wrapper selects the set and supplies leaf counts. |
| Job claims, ticket inversion and root offsets | Verus checks the cursor step, decoding, inverse and family lengths. All 648 layouts and real signing configurations were tested. | The mutex, scoped joins, slice handoff and native writes are trusted. |
| Single-scope closure | Verus checks the cursor successor and completion predicate. [Lean](proofs/Team.lean) checks permutation and coverage under arbitrary completion order. | The runtime must linearize claims and report each successful write once. |
| Staged records and private arrays | Verus checks geometry, row order, readiness, offsets and completeness. [Lean](proofs/Pending.lean) proves equality to direct assembly in the model. | The shell must mark writes truthfully and serialize publication. |
| Capacity and snapshot | Verus checks the minimum common capacity, prefix copy, cleared tail and short-buffer refusal. [Lean](proofs/Workspace.lean) checks the model independently. | The Rust shell determines phase lifetimes and supplies the lengths. |
| Bytewise merge | Verus proves OR and zero identity for both inputs | The upstream packed-tree ABI supplies a single contributing path. |
| Phase order, refusal, exact slot count, every byte zero, candidate equality | Verus over the state transitions and actual comparison loops | Native success bits and the shell's calls of these transitions are assumed truthful. |
| Signature release | A move-only permit borrows the approved bytes through native release. Verus checks the final equality decision. | Native release, the zeroing guard and the ABI are tested separately. |
| Batch selection | Verus checks row scoring and the first minimum over scores. [Lean](proofs/Leases.lean) separately checks worker leases. | The Rust shell computes sizes, supplies profiles and enforces synchronization. |
| Cache choice | Verus proves feasibility, minimum modeled cost and ties for all u64 costs and counts | Supplied measurements need to represent future calls. |

The scheduler crate forbids unsafe Rust. Its [native dependency](native/src/lib.rs)
isolates C calls and the test oracle. The kernel source, C ABI, Rayon,
compiler, solver and platform form part of the trusted base. The proof
does not cover the complete multithreaded execution, cryptographic primitives,
physical fault resistance, side-channel behavior or erasure at machine level.
Run the published bindings for applications that need the upstream API.

## Design

In the default path, helpers and the caller take one ticket at a time. Each ticket owns one
n-byte root row in reduction order. Hashing occurs outside the queue mutex.
Each worker uses a temporary zero-initialized path on its stack. A second
mutex protects the bytewise OR of each primary path into the candidate.
Twin jobs only contribute roots. All writers join before reduction.

Every request keeps its own candidate and a second region large enough for
either all root pairs or a full signature. The constructor may also use the
second region before accepting a key. After the last reduction and WOTS
signing, the checked freeze loop overwrites the roots with the candidate
and clears excess space. Readers verify the frozen prefix. The release
permit borrows exactly that prefix and its checks. If the original changed,
the permit cannot be issued. The epoch guard wipes both regions on exit.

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

For the memory, phase and assembly models use Lean 4.30.0, pinned in
`proofs/lean-toolchain`. With that version installed, run the following.

```sh
(cd proofs && lean Workspace.lean && lean Team.lean && lean Pending.lean && lean Leases.lean)
python3 verify_measurements.py
python3 verify_team.py
python3 confirm_team.py
python3 sustained.py
python3 checked_batches.py
python3 checked_batches.py --scratch
```

The long scheduling test runs one real signature for each set, cache
depth and worker count. It reuses the prepared key, replaces the thread
pool between calls and alternates deterministic and hedged inputs.

```sh
cargo test --release --locked --lib -- --ignored all_648_signing_schedules_match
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
cargo test --release --locked --features single-scope --lib -- --include-ignored --test-threads=1
cargo test --release --locked --features staged-wots --lib -- --include-ignored --test-threads=1
cargo test --release --locked --features all-scopes --lib -- --include-ignored --test-threads=1
cargo test --release --locked --features all-scopes,staged-wots --lib -- --include-ignored --test-threads=1
./sanitize.sh glue
./sanitize.sh glue single-scope
./sanitize.sh glue staged-wots
```

The sanitizer command instruments the C bridge and reference scheduler.
Use `./sanitize.sh full` to include the generated kernel file. On a traced
host, LeakSanitizer may be unavailable. The recorded bridge run used
`ASAN_OPTIONS=detect_leaks=0` and makes no leak-detection claim.

See the [current results](SCHEDULING.md), [original single-scope measurements](TEAM.md)
and the earlier compact
[protocol](BENCHMARK.md) and [results](RESULTS.md).
