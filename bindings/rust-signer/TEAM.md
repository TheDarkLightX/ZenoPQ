# Single-scope signer results

This report describes the original scheduler through [5a35280](https://github.com/TheDarkLightX/ZenoPQ/tree/5a35280686af7def7ab3bf75edd4414399b25e9f).
See [the follow-up](SCHEDULING.md) for the smaller arrays and staged WOTS experiment.

**Decision.** The `single-scope` Cargo feature is off by default. It applies
only to SHA2-128f with eight caller-inclusive threads and cache depth zero.
It reduced elapsed time relative to the compact Rust scheduler. We did
not establish lower process CPU use or a speed advantage over upstream C.
The other 647 configurations still use the compact scheduler with the
feature enabled. The production bindings are unchanged.

## What changed

The original Rust scheduler launches three Rayon scopes per request.
In the [experimental path](src/workspace/team.rs), workers can continue
from tree jobs through WOTS to verification in a single scope. Each phase
has its own ticket cursor, write count, failure flag and lock. Workers hold
a shared guard from claim through result publication. The caller drains
work too, takes exclusive access, withdraws the data and checks both
counts before advancing. A late worker can neither claim from a closed
phase nor delay the caller by failing to arrive. Between phases helpers
poll at most 8,192 times. A helper that times out retires from the request.

Each root and primary path is committed under a lock after hashing.
WOTS uses one 560-byte record on the worker stack. New path, root, plan,
input, record and difference temporaries use zeroizing guards. The
candidate remains separate from the snapshot, and the full comparison,
verification, rebind and native release are retained. The measured
tracked payload remained 34,887 bytes on this Rust case. Upstream C
reports 21,696 bytes on its own accounting basis. Neither count includes
thread stacks, runtime internals or allocator overhead.

## Confirmation on new keys

The baseline is either [compact Rust](https://github.com/TheDarkLightX/ZenoPQ/commit/3a3017ea7ca292deda9eb080ef34e2ea7fefa119)
or [upstream C](https://github.com/cleverlang/clever-pq/commit/cf5b35d21b350a293f1af6ff85c27abaeea2b3b7).
The [narrow candidate](https://github.com/TheDarkLightX/ZenoPQ/commit/c4733f759eddff498180b4d5d87de5fe88c8bf0e)
ran against each on two disjoint blocks of 128 keys. Setup plus the first
call measures first use. Warm time is the median of the next three calls.
Every output matched a separate reference signature byte for byte and
passed reference verification. Each pair alternates which arm runs first.

| Baseline | Metric | Baseline median | Candidate median | Median paired time saved | 95% interval |
|---|---|---:|---:|---:|---:|
| Compact Rust | Setup | 0.270 ms | 0.280 ms | −0.46% | −1.66% to 3.77% |
| Compact Rust | First use | 1.515 ms | 1.392 ms | 8.88% | 4.67% to 11.18% |
| Compact Rust | Warm | 1.107 ms | 0.989 ms | 9.55% | 0.95% to 14.70% |
| Compact Rust | Teardown | 0.307 ms | 0.327 ms | −8.23% | −13.11% to −2.82% |
| C | Setup | 0.366 ms | 0.378 ms | 0.08% | −2.72% to 4.07% |
| C | First use | 1.489 ms | 1.521 ms | −5.68% | −11.34% to 0.12% |
| C | Warm | 1.073 ms | 1.104 ms | −13.15% | −19.42% to 0.27% |
| C | Teardown | 0.211 ms | 0.344 ms | −60.55% | −67.42% to −52.89% |

Warm savings against compact Rust were 9.28% and 9.76% in the two blocks.
Both were positive and the pooled lower endpoint exceeded zero. This
passes the [confirmation rule](SPECIFICATION.md). Both estimates fell
below the earlier 10% threshold, so the new path remains optional.
Against C the two warm estimates were −13.74% and −13.15%. The original
20% speed criterion remains unmet.

## Sustained use

The [feature build](https://github.com/TheDarkLightX/ZenoPQ/commit/055f3d44117fa1b599ec88d0f61c8bb0256f9eee)
ran on a further 24 new keys per baseline. After four warmups per arm,
each timed batch cycled through the same four synthetic requests for 256
signatures. These repeat test inputs, including the test randomness.
Real hedged signing requires fresh randomness. We checked all 24,576
timed outputs after each batch. The batch includes the result length
check and uses a different output slice for each call. Process time
comes from Linux user and system ticks in `/proc/self/stat`, including
workers, sampled around the whole batch at 100 ticks per second.

| Baseline | Per-call metric | Baseline median | Feature median | Median paired time saved | 95% interval |
|---|---|---:|---:|---:|---:|
| Compact Rust | Wall | 1.122 ms | 1.006 ms | 13.36% | 8.96% to 19.04% |
| Compact Rust | CPU | 6.484 ms | 6.602 ms | 0.00% | −5.19% to 5.71% |
| C | Wall | 0.904 ms | 0.981 ms | −8.96% | −18.23% to −2.79% |
| C | CPU | 6.191 ms | 6.094 ms | −1.20% | −4.70% to 3.55% |

All percentages are the median of `1 − candidate / baseline` within
pairs. A negative value means the candidate took longer. The separate
arm medians need not give the same ratio. Intervals use 10,000 paired
bootstrap resamples with seed 701173. These are descriptive estimates
from one Linux x86-64 VM reporting an AMD EPYC 9V74. Scheduling noise,
host load, repeated inputs, dependence between successive calls and
multiple comparisons limit generalization.

## Why the scope is narrow

Calibration tested 0, 512, 2,048, 8,192 and 32,768 spin hints between
phases. Each choice ran six pairs on each of SHA2-128f, 192f and 256f
at eight threads without a cache. The chosen limit minimized the sum of
the three median warm Rust/C ratios rounded to parts per million.

The [broad candidate](https://github.com/TheDarkLightX/ZenoPQ/commit/7ae811bb58bf9ca00f73094b011b527b158b9dda)
then ran 464 new pairs including controls and batches. Against compact
Rust its warm SHA2-128f savings were 18.17% and 11.26%, with intervals
crossing zero. SHA2-192f showed −0.45% and 7.14%. SHA2-256f showed
−17.63% and −4.64%. We dropped the wider dispatch, reduced the WOTS
scratch from 2,144 bytes to 560 and collected the independent confirmation
above. The broad, confirmation and sustained sets are never pooled.

## Correctness boundary

Verus checked 57 obligations in the executable control library, including
the cursor successor and the exact completion predicate. Three negative
controls were rejected. [Lean](proofs/Team.lean) proves that an abstract
phase with linearized claims and one write per owned ticket closes
successfully only with a permutation of all jobs and no active tickets.
This does not prove the Rust lock implementation, atomic memory ordering,
liveness, the native ABI, cryptographic security or timing behavior.

Both feature settings are tested over 12 parameter sets, 18 worker counts
and three cache depths. The suite also checks external pure signing
vectors, cache bytes, errors, injected inconsistencies, late readers,
a missing write, worker interruption, unwinding and reuse.

Both final builds passed 23 tests each, including 648 real signing
configurations, 36 cache images, 72 paired signatures and 168 external
pure signing vectors. With the feature enabled, 15 tests also passed
with GCC AddressSanitizer and UndefinedBehaviorSanitizer on the C bridge
and C scheduler. Leak detection was disabled. The Rust compiler and
generated kernel object were uninstrumented. The unchanged native suites
passed 2,784 SLH-DSA assertions, 13,000 prepared-key assertions, 1,085
ML-KEM and ML-DSA assertions, and the fault detection checks. These are
test results, with no claim of certification.

## Replay

Use the [build requirements](README.md) and full Git history. Check the
recorded [broad](measurements/team), [confirmation](measurements/confirmation)
and [sustained](measurements/sustained) observations without new signing runs.

```sh
python3 verify_team.py
python3 confirm_team.py
python3 sustained.py
```

For new measurements from this directory, use an idle host with CPU IDs
0 through 7 available. Use fresh output directories. Both drivers link
the same native object built with GCC 14.2, `-O3 -march=native` in the
reported runs. Its SHA-256 was
`2b8cf35990aefb369843b553dca47a9c3ad488ea385ccaecc649907ab417a5a2`.
The paired Rust driver reads the previous scheduler from Git and shares
the same native adapter and unchanged earlier control functions. Build
both drivers with the feature enabled for this comparison.

```sh
export RUSTFLAGS="-C target-cpu=native"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --locked --features single-scope --bin bench
python3 compare_previous.py --single-scope
python3 confirm_team.py --collect "$CARGO_TARGET_DIR/release" new-confirmation
python3 sustained.py --collect "$CARGO_TARGET_DIR/release" new-sustained
```

For the exact historical broad or narrow source, check out the
corresponding candidate linked above in a separate worktree. Those
revisions predate the feature flag. Build `bench` without a feature and
run `python3 compare_previous.py --compact`. Use `./team_benchmark.sh new-broad`
for the broad study or the confirmation collection command above for
the narrow study. Running the broad script on current code measures
the current dispatch rules.
