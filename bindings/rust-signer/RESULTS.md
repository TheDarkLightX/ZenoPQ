# ZenoPQ compact signer qualification

This page describes the [compact revision](https://github.com/TheDarkLightX/ZenoPQ/tree/3a3017ea7ca292deda9eb080ef34e2ea7fefa119/bindings/rust-signer).
For the subsequent worker scheduling experiment see [single-scope results](TEAM.md).

The compact design passed the [memory criterion](SPECIFICATION.md) and is
used inside the experimental Rust signer. The original C binding remains
the default. The speed criterion against C failed.

## Retained memory

The Rust payload counter includes the key, cache and workspace. It excludes
thread stacks, pool internals, allocator overhead and temporaries. It cannot
be interpreted as peak resident memory. The new per-tile temporary path
uses up to 352 stack bytes per active job.

| Eight threads | Previous Rust bytes | ZenoPQ bytes | Saved |
|---|---:|---:|---:|
| SHA2-128f, no cache | 47,551 | 34,887 | 26.63% |
| SHA2-128s, no cache | 48,368 | 16,168 | 66.57% |
| SHA2-128s, one layer | 62,464 | 32,568 | 47.86% |

The savings come from direct root placement, removal of per-shard buffers
and reuse of root storage for the verified snapshot. The candidate and
snapshot are still disjoint. In 126 of the 648 scheduling configurations
the roots require more space than a signature. A signature-sized region
alone would be insufficient.

## Time to sign

Each entry gives the median paired percentage of time saved by ZenoPQ
on two fresh blocks A / B. Positive means faster. Negative means slower.
First use includes construction. Warm time is the median of three calls per
key. The two reference comparisons use disjoint keys. Each block contains
16 pairs per primary case. Controls contain 12 pairs each.

| Eight threads | First use vs previous Rust | Warm vs previous Rust | First use vs C | Warm vs C |
|---|---:|---:|---:|---:|
| SHA2-128f, no cache | −2.46 / +3.49 | +4.90 / +6.74 | −8.31 / −10.14 | −31.87 / −19.71 |
| SHA2-128s, no cache | +7.17 / +9.33 | +7.44 / +3.64 | +19.98 / +24.20 | −4.03 / −3.79 |
| SHA2-128s, one layer | +5.05 / −3.08 | +5.72 / −0.67 | −9.94 / +9.83 | +5.58 / −1.39 |

The paired bootstrap intervals for every warm comparison against prior
Rust span zero. The same is true for first-use SHA2-128s against C. The
first block's 19.98% also falls short of the 20% target before rounding.
Uncached SHA2-128s setup alone saved 50.47% and 47.36% against C. Both
setup intervals exclude zero. Warm SHA2-128f still trails C on this host.
The single-thread SHA2-128f control took 2.18% longer than previous Rust
and saved 1.50% against C. Four-thread SHAKE-128f at depth two saved 0.59%
and 0.11% respectively. These control intervals span zero.

[Raw pairs](measurements/compact) and [replay](verify_measurements.py)
cover all 240 pairs, including controls, setup and destruction. The
[protocol](BENCHMARK.md) describes tuning, hardware, baselines and limitations.

## Verification and tests

- Verus 0.2026.12.06.d8ac11a checked 55 obligations with zero errors and
  cheating disabled. It rejected omission of the snapshot comparison and
  a nonzero residual byte. [The checked code](control/src/lib.rs) supplies
  executable controls linked by the Rust signer.
- Lean 4.30.0 checked six [model theorems](proofs/Workspace.lean).
  Kernel replay checked 14 declarations with no new axioms. The capacity
  minimum assumes all roots must coexist and a second independent copy is
  required during verification. Changing those requirements changes the bound.
- All 16 Rust tests passed. They covered all 648 layouts and 648 actual
  signing configurations, 168 external pure NIST signing vectors across
  all 12 sets, 36 cache images totaling 53,573,952 bytes and 72 additional
  reference comparisons in both signing modes. The pool was replaced for
  the 648-case sweep. It does not test every possible thread interleaving.
- The freeze routine passed 16,641 combinations of source and buffer length.
  Tests also checked refusal, wiping, contention, poisoning, key validation,
  cache planning, queue coverage and the original fault controls.
- The unchanged native suites passed 2,784 SLH-DSA, 1,085 ML-KEM/ML-DSA
  and 13,000 prepared-key assertions, plus the native fault fixture.
  Eight targeted tests and the fault fixture passed with ASan/UBSan on the
  C bridge and C scheduler. Leak detection was disabled. Rust and the
  generated kernels were outside the sanitizer instrumentation.

These results apply to one x86-64 Linux VM. See the
[verification boundary](README.md#scope-of-verification). There is no
end-to-end proof of cryptographic equivalence, side-channel protection,
machine-level erasure or complete concurrent execution.

---

# Previous Rust signer at fb3faa6

The checked signer remains experimental. The clearest speedup was for key
validation on an uncached eight-thread SHA2-128s constructor. Neither first use
nor warm signing cleared the [prespecified threshold](SPECIFICATION.md) across
both blocks of a primary workload. Keep the C binding as the default.

## Paired timings against upstream

AMD EPYC 9V74 Linux VM, GCC 14.2, Rust 1.100.1. The same generated native
object was linked for both arms. See the [plan](BENCHMARK.md) and raw samples
for [block A](measurements/fresh-a.csv), [block B](measurements/fresh-b.csv)
and [controls](measurements/controls.csv). Each entry below gives the median
percentage of time saved, 100 × (1 − Rust/C), with a percentile bootstrap
interval for the paired median. Positive means faster. Negative means slower.

| Set, threads, cache depth | Block | Setup | Setup + first | Warm |
|---|---|---:|---:|---:|
| SHA2-128f, 8, 0 | A | +6.2% [+2.2%, +17.4%] | -7.9% [-22.6%, +16.7%] | -21.2% [-52.4%, -4.0%] |
| SHA2-128s, 8, 0 | A | +45.3% [+35.6%, +53.3%] | +16.1% [-19.9%, +43.4%] | -5.5% [-16.2%, +9.9%] |
| SHA2-128s, 8, 1 | A | -1.3% [-3.9%, +1.2%] | -9.4% [-26.7%, +23.1%] | +2.5% [-35.0%, +11.1%] |
| SHA2-128s, 8, 1 | B | -2.3% [-4.9%, +0.3%] | -2.5% [-30.8%, +17.5%] | -8.5% [-28.9%, +10.3%] |
| SHA2-128s, 8, 0 | B | +40.2% [+24.2%, +49.3%] | +3.0% [-46.2%, +36.4%] | +3.0% [-19.2%, +19.6%] |
| SHA2-128f, 8, 0 | B | -8.7% [-15.3%, +3.5%] | -0.6% [-17.9%, +4.7%] | -9.7% [-48.1%, +10.5%] |
| SHA2-128f, 1, 0 | Control | -5.9% [-56.8%, +12.1%] | -4.8% [-37.8%, -0.2%] | -2.2% [-23.2%, +3.4%] |
| SHAKE-128f, 4, 2 | Control | -6.3% [-22.4%, +8.8%] | -6.1% [-21.7%, +11.8%] | -2.4% [-11.9%, +9.5%] |

The setup medians for SHA2-128s at depth zero were 4.721 → 2.619 ms and
4.803 → 2.997 ms. The intervals for time through first use both span zero.
Warm SHA2-128f still costs additional time. Destruction was slower on the
eight-thread workloads. Three phase joins and a full signature copy remain
in the Rust design. These measurements do not isolate individual costs.

The eight-thread Rust signer tracked 48,368 bytes for SHA2-128s without a
cache and 47,551 bytes for SHA2-128f. Corresponding reference allocations
were 15,104 and 21,696 bytes. These counters have different scopes and
exclude thread stacks. The second staged copy costs one full signature.

The benchmarked signer revision precedes the optional cache planner. The
planner is a separate call and is never invoked during signing. Scenarios
with only one key, one CPU, or one cohort should not determine a production
configuration.

## Correctness evidence

- Verus 0.2026.12.06.d8ac11a verified 45 obligations with zero errors
  and cheating disabled. The mutation control failed its postcondition.
- The Rust tests checked 648 schedule layouts, 36 complete cache images
  (53,573,952 bytes), 72 matching deterministic or hedged signatures,
  72 constructor decisions plus 30 dedicated top-tree validation cases,
  and 168 external pure signing vectors across all 12 sets.
- The tests also covered 1,024 release-predicate combinations, every
  single nonzero slot byte for the supported layer counts, invalid input
  lengths, Busy, stage and snapshot changes, zeroing, reuse and unwinding.
  Cache selection matched 54,000 literal minima.
- A live contender returned Busy while the first request held its verified
  snapshot. The owner and the next request both verified. Another 54 real
  SHA2-128f signatures covered all 18 worker counts and three cache depths.
- With GCC AddressSanitizer and UBSan on the upstream scheduler and C bridge,
  the native fault test and six focused Rust tests passed. LeakSanitizer
  could not run under the host tracer, so leak detection was disabled for
  this run. The generated kernels and Rust were outside instrumentation.
- Native suites passed 2,784 SLH-DSA, 1,085 ML-KEM and ML-DSA and 6,500
  prepared-key assertions, plus the upstream signer fault fixture.

These checks cover a Linux x86-64 build. They do not certify constant-time
execution, the full cryptographic implementation or other platforms.
See [the trust boundary](README.md#scope-of-verification).
