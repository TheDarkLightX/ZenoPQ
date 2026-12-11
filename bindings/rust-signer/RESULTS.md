# Signer qualification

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
