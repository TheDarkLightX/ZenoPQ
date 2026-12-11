# Measurement plan

Baseline is the unmodified C signer at cf5b35d, using the generated
dist/clever_pq.c shared between both arms of the executable. Build with GCC
-O3 -march=native and Rust release -C target-cpu=native on Linux x86-64.
Use one local VM with a fixed affinity mask per case. No competing builds
or tests during timing. Do not use the smoke seeds for qualification.

The two fresh cohorts in run_pairs.py each contain 16 distinct keys for each
primary workload. Use SHA2-128f without a cache and SHA2-128s at cache depths
0 and 1, all with eight threads including the caller. Exercise both signing
modes. Alternate the arm order by pair. Two controls cover single-threaded
SHA2-128f and four-threaded SHAKE-128f at depth 2, 12 pairs each.
Every measured signature must exactly match the hardened reference and pass
verification. Reference generation and correctness checks are untimed.

For each key, measure setup, setup plus first signature, median of three warm
calls, and destruction. Report medians of both arms, the median of 1 − Rust/C
per pair, and the 2.5 and 97.5 percentiles of 10,000 resamples of those paired
savings with seed 701173. Tracked Rust bytes omit pool internals, allocator
overhead and stacks. They are not peak RSS. Setup and teardown have distinct
lifetimes and are not warm signing speedups. The threshold in SPECIFICATION.md
applies to first use and warm latency. Results on one machine do not select
a portable default.
