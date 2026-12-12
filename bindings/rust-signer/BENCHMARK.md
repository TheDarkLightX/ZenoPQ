# Measurement plan

This page describes the [compact revision](https://github.com/TheDarkLightX/ZenoPQ/tree/3a3017ea7ca292deda9eb080ef34e2ea7fefa119/bindings/rust-signer).
For the subsequent worker scheduling experiment see [single-scope results](TEAM.md).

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

## Compact workspace comparison

The old Rust baseline is fb3faa6ba60f4a7a4bccf91639d8f8fdd79a6e6d.
The shared native object was built on an AMD EPYC 9V74 Linux VM with
GCC 14.2 and Rust 1.100.1. SHA-256 of that object was
`2b8cf35990aefb369843b553dca47a9c3ad488ea385ccaecc649907ab417a5a2`.
The Rust comparison compiles the previous scheduler from Git, sharing
the native API and the control library. Its original control functions are
unchanged. Both drivers compare each signature to a separate reference
operation and run the native verifier after stopping the timer.

During tuning we measured five queue policies on six keys per primary
workload. The policies allowed 4, 8, 16 or 32 groups per worker, limited by
job count, or one group per job. The last policy minimized the sum of the
three case medians of warm Rust/C ratios on these keys. The first tuning
pass was excluded because another process started before it finished. The
entire tuning pass was repeated in isolation with the same seeds. The
chosen one-job policy was specialized to a checked ticket cursor. All
holdouts used that fixed implementation. The fit does not establish that
it wins on a new CPU, a new workload or all possible queue policies.

From this directory, build as in [the README](README.md), with the full
Git history available. The second build uses the dependencies fetched by
the first. Use eight available CPU IDs 0 through 7. Keep the output
directory empty before replay. The measured execution order was previous
A, C A, C B, previous B, previous controls, C controls.

```sh
export RUSTFLAGS="-C target-cpu=native"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --locked --bin bench
python3 compare_previous.py
mkdir -p evidence
for item in previous:fresh-a C:fresh-a C:fresh-b previous:fresh-b previous:controls C:controls
do
    ref=${item%:*}
    block=${item#*:}
    if [ "$ref" = C ]
    then
        driver=bench
        delta=100000000
    else
        driver=compare-previous
        delta=200000000
    fi
    python3 run_pairs.py "target/release/$driver" "$block" "evidence/$ref-$block.csv" \
        --offset "$delta" --reference "$ref"
done
```

Run `python3 verify_measurements.py` to check the roster and recompute
the reported statistics from the committed measurements. This replay
checks the CSV records. Fresh timings require the native drivers above.
