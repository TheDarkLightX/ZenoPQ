# Single-scope signing for all parameter sets

## Contract

This extension to the [signer specification](SPECIFICATION.md) changes
only dispatch and private buffer selection. The compact scheduler remains
the default. Select the experimental scheduler with `--features all-scopes`.
The number of threads includes the caller. Each valid setting uses one
scope through the tree, WOTS and verification phases. A single thread
drains all jobs directly.

| Cargo features | Uncached SHA2-128f with 8 threads | Other 647 settings |
|---|---|---|
| Default | Compact | Compact |
| `single-scope` | Three phases | Compact |
| `staged-wots` | Early WOTS | Compact |
| `all-scopes` | Three phases | Three phases |
| `all-scopes,staged-wots` | Early WOTS | Three phases |

The three-phase path always uses full primary and twin computation,
original root and cache checks and the same release conditions. Let
`d` be the XMSS layer count, `c` the cache depth, `k` the FORS tree
count and `F` and `X` the respective numbers of tiles per tree.

1. Finish exactly `2 × (k × F + (d − c) × X)` tree tickets. Reduce only
   after every writer leaves. The native kernels reconstruct the cached
   paths and any cached WOTS record. Reuse each ticket's canonical root
   position even when the root buffer exceeds the signature size.
2. Produce exactly `d` WOTS records for depths 0 and 1, and `d − 1`
   records for depth 2. Preserve the final cached record at depth 2.
3. Freeze the complete candidate, clear the unused tail, and finish all
   `d + 1` verification slots against the frozen prefix. Require a
   successful rebind and byte equality through publication. Each phase
   must refuse incomplete claims, missing writes or any failed job.
   No worker waits indefinitely for another worker to arrive.

## Private buffers

Both the per-tile root and per-record input use exactly `n` bytes. A
common path must hold the larger of `(fh + 1) × n` FORS and `xh × n`
XMSS bytes, where `fh` and `xh` are tile heights. For all supported
shapes, `2 ≤ xh ≤ 5` and `fh ≥ 6`. WOTS needs `(2n + 3) × n` bytes.
Only the six rows below are admissible. All sizes are bytes.

| Shape | n | fh | Path | WOTS |
|---|---:|---:|---:|---:|
| 128f | 16 | 6 | 112 | 560 |
| 128s | 16 | 10 | 176 | 560 |
| 192f | 24 | 8 | 216 | 1,224 |
| 192s | 24 | 10 | 264 | 1,224 |
| 256f | 32 | 9 | 320 | 2,144 |
| 256s | 32 | 10 | 352 | 2,144 |

Check the selected geometry before running any job. Use fresh zeroed
arrays with wipe guards. Only public parameters determine their sizes.
The feature adds no retained signer buffers. These sizes alone imply
neither a speedup nor a bound on the complete thread stack.

## Acceptance

Run the full [vector and schedule suite](README.md#replay) with the
feature enabled, with and without staged WOTS. The schedule test must
exercise all 12 parameter sets, depths 0–2 and thread counts 1–18,
match reference signatures, preserve the output tail, verify every
result and check workspace erasure. The eligibility test must distinguish
the table above, including combinations with staged WOTS.

```sh
cargo test --locked --release --features all-scopes --lib -- --include-ignored --test-threads=1
cargo test --locked --release --features all-scopes,staged-wots --lib -- --include-ignored --test-threads=1
```

To run the C bridge and native reference scheduler under AddressSanitizer
and UndefinedBehaviorSanitizer, use the following commands. These exclude
Rust and the generated kernels from instrumentation. These commands
disable leak detection.

```sh
ASAN_OPTIONS=detect_leaks=0 ./sanitize.sh glue all-scopes
ASAN_OPTIONS=detect_leaks=0 ./sanitize.sh glue all-scopes,staged-wots
```

The bounds and phase predicates are separate from the Rust synchronization
and kernel implementations. Testing 648 settings does not exhaust possible
thread interleavings. Selection remains opt-in pending workload-specific
measurements.
