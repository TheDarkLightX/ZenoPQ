# BatchSigner experiment

Fix SHA2-128f (set 2), zero cache, eight signing threads including callers,
single-scope feature, CPUs 0–7. Run two blocks of 15 fresh keys. Seeds are
1661000117 + 1000000 × block + 779 × round. For every key and every arm
use the same ordered 256 requests for warmup and a separate 256 requests for
timing. Both mixes consist of 64-byte messages, a three-byte context, and
alternating deterministic and hedged mode. All data are synthetic fixtures.
Compare every signature byte to an independent reference call, verify each
signature, and check unchanged output tails after the timer stops.

Arms 0 and 1 are BatchSigner 1 × 8 and 4 × 2. Arm 2 is direct Rust 1 × 8.
Arms 3 and 4 are upstream C 1 × 8 and 4 × 2. Vary order by rotating
[0,1,4,2,3] each round and reversing the order in the second block. Each
arm occupies each position three times in each block. No post-run tuning
or dropping outliers.

Time BatchSigner.sign from entry to return, including validation, worker
startup, internal synchronization, final checks and joins. Preconstruct
all signers and allocate outputs before timing. The C four-signer control
uses four already running callers with prepared handles, activated and
synchronized by barriers. Upstream has no equivalent bulk API. Report
batch time, throughput, process CPU and tracked signer bytes. Setup,
profile selection, external signature checks, teardown, stacks and pool
overhead are outside their respective timed or byte totals. Profiles used
to force each batch arm come from a previous warm partition experiment.
This experiment tests the resulting API, not selection quality or p95.

Primary contrast is throughput gain of arm 1 over 0. Report per-key
wall_0 / wall_1 − 1, CPU savings 1 − ticks_1 / ticks_0, and wall savings
1 − wall_1 / wall_0. Use signed medians. Require positive throughput in
both blocks, positive pooled lower 95% bootstrap endpoint and no median
CPU increase for a throughput finding. Use 10,000 paired resamples,
seed 701173 and percentile indices 250 and 9749 (zero-based).
Other contrasts are exploratory. Treat C at the same partition as the
comparison for each Rust batch arm. No general speedup, service-time or
security claim follows. Keep these measurements separate from all prior runs.
