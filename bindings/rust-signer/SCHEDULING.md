# SLH-DSA signing with eight threads

The compact Rust scheduler remains the default in this experimental crate.
For uncached SHA2-128f, `single-scope` now uses smaller temporary arrays.
The alternative `staged-wots` missed its speed target and remains a
separate research option. Neither option beat the upstream C signer in
sustained signing on the test host. Both use the original Clever kernels.

## Smaller temporary arrays

[Revision 1.5](SPECIFICATION.md#revision-15-temporary-buffers-in-the-existing-single-scope-path)
sets a budget for four guarded arrays in [the three-phase scheduler](src/workspace/team.rs).
The specialized path checks the parameter geometry before launching work.
Verus checks that 112 bytes is the minimum common capacity for the
112-byte FORS and 32-byte XMSS outputs under this geometry.

| Successful jobs | Arrays per job | Earlier bytes | Current bytes |
|---|---|---:|---:|
| 154 tree tiles | Root and path | 32 + 352 | 16 + 112 |
| 22 WOTS signatures | Input and record | 32 + 560 | 16 + 560 |
| Sum over all jobs | | 72,160 | 32,384 |

The reduction is **39,776 bytes (55.12%)** summed over a successful call.
Each array still gets a fresh zero value and a wipe guard. The byte count
does not measure peak stack, memory traffic or elapsed time. Rust still
tracks 34,887 bytes of retained payload. Upstream C reports 21,696 bytes
under its own accounting. Neither total includes worker stacks.

The regression rule rejects a slowdown above 5% in both blocks for the
same sustained metric against the [previous single-scope version](TEAM.md).
Wall savings were −0.84% and −1.66%, and CPU savings were −0.64% and
+0.55%. The change passes this rule. The intervals below still admit a
range of effects. We did not establish a speedup over that version.

## Preparing WOTS records earlier

[Revision 1.4](SPECIFICATION.md#revision-14-checked-preparation-of-dependent-wots-records)
allows a worker to start a WOTS signature as soon as its own input passes
reduction. The [implementation](src/workspace/team/pipeline.rs) keeps the
result private in unused space after the roots. The last slot checks the
public root. Once all writers have left, the caller checks the counts,
154 row marks, 23 reductions and 22 pending records before installing any
record. Snapshot comparison, verification and release still apply.

Five candidate positions for the FORS block (0, 40, 64, 80 and 88) were
compared on 90 calibration pairs. The original order, after 88 XMSS rows,
won the sum of the three cohort median warm-time ratios against C. The
order stayed fixed on new keys. The promotion rule required at least 5%
sustained wall savings over the previous single-scope path in **each**
block and a positive pooled lower endpoint, plus CPU, warm and storage
limits. The two block estimates were −2.52% and +12.93%. The pooled
interval crossed zero. We kept the old phase order for `single-scope`.

## Measurements

Positive values mean the candidate used less time. Each cell gives median
paired savings in percent, followed by a 95% paired bootstrap interval
for sustained measurements. Each row uses a different set of inputs.
The two experiments cannot be compared by dividing their medians.

| Candidate | Reference | Setup + first | Warm | Sustained wall | Sustained process CPU |
|---|---|---:|---:|---:|---:|
| Smaller arrays | Earlier single-scope | −0.09 | +0.35 | −1.00 [−5.79, +6.42] | −0.29 [−4.78, +2.26] |
| Smaller arrays | Compact Rust | +9.21 | +11.15 | +4.78 [−2.15, +11.58] | 0.00 [−3.70, +3.50] |
| Smaller arrays | Upstream C | −3.79 | −11.01 | −25.82 [−33.99, −13.24] | −5.69 [−10.19, −1.98] |
| Staged WOTS | Earlier single-scope | −3.41 | −0.82 | +3.09 [−2.08, +12.12] | +3.83 [−2.22, +7.79] |
| Staged WOTS | Compact Rust | +5.50 | +5.96 | −0.69 [−4.55, +3.53] | −2.46 [−5.29, −1.31] |
| Staged WOTS | Upstream C | −3.85 | −3.42 | −15.16 [−18.48, −8.63] | −7.33 [−9.66, −0.99] |

The smaller arrays version saved 11.15% [0.38%, 19.48%] in warm time
against compact Rust. Its first-call savings include setup. Timing varied
between blocks on this VM. These are individual intervals without a
multiple-comparison correction. Use the [raw smaller array](measurements/scratch)
and [staged](measurements/staged) observations to inspect each block,
including teardown, which was slower for both Rust candidates than C.

The drivers used a Linux x86-64 AMD EPYC 9V74 VM, CPUs 0–7, Rust 1.100.1
with native CPU tuning, GCC 14.2 and the same compiled Clever object.
Each Rust comparison builds the earlier scheduler with the current native
and control crates. The C arm uses the upstream prepared signer. The
fixed references are [5a35280](https://github.com/TheDarkLightX/ZenoPQ/tree/5a35280686af7def7ab3bf75edd4414399b25e9f)
with `single-scope`, [3a3017e](https://github.com/TheDarkLightX/ZenoPQ/tree/3a3017ea7ca292deda9eb080ef34e2ea7fefa119)
for compact Rust and [cf5b35d](https://github.com/cleverlang/clever-pq/tree/cf5b35d21b350a293f1af6ff85c27abaeea2b3b7)
for C. For the exact candidate sources use [3f46435](https://github.com/TheDarkLightX/ZenoPQ/tree/3f46435eb7ff82ef7f969f1fdf73d192b646a6d6)
for smaller arrays and [41cc4ae](https://github.com/TheDarkLightX/ZenoPQ/tree/41cc4ae5698fd9c25c4a5881c733ccacaffac0e1)
for staged WOTS.

Each candidate had 480 pairs on disjoint seeds across the three references.
The second block reversed reference order. Each pair alternated which
arm went first and both arms signed the same inputs. Per reference there
were 128 short pairs (first call, then median of three warm calls) and 32
batch pairs (four warmups followed by 256 timed calls per arm). The batch
cycles through four synthetic requests with fixed test randomness, mixing
deterministic and hedged signing. Every output had to match the reference
bytes and pass native verification outside the timer. Process CPU includes
all threads, measured in 100 Hz ticks. Each statistic takes the median of
`1 − candidate / reference` within pairs. The intervals use 10,000 resamples
of those pairs with seed 701173.

## Checks and replay

Verus checks geometry, ticket mapping, readiness, offsets and completeness
in the executable control crate. [Lean](proofs/Pending.lean) checks nine
theorems including equality of the modeled byte images for direct and
staged writes. The model assumes correct kernel results, serialized
publication and truthful completion reports. These checks do not establish
a proof of the entire threaded runtime or of cryptographic security.

Tests compare all 89 possible block positions in both signing modes
against reference bytes and verification. They also check that omitting
any one of the 199 marks leaves the candidate unchanged. See the
[build and test instructions](README.md#replay) for vectors and proof tools.

Replay either dataset in this directory with Python 3.10 or newer.

```sh
python3 checked_batches.py --scratch
python3 checked_batches.py
```

To collect another sample, use a full Git checkout of the corresponding
candidate, build all three drivers and choose a fresh output directory.
The following commands require Linux CPUs 0–7 and cached Cargo dependencies
for the offline comparison builds.

```sh
export CARGO_TARGET_DIR="$PWD/target" RUSTFLAGS="-C target-cpu=native"
cargo build --release --locked --features single-scope --bin bench
python3 compare_previous.py --scratch team
python3 compare_previous.py --scratch compact
python3 checked_batches.py --scratch --collect "$CARGO_TARGET_DIR/release" new-scratch
```

For the staged experiment run these commands at the staged revision.

```sh
export CARGO_TARGET_DIR="$PWD/target" RUSTFLAGS="-C target-cpu=native"
cargo build --release --locked --features staged-wots --bin bench
python3 compare_previous.py --staged-wots team
python3 compare_previous.py --staged-wots compact
python3 checked_batches.py --collect "$CARGO_TARGET_DIR/release" new-staged
```
