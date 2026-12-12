# Integrated signing throughput

With 256 requests waiting and eight available signing threads,
four two-thread Rust handles delivered **28.29% more throughput**
than a single eight-thread handle through the same batch API.
The 95% paired interval was 12.68% to 33.49%. Both blocks improved
(+14.64% and +29.39%) with 28 wins in 30 pairs. Paired process CPU per
signature fell 20.71% [11.36%, 24.09%]. These are estimates for warmed
uncached SHA2-128f signing on this Linux VM.

| Arm | Median signatures/s | Median batch ms | Median CPU ms/sign | Signer bytes |
|---|---:|---:|---:|---:|
| Rust BatchSigner 1 × 8 | 990 | 258.59 | 6.328 | 34,887 |
| Rust BatchSigner 4 × 2 | 1,134 | 225.69 | 5.254 | 139,548 |
| Rust direct 1 × 8 | 996 | 257.10 | 6.289 | 34,887 |
| C direct 1 × 8 | 1,217 | 210.42 | 5.840 | 21,696 |
| C prepared lanes 4 × 2 | 1,271 | 201.42 | 5.137 | 86,784 |

The table gives medians within each arm. The registered gain takes the
median of **30 per-key ratios**. Dividing the table medians answers a
different question. The four-signer approach requires four copies of
the key and signer state. The timed call returns all 256 signatures
together. It does not measure single-request service time.

The 4 × 2 Rust batch also gained 25.16% [16.51%, 32.15%] against the
direct Rust loop at 1 × 8. Comparing 4 × 2 against 4 × 2 C gives
+2.00% [−10.72%, +7.24%]. No advantage over C was established.
A post-run sensitivity check further cautions against inferring a win.
The paired median gain against that C configuration was −8.78% when
Rust ran earlier and +3.77% when Rust ran later in the same round.
Summing elapsed times across all trials gave Rust 2.46% less throughput
than C. The main Rust comparison remained positive under both orderings
and showed 22.89% more throughput in aggregate.

Every output was compared with independently generated reference bytes
and verified outside the timed interval. All 38,400 timed signatures and
38,400 warmup signatures passed. The two blocks used distinct keys and
each trial used fresh synthetic messages. No production keys were used.

See [the predeclared plan](PLAN.md) and [method and replay instructions](NOTES.md).
Run `python3 check.py` to reproduce all primary contrasts and test three
altered records. Run `python3 sensitivity.py` for the secondary comparisons.
