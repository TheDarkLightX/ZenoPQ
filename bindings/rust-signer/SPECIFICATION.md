# SLH-DSA signer specification, revision 1

This document fixes the contract before implementation. It targets an opt-in Rust
signer over the unmodified Clever job ABI in cleverlang/clever-pq at
`cf5b35d21b350a293f1af6ff85c27abaeea2b3b7`. The existing Rust binding and C
signer remain independent references. This is research software.

## Observable result

For a valid key K, immutable message M, context C and optional randomness A,
the unique permitted successful result is the exact byte string returned by
upstream's hardened pure external SLH-DSA signing operation on (K,M,C,A).
It must also verify with the embedded public key and (M,C). See
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) sections 9–10 and the
[upstream API](../c/clever_pq_signer.h). Pure mode uses the domain-separated
external encoding with a one-byte context length. The kernel performs that
encoding exactly once. No prehash, internal signing, key export or implicit
random generator is offered by this scheduler. Success must be independent
of worker count, order of execution and cache depth.

## Geometry and representation

IDs 1–6 select SHA2, 7–12 select SHAKE in the same order. Widths are bytes.
Only these rows are valid. Here d counts XMSS layers, h is the height per
layer, a the FORS height and k the number of FORS trees.

| IDs | shape | n | d | h | a | k | signature |
|---|---|---:|---:|---:|---:|---:|---:|
| 1, 7 | 128s | 16 | 7 | 9 | 12 | 14 | 7856 |
| 2, 8 | 128f | 16 | 22 | 3 | 6 | 33 | 17088 |
| 3, 9 | 192s | 24 | 7 | 9 | 14 | 17 | 16224 |
| 4, 10 | 192f | 24 | 22 | 3 | 8 | 33 | 35664 |
| 5, 11 | 256s | 32 | 8 | 8 | 14 | 22 | 29792 |
| 6, 12 | 256f | 32 | 17 | 4 | 9 | 35 | 49856 |

- Require at least 32-bit usize. All spans are half-open. The key consists
  of SK.seed, SK.prf, PK.seed and PK.root, each exactly n bytes.
- Let W = (2n+3)n, H = (1+k(1+a))n and L = W+hn. The signature of size
  S = H+dL contains R in [0,n), k FORS records each of length (1+a)n
  starting at n, then d consecutive records of W WOTS bytes and hn auth bytes.
- Let b = min(10,a). Let x = 2 for SHA2 shapes with h at most 4, x = 4
  for set 11, otherwise x = min(5,h). The part counts are F = 2^(a-b)
  and X = 2^(h-x). There are kF FORS tiles and (d-c)X fresh XMSS tiles
  for cache depth c. Each tile has a primary and a separate twin. The
  canonical row index is 2(tree × parts + part) + twin in its own family.
  A compact ticket order may permute the two families.
- A cache is an opaque, same-build secret. With B = 2^h leaves and
  T = (2B-1)n, depths 0, 1, 2 hold respectively 0, 2n+T and
  2n+(1+B)T+BW bytes. Nonempty caches start with the embedded public key.
  Heap order and link order must exactly match the reference signer.
  Caches are never shared across keys or serialized.

## Construction, ownership and failures

1. Validate set, key size, worker count t in [1,18] including the caller,
   and c in [0,2] before processing the key. Invalid inputs are BadArgument.
   Own a private key copy. Return NoMemory for fallible buffer reservation
   failure and ThreadError for worker creation failure. Roll back partial
   pools. Process abort and unrecoverable allocator failure are outside this API.
2. Recompute and compare the top root before accepting the key. SK.prf is
   unconstrained by the public root. For a parallel check, the top tree
   address is always zero, regardless of the public dummy request used for
   its plan. Check the reduction of both copies against the supplied root.
   A cache build checks tree copies, top root and any WOTS links. Return
   Fault on failure. Never return a partially initialized signer.
3. Validate each request before locking. Context length is 0–255. None
   selects deterministic mode, Some requires exactly n caller-supplied
   fresh random bytes. Empty messages and contexts are valid. A short output
   or invalid argument produces BadArgument and zeroes exactly min(capacity,S)
   bytes. Rust references express live, non-aliasing writable spans.
4. Only one valid request may own a signer. Contention returns Busy and
   leaves caller bytes unchanged. A poisoned workspace returns ThreadError
   with a zeroed S-byte prefix. After admission a failed check returns Fault
   with that prefix zeroed. No failure reports a successful length.
   Never change the caller's tail beyond S. Return Ok(S) only after release.
5. No worker may outlive its borrowed buffers. Join each scoped computation
   before reading its outputs or wiping them. Join the pool before discarding
   persistent secrets. Scrub staged secrets, paths, roots, plan, digest,
   verification bytes, snapshots and scratch on every admitted exit including
   unwinding. Clear the owned key and cache on drop. No secret logging.
   Caller buffers, register spills and internal native stacks are outside
   this erasure claim.

## Epoch and publication

The following stages form the release authority. A failed stage transitions
to a terminal refusal, with no retry or publication inside that epoch.

| Step | Required successful effect |
|---|---|
| Bind | Match cache identity, prepare the 96-byte plan, check c, copy R, independently derive the 64-byte verification digest for this request. |
| Trees | Execute each primary and twin once in disjoint writable storage. Reduce FORS trees and all d+1 slots, check paired roots, use only the selected cached paths and check the final public root. |
| Sign | Write exactly d−[c=2] WOTS records after their inputs are ready. The remaining record, if any, comes from the checked cache. |
| Verify | Freeze a full candidate snapshot. Initially every slot fails. Slot 0 verifies FORS. Slots 1..d verify their layer against the next root or PK.root. All d+1 calls must complete. |
| Rebind | Check c and independently rederive the digest using the original request and R. Require digest equality, exactly d+1 zero difference bytes and byte-for-byte equality of candidate and snapshot. |
| Publish | Only the Clever release kernel can declassify the checked snapshot. Check its return status and exact output equality before reporting success. Wipe on any failure. |

Every nonempty tile group has exactly one path-producing primary by the
packed-tree ABI. Other paths start and stay zero. Merging by bytewise OR
must reproduce the single payload. Each reduction consumes complete rows.
No job may skip its twin, count a failed job as success, or consume a
partially reduced predecessor. Scheduling depends only on public dimensions
and completion. A bounded number of active workers processes finite disjoint
ranges. Progress assumes terminating kernels, a fair runtime and available
resources. Do not spin indefinitely waiting for an absent participant.

## Verification boundary

The executable control core must be compiled from the same Rust source that
Verus checks, with no admitted lemma, external proof body or assumed function.
Its obligations include input acceptance and wipe length, layout identities,
ticket decoding and partition coverage, fail-closed stage transitions,
fixed-length comparisons, path combination, the full slot predicate and the
publication decision. Validate the predicates independently against literal
tables, exhaustive schedules, deliberately false inputs and real signer runs.
The checker must reject an intentionally weakened release decision.

The Rust shell must use safe code. The raw ABI is a distinct dependency.
Its contract requires exact input/output lengths, exclusive outputs, unchanged
inputs, no retained pointers, deterministic results, valid initialization and
the specified failure status. Trust the compiler, Verus and its solver, Rust
libraries, synchronization, FFI implementation and Clever kernels. The
scheduler proof cannot by itself establish those assumptions, cryptographic
security, hardware fault tolerance, machine-code constant time or formal
FIPS validation. One injected inconsistency before release must fail closed
when a checked independent copy remains intact. Exclude coordinated corruption
of both copies, arbitrary control flow changes and faults after final checks.

## Qualification and efficiency

Require matching constructor outcomes, exact cache images, deterministic and
hedged signatures for all 36 set/depth combinations, all 648 schedule shapes,
boundary and contention checks, fault refusal, cleanup and reuse. Run external
pure ACVP cases for all available sets and the native reference suites. Keep
proof results, differential tests, trust assumptions and timings separate.

Measure an unchanged upstream C signer and the earlier Rust prototype on the
same generated object, CPU affinity, caller-inclusive worker count and input
seeds. Record construction, first use, warm calls, teardown and tracked bytes
separately. Alternating order, fresh blocks and per-pair statistics are
required. An improvement in setup alone is a setup result. An overall
speedup requires at least 20% less first-use or warm time in both fresh
blocks of a named primary workload without a repeated >10% regression on
the other primary workloads. Keep the experiment opt-in until qualified.

## Optional cache planning, revision 1.1

A caller may provide one public cost profile per depth, derived on the
same set, worker count, request mix and hardware. Each available profile
contains nanoseconds for construction through one complete signature
and for one additional warm signature. Missing measurements make a
depth ineligible. Do not estimate key lifetime from a key, message or
signature. Selection is independent of all signer secrets.

For q positive requests and an explicit cache-only byte limit B, minimize
first(c) + (q−1) × warm(c) over measured c in {0,1,2} with cache_size(c) ≤ B.
Resolve equal costs to the smaller depth. Return no decision for zero
requests or no eligible depth. Every u64 input must be handled without
overflow. The bound excludes keys, workspaces, the pool, allocator and stacks.
The result is advisory. It must never silently override a requested cache
depth. The model excludes teardown, drift, queueing, contention and tail
latency. Optimality refers only to that expression and the supplied costs.

## Revision 1.2. Reusing storage after tree reduction

The following additional requirements apply to a compact workspace. All
earlier admission, release, erasure and conformance requirements still apply.
The incumbent is the Rust signer at fb3faa6. The upstream baseline is cf5b35d.

For n-byte roots, let F be the number of FORS pieces, X the number of fresh
XMSS pieces, R = 2n(F+X) and S the signature length. Reserve one private
region of exactly max(R,S) initialized bytes, separate from the S-byte
candidate. During construction and tree evaluation this region holds roots.
During verification and release it holds a complete independent snapshot.

1. Issue one exclusive n-byte output per ticket. Family order is public.
   Primary and twin remain distinct kernel calls. Within a family their
   rows are consecutive and in the original reduction order. No family
   reads the other family's rows. The top-key check may use the prefix
   of this region while no request exists.
2. Each tile has a fresh zeroed private path. Incorporate every successful
   primary path by bytewise OR exactly once. Never incorporate a twin path.
   Synchronize shared writes, even for all-zero contributions. Do not branch
   on secret path data or choose a queue size using the message or key.
3. On failure, refuse publication and scrub. On success, join all writers
   and finish every reduction before changing the region's role. Rebinding
   requires a full copy of the candidate. Only the first S bytes may enter
   verification and publication. Clear any excess root storage. Clear the
   entire allocation at epoch exit, including after a failure or unwind.
4. Every earlier check must still run on the required data. Never reuse the
   live candidate as its own comparison value. Caller output cannot double
   as scratch. Explicitly exercise R less than, equal to and greater than S
   using bounded tests where no standard set realizes a boundary.

The minimum for a single fixed region that must fit R and S in disjoint
phases is max(R,S). This counts retained payload only. It excludes allocator
metadata, worker stacks, execution time and other signer storage. The model
does not establish a global memory or speed optimum.

Measure the new path against both baselines on separate keys from tuning.
Keep identical inputs, thread counts, modes and cache depth within each pair.
Report retained bytes, first use and warm time separately. Adopt the compact
path for memory if it saves at least 20% of the tracked Rust signer bytes
in both uncached eight-thread primary workloads and has no repeated warm
regression above 10% against fb3faa6 on a primary workload. Otherwise keep
it experimental and selectable. The original speed threshold against C stands.

## Revision 1.3. One worker scope with checked phase boundaries

The incumbent is the compact Rust signer at 3a3017e. The reference remains
the upstream C signer at cf5b35d. This experiment targets repeated calls
on SHA2-128f with eight caller-inclusive threads. Keep the full release
contract, native adapter, kernel object, cache format and retained payload.
No dispatch choice may depend on key material, message content or results.

1. Use one scoped team for tree work, WOTS and verification. The caller
   must be able to complete every phase even if no helper starts in time.
   Never wait for a fixed number of workers. A helper may join a later
   phase or retire early. Bound any polling between phases. On a failed
   phase, stop advancing and join the scope before clearing live storage.
2. Assign each phase a distinct increasing number and a fresh cursor
   initially zero. A successful claim at i below the limit returns exactly
   i and advances to i+1. Exhaustion leaves the cursor unchanged. An old
   reader must release its access before the caller changes the phase.
   A late reader may only take work from the phase it actually observes.
   Synchronization and termination under fair scheduling are assumptions.
3. Count successful writes separately from claims. The caller must finish
   draining the queue, exclude all workers from that phase, check that the
   claimed and completed counts both equal the expected count and check
   that no failure was reported. No partial result may advance the gate.
   Each tree still owns one root and its private zeroed path. Publish
   completed rows under exclusive access, OR only the primary path, then
   reduce only after the whole phase has closed.
4. Complete the checked reductions before signing. Finish all WOTS writes
   before freezing. Initialize every verification result to failure before
   publishing an immutable verification view. Protect each write to a
   result slot. Preserve the rebind, full comparison, native release and
   cleanup checks. Wipe all new secret-bearing temporary storage on exit.

Select the bounded wait policy on separate calibration keys. Report fresh
paired measurements against both baselines on the same three primary
workloads and two controls as revision 1.2. For adoption require at least
10% lower median paired warm time than 3a3017e in both SHA2-128f blocks,
no repeated warm regression above 10% on either other primary workload
and no increase in tracked bytes. Keep the original C speed gate separate.
An implementation missing these criteria stays opt-in or is rejected.

### Confirmation of the selected case

The broad experiment passed the primary Rust gate, but its SHA2-256f warm
medians regressed and the two SHA2-128f intervals overlapped zero. Limit
the proposed change to set 2, eight threads, cache depth zero. All other
configurations keep the compact scheduler. Bound private WOTS scratch to
the exact record width of set 2. Recheck all 648 configurations after the
change, including fresh fault and cleanup controls on that path.

Test two further blocks of 128 new keys per baseline, alternating order.
Use the same four-request protocol and the same 8,192 pause limit. Require
positive median warm savings against compact Rust in each block and a
positive lower endpoint of the pooled paired 95% bootstrap interval.
Otherwise leave this path opt-in. Report the separate result versus C.
This confirmation cannot overturn the original multi-workload C gate.

## Revision 1.4. Checked preparation of dependent WOTS records

The target is SHA2-128f, no cache, eight threads including the caller.
Keep the public API, all reference calls and all release conditions of
revision 1.3. The reference for scheduling is 5a35280 with single-scope.
The upstream C baseline remains cf5b35d. No other shape is eligible.

This experiment moves private preparation ahead of the global tree join.
A slot may reduce when all of its own rows have committed successfully.
The WOTS kernel may consume that checked slot immediately. Keep its
result in private pending space until every reduction, including the top
public-root comparison, has succeeded. The candidate must not contain
these WOTS bytes before the global tree gate. No verification may read a
partial image. Only the completed frozen image may be verified.

1. There are 154 distinct tree tickets. Canonical rows 0 through 87
   represent 22 XMSS slots with two parts and independent primary and
   twin calls per part. Rows 88 through 153 represent 33 FORS pairs
   in slot zero. Schedule the contiguous 66-row FORS block after a
   public cut in 0 through 88 XMSS rows. The mapping must be bijective.
2. Commit each root and primary path once under exclusive access.
   Mark its canonical row only after those writes. Duplicate or invalid
   completions fail. A slot is ready exactly when every required row is
   marked. Each slot reduces once. Explicitly compare all FORS pairs and
   require success of the original native reduction for every slot.
   Slot 22 checks the top root. It must never produce a WOTS record.
3. For each checked slot i below 22, prepare one 560-byte record from
   its own 16-byte input, outside the publication lock. Store it at
   2464 + 560i in the existing 17088-byte root and snapshot region.
   The first 2464 bytes still hold all roots. No pending byte may
   alias a root, another record, caller storage or the live candidate.
   Wipe private temporaries and the entire region on admitted exit.
4. Close only after 154 successful claims and writes with no failure.
   Check all 154 row marks, 23 reduction marks and 22 record marks.
   Commit pending record i to candidate offset 3712 + 608i only after
   the tree gate. Preserve the prefix and all 48-byte authentication
   paths. Freeze the full candidate, verify every slot, rebind and
   release as before. Every mismatch, omission or phase failure must
   prevent release. No worker waits for a specific peer to arrive.
5. The model assumes honest native results, correct borrowing, exclusive
   publication, linearized claims and a working scoped join. Prove the
   schedule, readiness and memory boundaries separately. A formal proof
   of the full runtime, cryptography or machine side channels is outside
   this claim.

Choose the cut on separate calibration keys. Compare against 5a35280
and upstream C with identical reference checks and new keys for short
and sustained signing. Also compare the compact default. Keep each
baseline separate. Evidence for promotion requires at least 5% median
paired elapsed savings against single-scope in each of two new blocks of
256-signature batches, a positive lower endpoint of the pooled paired
95% bootstrap interval, no more than 3% median paired CPU increase,
no extra tracked payload and no short-call warm regression over 5%.
No expansion of the configuration set or relaxation of the original C
speed criterion is implied. Keep an inconclusive path experimental.

## Revision 1.5. Temporary buffers in the existing single-scope path

Evaluate the earlier three-phase single-scope scheduler separately from
the staged experiment. For its only eligible configuration require
n = 16, FORS tile height 6, XMSS tile height 2 and WOTS width 560.
The maximum private path length for a common fixed buffer is 112 bytes,
the larger of the 112-byte FORS and 32-byte XMSS outputs. A root and a
WOTS input each need 16 bytes. Reject a mismatched geometry before
dispatch. All arrays remain freshly initialized and wiped in full.

Count the declared root and path arrays of all 154 successful tiles and
the input and record arrays of all 22 WOTS jobs. Require at least 50%
fewer aggregate bytes in these four categories, the same tracked payload,
all parity and refusal checks and no repeated regression over 5% on
either sustained wall time or CPU against 5a35280 with single-scope.
Use fresh keys, two blocks of 16 paired batches per baseline and two
blocks of 64 short pairs. Report elapsed and CPU independently. This
accounting says nothing about peak stack, compiler spills, resident
memory, memory bus traffic or cryptographic speed.
