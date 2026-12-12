# Signing independent requests within public resource limits

## Specification

Take a public parameter set, positive request count, signing thread budget,
retained signer payload limit in bytes, maximum measured service p95 in
nanoseconds, maximum measured total batch process CPU time in nanoseconds
and an ordered slice of profiles. Each profile describes one tested
combination of set, request count, independent signer count, threads per
signer, cache depth, batch wall time, CPU time and service p95. All
measurements must be positive and taken under comparable conditions on
the target host using the intended feature selection. No key, signature,
message, request randomness or secret-dependent classification enters
selection.

A row is eligible only if the set and count match, cache depth is 0–2,
each signer has 1–18 threads including its caller, each signer has at
least one request, the total thread count fits and the three other limits
hold. Compute retained signer bytes from key, cache and workspace layouts
using checked arithmetic. Include independent copies for every signer.
Do not count thread stacks, thread pool internals, container headers,
output buffers or allocator overhead. This limit is not a resident memory
bound. Reject overflowing sizes. Return the first eligible profile of
minimum measured batch wall time. Return no plan if none fits. Do not
extrapolate unmeasured performance or silently fall back when a limit fails.

A plan privately binds the selected configuration and fixed request count.
Construction validates the same key separately for each requested handle
and checks actual tracked payload. Each handle owns its own key copy, cache
and worker pool. Destruction of a partly built group drops all constructed
handles. Using multiple copies is a deliberate caller choice.

Sign one batch under an exclusive borrow. Partition the ordered inputs
into contiguous groups differing by at most one entry, with earlier
groups taking any remainder. Reuse one signer for each group. Run the last
group on the calling thread. Workers may finish in any order. Each valid
record must pass the full original signer checks. On success the prefix is
the concatenation of exactly one signature per request in input order.
A wrong count, invalid request, short output, failed spawn, failed join or
signing error must withhold the batch and zero the available planned prefix.
Preserve any unused tail. Wipe the prefix on unwinding after workers exit.
Do not deliver partial successes or share a mutable signer across threads.

Verus must check the resource comparison, stable minimum and existing
partition boundaries. Test profile selection against literal enumeration,
reject impossible limits and compare real batched outputs with the
reference. Actual time, thread scheduling, allocator behavior, the kernel
ABI and the connection between the measured machine and future workloads
remain assumptions. Measurements are estimates, not runtime guarantees.
