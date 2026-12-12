# Single-scope lease specification

The unit of reasoning is one fresh [Round](src/workspace/team.rs). This
specification applies for any finite job count, including zero. Each use
of a tree, WOTS or verification round has a distinct identity and starts
with an empty lock payload, zero counters and both flags clear.

## Events and safety conditions

- Posting takes exclusive access, installs the payload and sets the posted
  flag. That flag stays true after the caller withdraws the payload.
- A worker, including the caller, enters the payload under one shared
  lock guard. Model its lease as idle or holding a specific job. A worker
  may keep the same guard through multiple jobs. Only an idle lease may
  leave. Worker IDs are local to a round and may be reused after leaving.
- A successful cursor increment hands its old value to one idle worker.
  A worker keeps its lease and ticket until it reports the outcome.
  A successful report counts a completed write. A failed report sets
  the persistent failure flag. The model allows a claim after a failure
  even if the worker observed the flag before that failure.
- Polling, a timeout and observing an empty payload have no effect on
  the round. A caller may attempt to finish early. Withdrawal requires
  exclusive access with zero readers. Only after taking the live payload
  does the caller test for a clear failure flag and both counts equal
  to the number of jobs.
- The caller may advance to a dependent phase only with a successful
  predecessor. The final publication decision also requires the separate
  request checks. Those checks include the relevant reductions, frozen
  candidate, verification differences, rebind and release conditions.

## Proof obligations

For every finite interleaving, prove that the reader count agrees with
the leases and no worker owns two leases. Active, successfully completed
and failed tickets must partition the issued prefix without duplication.
The two counters and the failure flag must agree with that history.
Prove that withdrawal leaves no active lease, is irreversible even for
a helper that previously saw the posted flag, and returns success exactly
when every job completed successfully once. A failure must permanently
prevent success. Prove that publication through an ordered sequence of
rounds requires complete coverage of every round and no active writers.
Exhibit a successful caller-only schedule for every job count and an
execution that distinguishes completed counters from exclusive access.

## Trusted boundary

The [Lean model](proofs/Leases.lean) treats a successful lock acquisition,
cursor update, counter increment, failure store and withdrawal as events.
It assumes that the Rust lock enforces exclusion, final reads under its
exclusive guard observe the completed updates, counters fit their machine
types, and each worker truthfully reports the claimed job after publication.
The model abstracts writes that precede a report as in-flight work. It
allows extra claims after a failure, earlier withdrawals and arbitrary
polling delays to avoid depending on favorable scheduling. A panic that
unwinds the scope must prevent a successful result.

The caller must supply the correct sequence and sizes, use fresh rounds,
perform all separate checks and release only on the approved path. In
staged WOTS, the additional pending-record conditions belong to those
separate checks. This proof does not verify compiled Rust, the atomic
memory model, the native kernels, byte contents, scheduler fairness,
termination, timing or side channels.

Use Lean 4.30.0 and run `cd proofs && lean Leases.lean`.
