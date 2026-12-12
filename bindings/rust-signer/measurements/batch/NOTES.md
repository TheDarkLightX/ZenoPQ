## Method

The harness uses the integrated public batch API directly. Each lane owns
its own validated handle. For a 256-request batch, the Rust four-signer
case runs four two-thread handles in contiguous 64-request partitions.
Both Rust batch arms time validation, work partitioning, caller participation
and all worker joins. Extra caller threads created inside the batch call
are timed. The direct Rust arm is a loop over the same sign method with
one eight-thread signer. At eight threads Rust uses the opt-in single-scope
scheduler. Each two-thread handle runs compact Rust. This comparison
combines the partition choice and resulting code path.

The C four-signer harness uses already running callers because C exposes
only individual signers. Timed barriers release and join their work.
Caller creation and teardown are excluded in that arm. The C one-signer
control is an ordinary loop. BatchSigner additionally has a whole-batch
failure and output contract. The test checks successful calls only.
Both C and Rust report retained bytes using their own conventions.
All handles hold independent copies of the same synthetic key for that trial.

To force each batch partition through the real select function, the driver
passes one previously measured row with permissive limits. Prior profile
medians came from 32 independent keys on the same VM with 256 requests
and four repeated fixture messages. The new trials use 256 distinct messages
per warmup and measured batch. Profile values have no effect on the timing
once the sole eligible row is selected. No latency or CPU budget prediction
is tested. A completed batch is the unit of observation. Service and queue
percentiles for individual signatures cannot be recovered from this test.

The shared VM exposes CPUs 0–7 to the harness. The toolchain and process
tick rate are recorded in the measured output directory. CPU counts all
threads using Linux process user and system time, including caller threads.
The VM can exhibit scheduling noise. The synthetic message distribution
and repeated use of each key limit applicability outside these trials.

## Replay

Use Python 3.10+ with assertions enabled. From this directory run

```sh
python3 check.py
python3 replay.py
python3 replay.py --repo /path/to/ZenoPQ
```

The optional third command compares all listed source files against an
exact matching checkout. Results replay requires no native binary. The
hash of the original binary remains in `recorded/artifacts.sha`.

For a new run use Linux CPUs 0–7, Rust 1.100.1, GCC, and the Cargo
dependencies in the pinned lock file. Leave PQ_CLEVER_OBJECT unset
to compile the native kernels from the checkout, or supply the object
identified in `recorded/kernel`. This is a host-specific test build.

```sh
bash build.sh /path/to/ZenoPQ fresh
bash measure.sh fresh
python3 replay.py fresh
```

The fresh output directory must not exist before building. A rerun uses
the same synthetic seeds. Use separate preregistered inputs for any
future confirmation. Hashes detect changes relative to the recorded values.
There is no external timestamp attestation.
