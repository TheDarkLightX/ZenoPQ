# Rust implementation contract

This experimental crate targets the public operations and formats of
[the pinned binding](https://github.com/cleverlang/clever-pq/tree/cf5b35d21b350a293f1af6ff85c27abaeea2b3b7/bindings/rust).
[ML-KEM](ML-KEM.md), [ML-DSA](ML-DSA.md), [SLH-DSA](SLH-DSA.md)
and the [sponge](Sponge.md) specify the portable implementations.
All three algorithm families must work without compiling or linking the
C library. The separately enabled scheduler uses the original Clever kernels.

## Common behavior

1. Reject lengths inconsistent with the selected parameter. Reject contexts
   over 255 bytes. Invalid verification inputs yield false. Preserve upstream
   byte encodings, parameter order and names, including split public APIs
   for internal, pure and prehashed messages where present.
2. With identical valid inputs and coins, require byte equality against
   the reference. Cross-verify signatures and compare both forms of prepared
   keys with the corresponding ordinary operations. Record stricter key
   validation explicitly. Keep invalid-ciphertext behavior distinct from
   invalid-key and invalid-length errors.
3. Use deterministic signing only when explicitly selected. The default
   obtains fresh randomness from the OS. Fail on entropy error. Never
   substitute zeros on RNG failure. Redact owned secrets and borrowed
   coins from debug output. Wipe owned secret containers on destruction.
4. Forbid unsafe Rust in this crate. Dependencies, native calls, the
   operating system, compiler and CPU remain trusted components. Do not
   infer constant-time machine code, complete erasure, glitch resistance,
   FIPS certification or a proof of cryptographic security from output
   agreement. Do not give the portable implementation authority to
   silently replace an existing production binding.
5. Treat a reference mismatch, failed refusal test or proof regression
   as blocking the corresponding qualification claim. Keep slow tests
   runnable separately. Verify the compiled scheduler controls in the
   same source used by Cargo and distinguish model theorems from
   implementation proofs.

## Feature selection

Match the family switches of the upstream Rust binding. Enable all three
families and OS entropy by default. Disabling the latter removes the OS
variant, its default and OS-backed constructors. Caller-supplied seeds,
deterministic signing and explicitly hedged signing remain available.
Enabling the scheduler must be explicit and must not change portable
signatures. Every combination of the four portable switches must build.
