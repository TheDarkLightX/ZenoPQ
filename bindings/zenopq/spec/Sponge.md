# Byte-oriented SHA-3 and SHAKE contract

The portable backend uses the octet-aligned functions in
[FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), sections 3 through 6.
It accepts an ordered list of byte slices. Its message is their concatenation.
Empty slices are identities. Framing, field lengths, and any further domain
separation are the responsibility of the algorithm invoking the function.
There is no limit on the number of blocks apart from available resources.

| Function | Rate in bytes | Delimited suffix | Output bytes |
|---|---:|---:|---:|
| SHA3-224 | 144 | 0x06 | 28 |
| SHA3-256 | 136 | 0x06 | 32 |
| SHA3-384 | 104 | 0x06 | 48 |
| SHA3-512 | 72 | 0x06 | 64 |
| SHAKE128 | 168 | 0x1f | caller-selected |
| SHAKE256 | 136 | 0x1f | caller-selected |

1. Begin with 25 zero 64-bit lanes. Lane (x,y) has index x + 5y.
   Read and write lanes in little-endian order on every platform.
2. XOR each complete rate block into the prefix, applying Keccak-f[1600]
   once per block. Each permutation comprises 24 rounds in ascending
   order with theta, rho, pi, chi and iota in that order.
3. XOR the remaining bytes at offset zero, the suffix just after them
   and 0x80 at the last rate byte. The last two XORs can share a byte.
   An exact multiple of the rate gets a separate padded block. Apply
   one more permutation before returning the first output byte.
4. Emit the rate prefix of successive states, permuting before each new
   output block. Concatenating reads of any lengths must match one read
   of their combined length. A zero-length read leaves the stream position
   unchanged, including at an exhausted block. A clone starts at exactly
   the same position and advances independently. No capacity bytes are
   emitted. A finalized state cannot absorb more input.
5. The indexed operations and control flow depend on positions and lengths.
   Keep the state in fixed storage with a wipe guard for each owned copy.
   This source-level rule excludes caller buffers, moves, compiler spills
   and registers. It gives no machine-level timing or erasure guarantee.

Check all six instances against known outputs. Exercise empty input, the
single-byte suffix case, exact blocks, multiblock inputs, split inputs,
split output and clone independence. These tests are conformance evidence.
No full proof of Keccak or validation of a cryptographic module is claimed.
