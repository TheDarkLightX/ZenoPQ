# ML-DSA arithmetic proof

Run `python3 proofs/mldsa/verify.py` from the portable crate with the same
Verus release as the scheduler. Set `VERUS` to select a verifier executable.

The script takes [digits.rs](../../src/ml_dsa/digits.rs) directly from the
Rust build. It preserves function bodies, binds each return value, adjusts
visibility, and adds the contracts in [verify.py](verify.py). Changes to
the expected function signatures stop extraction. Verus runs with
`--no-cheating` and must establish four obligations.

- Decompose returns a canonical digit pair for either high-digit base, 44
  or 16. The low digit can equal negative gamma2 only when the high digit
  wraps to zero. Reconstruction also covers this wrap.
- The digit constraints admit at most one pair for every canonical input.
- Power2Round with d equal to 13 reconstructs the input and produces an
  unsigned ten-bit high digit and a low digit between −4095 and 4096.
- Given a valid high digit and hint bit, UseHint's adjustment respects the
  sign of the low digit and wraps at both ends of the selected base.
  Zero low digits take the decrement branch for a set hint.

Three separate mutations omit the wrap correction, change the rounding
tie, or change the zero-digit direction. Each must fail its postcondition.
The proof trusts the extractor and assumes callers supply residues in
[0, 8380417), valid high digits and decoded hint bits as specified.
It excludes the NTT, sampling, packing, rejection probability, hash
functions, caller correctness and side channels.
