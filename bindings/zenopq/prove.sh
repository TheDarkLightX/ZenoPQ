#!/usr/bin/env bash
# Run at the pinned versions listed in README.md.
set -euo pipefail
cd "$(dirname "$0")"
export VERUS="${VERUS:-verus}"
export LEAN="${LEAN:-lean}"
"$LEAN" --version
python3 proofs/mlkem/check.py
python3 proofs/mldsa/verify.py
python3 proofs/sponge/verify.py
"$LEAN" -DwarningAsError=true proofs/SlhBounds.lean
../rust-signer/verify.sh
(
    cd ../rust-signer/proofs
    for model in Workspace Team Pending Leases; do
        "$LEAN" "$model.lean"
    done
)
