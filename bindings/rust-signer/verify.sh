#!/usr/bin/env bash
# Run Verus on the library linked by Cargo and check negative controls.
set -euo pipefail
cd "$(dirname "$0")"
checker=${VERUS:-verus}
"$checker" --version
"$checker" --crate-type=lib --no-cheating control/src/lib.rs
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp control/src/contract.rs "$tmp/"
sed 's/ && matched && checked {/ \&\& checked {/' control/src/lib.rs > "$tmp/lib.rs"
if cmp -s control/src/lib.rs "$tmp/lib.rs"; then
  echo 'mutation site missing' >&2
  exit 1
fi
if "$checker" --crate-type=lib --no-cheating "$tmp/lib.rs" >"$tmp/log" 2>&1; then
  echo 'unexpected acceptance of missing snapshot comparison' >&2
  exit 1
fi
grep -F 'postcondition not satisfied' "$tmp/log"
grep -F 'may_publish(' "$tmp/log"
echo 'PASS Verus rejected removal of the snapshot equality check'

# A second negative control checks tail clearing after the storage changes role.
sed 's/dst\[i\]=0;/dst[i]=1;/' control/src/lib.rs > "$tmp/lib.rs"
if cmp -s control/src/lib.rs "$tmp/lib.rs"; then
  echo 'tail mutation site missing' >&2
  exit 1
fi
if "$checker" --crate-type=lib --no-cheating "$tmp/lib.rs" >"$tmp/log" 2>&1; then
  echo 'unexpected acceptance of a nonzero residual byte' >&2
  exit 1
fi
grep -E 'invariant not satisfied|postcondition not satisfied' "$tmp/log"
grep -F 'dst@[j] == 0u8' "$tmp/log"
echo 'PASS Verus rejected a nonzero residual byte'

# Claims alone must not permit a phase change.
sed 's/claims == jobs && writes == jobs/claims == jobs/' control/src/lib.rs > "$tmp/lib.rs"
if cmp -s control/src/lib.rs "$tmp/lib.rs"; then
  echo 'completion mutation site missing' >&2
  exit 1
fi
if "$checker" --crate-type=lib --no-cheating "$tmp/lib.rs" >"$tmp/log" 2>&1; then
  echo 'unexpected acceptance of a missing completion count' >&2
  exit 1
fi
grep -F 'postcondition not satisfied' "$tmp/log"
grep -F 'complete(claims' "$tmp/log"
echo 'PASS Verus rejected a missing write count'

# A missing pending WOTS record must block the handoff.
sed 's/marked(reduced,0,23) && marked(records,0,22)/marked(reduced,0,23)/' control/src/lib.rs > "$tmp/lib.rs"
if cmp -s control/src/lib.rs "$tmp/lib.rs"; then
  echo 'pending record mutation site missing' >&2
  exit 1
fi
if "$checker" --crate-type=lib --no-cheating "$tmp/lib.rs" >"$tmp/log" 2>&1; then
  echo 'unexpected acceptance of a missing pending record' >&2
  exit 1
fi
grep -F 'postcondition not satisfied' "$tmp/log"
grep -F 'rows@.len()==154' "$tmp/log"
echo 'PASS Verus rejected omission of the pending record check'
