#!/usr/bin/env bash
# Native instrumentation for Linux/GCC. The Rust compiler is not instrumented.
set -euo pipefail
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
flags=(-O1 -march=native -std=gnu11 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
case "${1:-glue}" in
  glue)
    echo 'Instrumenting the C signer and FFI bridge. Kernels use the benchmark build.'
    if [[ -n "${PQ_CLEVER_OBJECT:-}" ]]; then
      cp "$PQ_CLEVER_OBJECT" "$build/clever.o"
    else
      gcc -O3 -march=native -std=gnu11 -w -c ../../dist/clever_pq.c -o "$build/clever.o"
    fi ;;
  full)
    echo 'Also instrumenting the full generated C file. This can take a long time.'
    gcc "${flags[@]}" -w -c ../../dist/clever_pq.c -o "$build/clever.o" ;;
  *) echo 'expected glue or full' >&2; exit 2 ;;
esac
gcc "${flags[@]}" -pthread -I ../../dist ../../tests/c/test_slhdsa_fault.c "$build/clever.o" -o "$build/fault"
"$build/fault"
cat > "$build/cc" <<'WRAPPER'
#!/usr/bin/env bash
exec gcc "$@" -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
WRAPPER
chmod +x "$build/cc"
export CARGO_TARGET_DIR="$build/target" CC="$build/cc" PQ_CLEVER_OBJECT="$build/clever.o"
export RUSTFLAGS="-C link-arg=-lasan -C link-arg=-lubsan"
features=()
case "${2:-}" in
  "") ;;
  single-scope|staged-wots|all-scopes|all-scopes,staged-wots) features=(--features "$2") ;;
  *) echo "unknown feature" >&2; exit 2 ;;
esac
cargo test --release --locked --lib "${features[@]}" --no-run --message-format=json > "$build/tests.jsonl"
exe=$(python3 -c 'import json,sys
[test] = [x["executable"] for x in map(json.loads,sys.stdin)
          if x.get("executable") and x.get("profile",{}).get("test")]
print(test)' < "$build/tests.jsonl")
LD_PRELOAD="$(gcc -print-file-name=libasan.so)" "$exe" --test-threads=1 \
  api_boundary_and_busy context_boundary_empty_messages_and_recovery \
  fault_refusal_scrub_and_reuse parallel_top_check_matches_keygen \
  release_requires_every_check unwinding_scrubs_workspace_and_poison_refuses_reuse \
  every_queue_record_is_claimed_once freeze_overwrites_roots_and_refuses_short_buffers team_ pipeline_ \
  scope_private_arrays_fit_every_tile_and_record
