#!/usr/bin/env bash
# Use the same generated kernel object if already built by the scheduler tests.
set -euo pipefail
cd "$(dirname "$0")"
if [[ -n "${PQ_CLEVER_OBJECT:-}" ]]; then
    object=$(realpath "$PQ_CLEVER_OBJECT")
    test -s "$object"
    temp=$(mktemp -d)
    trap 'rm -rf "$temp"' EXIT
    echo '/* The generated object is supplied to the linker. */' > "$temp/already-compiled.c"
    export CLEVER_PQ_C="$temp/already-compiled.c"
    export CLEVER_PQ_H="$(realpath ../../../dist/clever_pq.h)"
    # Cargo separates encoded arguments with ASCII unit separators.
    if [[ -z "${CARGO_ENCODED_RUSTFLAGS+x}" ]]; then
        read -r -a flags <<< "${RUSTFLAGS:-}"
        printf -v encoded '%s\037' "${flags[@]}"
        if (( ${#flags[@]} == 0 )); then encoded=''; fi
    else
        encoded="${CARGO_ENCODED_RUSTFLAGS:+${CARGO_ENCODED_RUSTFLAGS}$'\037'}"
    fi
    export CARGO_ENCODED_RUSTFLAGS="${encoded}-C"$'\037'"link-arg=$object"
    sha256sum "$object"
fi
cargo test --locked --release -- --test-threads=1 --nocapture
