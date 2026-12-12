#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "${1:?Pass a clean ZenoPQ checkout}" && pwd)
out=${2:?Pass a fresh build output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
temp=$(mktemp -d "$out/work.XXXXXXXXX")
trap 'rm -rf "$temp"' EXIT
src="$repo/bindings/rust-signer"
(
 cd "$src"
 find src control/src native/src -type f -name '*.rs' -print
 printf '%s\n' Cargo.lock Cargo.toml control/Cargo.toml native/Cargo.toml native/build.rs native/reference.c
) | LC_ALL=C sort > "$temp/files"
(cd "$src"; xargs sha256sum < "$temp/files") > "$out/source.sha"
(cd "$src"; tar -cf - -T "$temp/files") | tar -xf - -C "$temp"
(cd "$temp"; sha256sum --quiet -c "$out/source.sha")
cp "$here/integrated.rs" "$temp/src/bin/integrated.rs"
export PQ_UPSTREAM="$repo"
export CARGO_TARGET_DIR="$temp/target"
export RUSTFLAGS="-C target-cpu=native"
(cd "$temp"; cargo build --locked --release --features single-scope --bin integrated)
cp "$CARGO_TARGET_DIR/release/integrated" "$out/integrated"
(cd "$repo"; sha256sum dist/clever_pq.{h,c} bindings/c/clever_pq_signer{.h,.c,_jobs.h}) > "$out/upstream.sha"
(cd "$out"; sha256sum integrated source.sha upstream.sha) > "$out/artifacts.sha"
if [ -n "${PQ_CLEVER_OBJECT:-}" ]; then
 sha256sum "$PQ_CLEVER_OBJECT" | cut -d' ' -f1 > "$out/kernel"
fi
getconf CLK_TCK > "$out/hz"
{ rustc --version; gcc -dumpfullversion; uname -sm; grep -m1 'model name' /proc/cpuinfo || true; } > "$out/host"
