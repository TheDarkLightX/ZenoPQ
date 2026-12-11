#!/usr/bin/env bash
# Build both optimized drivers first. Each pair uses the same input bytes.
set -euo pipefail
cd "$(dirname "$0")"
target=${CARGO_TARGET_DIR:-$PWD/target}/release
out=${1:-evidence-team}
mkdir "$out"
sha256sum "$target/bench" "$target/compare-previous" > "$out/binaries.sha"
getconf CLK_TCK > "$out/hz"
for pair in previous:fresh-a C:fresh-a C:fresh-b previous:fresh-b \
            C:wide-a previous:wide-a previous:wide-b C:wide-b \
            previous:controls C:controls C:scaling previous:scaling \
            previous:batch C:batch; do
    reference=${pair%:*}
    stage=${pair#*:}
    if [[ "$reference" == C ]]; then
        driver=bench
        delta=300000000
    else
        driver=compare-previous
        delta=400000000
    fi
    base="$out/$reference-$stage"
    echo "$reference $stage"
    if [[ "$stage" == batch ]]; then
        taskset -c 0-7 "$target/$driver" 2 8 0 12 "$((delta+61030413))" --batch > "$base.csv"
    else
        python3 run_pairs.py "$target/$driver" "$stage" "$base.csv" \
            --reference "$reference" --offset "$delta" > "$base.txt"
        grep -E 'complete pairs|warm ' "$base.txt"
    fi
done
sha256sum --quiet --check "$out/binaries.sha"
