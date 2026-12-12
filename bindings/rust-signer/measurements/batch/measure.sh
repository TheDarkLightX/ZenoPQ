#!/usr/bin/env bash
set -euo pipefail
out=${1:?Pass a built output directory}
cd "$out"
sha256sum --quiet -c artifacts.sha
test ! -e raw.csv
test ! -e partial.csv
timeout 360 taskset -c 0-7 ./integrated >partial.csv
test "$(wc -l < partial.csv)" = 151
sha256sum --quiet -c artifacts.sha
mv partial.csv raw.csv
