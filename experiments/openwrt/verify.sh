#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
build_dir="${CARGO_TARGET_DIR:-$root/target}"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
cd "$root"

cargo build --locked -p slotguard-cli \
    --example openwrt_extended --example openwrt_troubleshooting --example openwrt_metadata

replay() {
    local example="$1" fixture="$2" result="$3"
    "$build_dir/debug/examples/$example" "$here/fixtures/$fixture" > "$scratch/$result"
    diff -u "$here/results/$result" "$scratch/$result"
}

replay openwrt_extended diagnostics-extended.txt results-extended.tsv
replay openwrt_troubleshooting diagnostics-troubleshooting.txt results-troubleshooting.tsv
replay openwrt_metadata diagnostics-troubleshooting.txt results-metadata.tsv

python3 "$here/score_runs.py"
echo "All captured comparisons match."
