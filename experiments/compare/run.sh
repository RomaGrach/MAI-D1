#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(realpath -m "${1:-build/comparison}")
mkdir -p "$out"
make test
{ git rev-parse HEAD; uname -srm; lscpu; wg --version; ip -Version; cc --version; openssl version; } > "$out/environment.txt"
./assembly/build/bench > "$out/headers.csv"
for mode in raw bucket wireguard esp; do
  sudo bash experiments/compare/net.sh "$mode" "$out"
done
python3 experiments/compare/summarize.py "$out" > "$out/summary.json"
