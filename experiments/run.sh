#!/usr/bin/env bash
# Run from the repo root on disposable Linux x86-64. Only netns setup needs sudo.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(realpath -m "${1:-build/results}")
mkdir -p "$out"
make test
{ uname -srm; cc --version; openssl version; lscpu; git rev-parse HEAD; } > "$out/environment.txt"
./assembly/build/bench > "$out/headers.csv"
sudo env CHECK_RECONNECT=1 bash security/tests/netns.sh
for profile in raw bucket; do
  sudo env CAPTURE_DIR="$out" PROFILE="$profile" bash security/tests/netns.sh
done
for profile in raw bucket; do
  (cd assembly && sudo env PROFILE="$profile" python3 tests/compare_tunnel.py --rounds 5) > "$out/stream-$profile.csv"
done
