#!/usr/bin/env bash
# Two isolated network stacks. Only the veth link is visible outside TLS.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
suffix=$$
left=mvpn-l-$suffix
right=mvpn-r-$suffix
pids=()
owned=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  for ns in "${owned[@]}"; do ip netns del "$ns"; done
  rm -rf -- "$tmp"
}
trap cleanup EXIT
bash tools/certs.sh "$tmp/pki"
for ns in "$left" "$right"; do
  ip netns add "$ns"
  owned+=("$ns")
  ip -n "$ns" link set lo up
  ip netns exec "$ns" ip tuntap add dev mvpn0 mode tun
  ip -n "$ns" link set mvpn0 up mtu 1360
done
ip -n "$left" link add outer0 type veth peer name outer1 netns "$right"
ip -n "$left" addr add 192.0.2.1/30 dev outer0
ip -n "$right" addr add 192.0.2.2/30 dev outer1
ip -n "$left" link set outer0 up
ip -n "$right" link set outer1 up
ip -n "$left" addr add 10.77.0.1 peer 10.77.0.2 dev mvpn0
ip -n "$right" addr add 10.77.0.2 peer 10.77.0.1 dev mvpn0
worker_env=(env)
if [[ -n "${PACKET_LIB_DIR:-}" ]]; then
  test -f "$PACKET_LIB_DIR/libpacket.so"
  worker_env+=(LD_LIBRARY_PATH="$PACKET_LIB_DIR")
fi
profile=${PROFILE:-raw}
launcher=tools/node.py
if [[ "${CHECK_RECONNECT:-0}" == 1 ]]; then launcher=tools/service.py; fi
ip netns exec "$right" "${worker_env[@]}" python3 "$launcher" server 192.0.2.2 10.77.0.2 10.77.0.1 --cert-dir "$tmp/pki" --profile "$profile" >"$tmp/server" 2>&1 &
pids+=($!)
for _ in {1..100}; do grep -q '^listening' "$tmp/server" && break; sleep .05; done
grep -q '^listening' "$tmp/server" || { cat "$tmp/server"; exit 1; }
ip netns exec "$left" "${worker_env[@]}" python3 "$launcher" client 192.0.2.2 10.77.0.1 10.77.0.2 --cert-dir "$tmp/pki" --profile "$profile" >"$tmp/client" 2>&1 &
pids+=($!)
if ! ip netns exec "$left" ping -c 3 -W 2 10.77.0.2; then cat "$tmp/server" "$tmp/client"; exit 1; fi
ip netns exec "$right" ping -c 1 -W 2 -s 1332 10.77.0.1
cat "$tmp/server" "$tmp/client"
if [[ "${CHECK_RECONNECT:-0}" == 1 ]]; then
  supervisor=${pids[0]}
  child=$(cat "/proc/$supervisor/task/$supervisor/children")
  child=${child// /}
  [[ "$child" =~ ^[0-9]+$ ]]
  kill -TERM "$child"
  for _ in {1..100}; do
    [[ $(grep -c 'MAI-D1/1 ready' "$tmp/server") -ge 2 ]] && break
    sleep .1
  done
  [[ $(grep -c 'MAI-D1/1 ready' "$tmp/server") -ge 2 ]]
  ip netns exec "$left" ping -c 1 -W 2 10.77.0.2
  echo "PASS: new authenticated session after worker termination"
fi
if [[ -n "${CAPTURE_DIR:-}" ]]; then
  mkdir -p "$CAPTURE_DIR"
  ip netns exec "$left" python3 tests/observe.py "$CAPTURE_DIR" "$profile" >"$tmp/observer" 2>&1 &
  observer=$!
  pids+=("$observer")
  for _ in {1..100}; do grep -q '^ready' "$tmp/observer" && break; sleep .05; done
  grep -q '^ready' "$tmp/observer"
  for bytes in 80 120 230 231 486 487 998 999 1360; do
    ip netns exec "$left" ping -M do -c 1 -W 2 -s "$((bytes - 28))" 10.77.0.2 >/dev/null
  done
  wait "$observer" || { cat "$tmp/observer"; exit 1; }
fi
if [[ "${MEASURE_STREAM:-0}" == 1 ]]; then
  ip netns exec "$right" python3 tests/stream.py server >"$tmp/sink" 2>&1 &
  pids+=($!)
  for _ in {1..100}; do grep -q '^ready' "$tmp/sink" && break; sleep .05; done
  grep -q '^ready' "$tmp/sink"
  ip netns exec "$left" python3 tests/stream.py client
fi
