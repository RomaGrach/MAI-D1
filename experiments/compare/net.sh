#!/usr/bin/env bash
# All addresses and keys below belong to this disposable pair of namespaces.
set -euo pipefail
cd "$(dirname "$0")/../.."
mode=$1
out=$(realpath "$2")
tmp=$(mktemp -d)
umask 022
l="d1cmp-l-$$"; r="d1cmp-r-$$"
owned=(); pids=()
finish(){
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  for ns in "${owned[@]}"; do ip netns del "$ns"; done
  rm -rf -- "$tmp"
}
trap finish EXIT
for ns in "$l" "$r"; do ip netns add "$ns"; owned+=("$ns"); ip -n "$ns" link set lo up; done
ip -n "$l" link add outer0 type veth peer name outer1 netns "$r"
ip -n "$l" addr add 192.0.2.1/30 dev outer0
ip -n "$r" addr add 192.0.2.2/30 dev outer1
ip -n "$l" link set outer0 up
ip -n "$r" link set outer1 up
case "$mode" in
raw|bucket)
  bash security/tools/certs.sh "$tmp/pki"
  for ns in "$l" "$r"; do ip netns exec "$ns" ip tuntap add dev mvpn0 mode tun; done
  ;;
wireguard)
  for ns in "$l" "$r"; do
    ip -n "$ns" link add mvpn0 type wireguard
    (umask 077; wg genkey > "$tmp/$ns.key")
    wg pubkey < "$tmp/$ns.key" > "$tmp/$ns.pub"
  done
  ip netns exec "$l" wg set mvpn0 listen-port 7444 private-key "$tmp/$l.key" peer "$(cat "$tmp/$r.pub")" allowed-ips 10.77.0.2/32 endpoint 192.0.2.2:7444
  ip netns exec "$r" wg set mvpn0 listen-port 7444 private-key "$tmp/$r.key" peer "$(cat "$tmp/$l.pub")" allowed-ips 10.77.0.1/32 endpoint 192.0.2.1:7444
  ;;
esp)
  lr=0x$(openssl rand -hex 20); rl=0x$(openssl rand -hex 20)
  for ns in "$l" "$r"; do
    ip -n "$ns" xfrm state add src 192.0.2.1 dst 192.0.2.2 proto esp spi 0x100 mode tunnel aead 'rfc4106(gcm(aes))' "$lr" 128
    ip -n "$ns" xfrm state add src 192.0.2.2 dst 192.0.2.1 proto esp spi 0x200 mode tunnel aead 'rfc4106(gcm(aes))' "$rl" 128
    ip -n "$ns" link add mvpn0 type dummy
  done
  ;;
*) exit 2;;
esac
for ns in "$l" "$r"; do ip -n "$ns" link set mvpn0 mtu 1360 up; done
if [[ $mode == esp ]]; then
  for ns in "$l" "$r"; do
    if [[ $ns == "$l" ]]; then a=1; b=2; dev=outer0; else a=2; b=1; dev=outer1; fi
    ip -n "$ns" addr add "10.77.0.$a/32" dev mvpn0
    ip -n "$ns" route add "10.77.0.$b/32" via "192.0.2.$b" dev "$dev" src "10.77.0.$a" mtu 1360
    ip -n "$ns" xfrm policy add src "10.77.0.$a/32" dst "10.77.0.$b/32" dir out tmpl src "192.0.2.$a" dst "192.0.2.$b" proto esp mode tunnel
    ip -n "$ns" xfrm policy add src "10.77.0.$b/32" dst "10.77.0.$a/32" dir in tmpl src "192.0.2.$b" dst "192.0.2.$a" proto esp mode tunnel
  done
else
  ip -n "$l" addr add 10.77.0.1 peer 10.77.0.2 dev mvpn0
  ip -n "$r" addr add 10.77.0.2 peer 10.77.0.1 dev mvpn0
fi
wait_ready(){
  for _ in {1..150}; do grep -q "^$2" "$1" && return; sleep .05; done
  cat "$1"; return 1
}
if [[ $mode == raw || $mode == bucket ]]; then
  ip netns exec "$r" python3 security/tools/node.py server 192.0.2.2 10.77.0.2 10.77.0.1 --cert-dir "$tmp/pki" --profile "$mode" >"$tmp/server" 2>&1 &
  pids+=($!)
  wait_ready "$tmp/server" listening
  ip netns exec "$l" python3 security/tools/node.py client 192.0.2.2 10.77.0.1 10.77.0.2 --cert-dir "$tmp/pki" --profile "$mode" >"$tmp/client" 2>&1 &
  pids+=($!)
fi
ip netns exec "$l" ping -c 3 -W 2 10.77.0.2 >/dev/null
ip netns exec "$r" python3 experiments/compare/lengths.py echo >"$tmp/echo" 2>&1 &
pids+=($!)
wait_ready "$tmp/echo" ready
ip netns exec "$l" python3 experiments/compare/lengths.py "$mode" "$out"
wait "${pids[-1]}"
echo "round,bytes,elapsed_ns,goodput_Mbps" > "$out/$mode-stream.csv"
for round in {1..5}; do
  : > "$tmp/sink"
  ip netns exec "$r" python3 security/tests/stream.py server >"$tmp/sink" 2>&1 &
  pids+=($!)
  wait_ready "$tmp/sink" ready
  ip netns exec "$l" python3 security/tests/stream.py client | awk -v r="$round" '/^GOODPUT / {print r "," $2 "," $3 "," $4}' >> "$out/$mode-stream.csv"
  wait "${pids[-1]}"
done
