#!/usr/bin/env bash
set -euo pipefail
umask 077
# A new directory prevents replacing an existing CA or endpoint identity.
mkdir -- "$1"
cd -- "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=mai-vpn-lab -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign >/dev/null 2>&1
for role in client server; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$role.vpn.test" -keyout "$role.key" -out "$role.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s.vpn.test\nextendedKeyUsage=%sAuth\nbasicConstraints=critical,CA:FALSE\n' "$role" "$role" > "$role.ext"
  openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$role.ext" -out "$role.pem"
done
