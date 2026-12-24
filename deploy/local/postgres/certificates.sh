#!/usr/bin/env bash
# The certificate the local PostgreSQL answers `localhost` with, and the authority that signed it:
# made where none is, or once they end within the day, and never committed.

set -euo pipefail

mkdir -p "$(dirname "$0")/tls"
cd "$(dirname "$0")/tls"

for certificate in ca.crt server.crt; do
  openssl x509 -in "${certificate}" -noout -checkend 86400 >/dev/null 2>&1 || missing=true
done
[[ -n "${missing:-}" || ! -s server.key ]] || exit 0

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }

key ca.key
openssl req -x509 -new -key ca.key -days 365 -subj "/CN=Vauban's local PostgreSQL authority" \
  -addext "keyUsage=critical,keyCertSign" -out ca.crt
key server.key
openssl req -new -key server.key -subj "/CN=localhost" |
  openssl x509 -req -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
    -extfile <(echo "subjectAltName=DNS:localhost") -out server.crt
rm ca.key
