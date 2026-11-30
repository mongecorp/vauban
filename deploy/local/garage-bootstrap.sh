#!/usr/bin/env bash
# Gives a fresh single-node Garage a layout, the development key and the bucket. Idempotent.
set -euo pipefail

compose=(docker compose -f "$(dirname "$0")/compose.yaml")
garage() { "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage "$@" >/dev/null; }

key_id=GK00000000000000000000000a
key_secret=0000000000000000000000000000000000000000000000000000000000000000
bucket=vauban

if "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage layout show | grep -q "No nodes currently have a role"; then
  node=$("${compose[@]}" exec -T -e RUST_LOG=warn garage /garage node id -q | cut -d@ -f1)
  garage layout assign -z local -c 1G "$node"
  garage layout apply --version 1
fi
garage key info "$key_id" >/dev/null 2>&1 \
  || garage key import --yes -n vauban "$key_id" "$key_secret"
garage bucket info "$bucket" >/dev/null 2>&1 || garage bucket create "$bucket"
garage bucket allow --read --write --owner "$bucket" --key "$key_id"
