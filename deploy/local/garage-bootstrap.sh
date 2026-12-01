#!/usr/bin/env bash
# Gives a fresh single-node Garage a layout, the development key and the bucket. Idempotent.
set -euo pipefail

compose=(docker compose -f "$(dirname "$0")/compose.yaml")
garage() { "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage "$@" >/dev/null; }

key_id=GK00000000000000000000000a
key_secret=0000000000000000000000000000000000000000000000000000000000000000
bucket=vauban

# A fresh layout takes a moment to settle after Garage reports healthy; until then it answers
# "Layout not ready". Retry for up to 30 seconds, then let the last attempt fail loudly.
until_ready() { for _ in $(seq 30); do "$@" 2>/dev/null && return; sleep 1; done; "$@"; }

if "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage layout show | grep -q "No nodes currently have a role"; then
  node=$("${compose[@]}" exec -T -e RUST_LOG=warn garage /garage node id -q | cut -d@ -f1)
  garage layout assign -z local -c 1G "$node"
  garage layout apply --version 1
fi
garage key info "$key_id" >/dev/null 2>&1 \
  || until_ready garage key import --yes -n vauban "$key_id" "$key_secret"
garage bucket info "$bucket" >/dev/null 2>&1 || until_ready garage bucket create "$bucket"
until_ready garage bucket allow --read --write --owner "$bucket" --key "$key_id"
