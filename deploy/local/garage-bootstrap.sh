#!/usr/bin/env bash
# Gives a fresh single-node Garage a layout, the development key and the bucket. Idempotent.
set -euo pipefail

compose=(docker compose -f "$(dirname "$0")/compose.yaml")
garage() { "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage "$@" >/dev/null; }

key_id=GK00000000000000000000000a
key_secret=0000000000000000000000000000000000000000000000000000000000000000
bucket=vauban

# Garage answers "Layout not ready" until a layout version is applied. Retry for up to 30
# seconds, then let the last attempt fail loudly.
until_ready() { for _ in $(seq 30); do "$@" 2>/dev/null && return; sleep 1; done; "$@"; }

# The applied layout version, empty while the node does not answer: 0 on a fresh node.
layout_version() {
  "${compose[@]}" exec -T -e RUST_LOG=warn garage /garage layout show 2>/dev/null |
    sed -n 's/^Current cluster layout version: //p'
}

# Waits up to 30 seconds for the layout version to satisfy a test, e.g. `-ge 0`.
await_layout() {
  local version
  for _ in $(seq 30); do
    version=$(layout_version)
    [[ -n $version ]] && test "$version" "$@" && { echo "$version"; return; }
    sleep 1
  done
  echo "Garage's layout version is '${version}' after 30 seconds, expected $*" >&2
  return 1
}

version=$(await_layout -ge 0)
if (( version == 0 )); then
  node=$("${compose[@]}" exec -T -e RUST_LOG=warn garage /garage node id -q | cut -d@ -f1)
  garage layout assign -z local -c 1G "$node"
  garage layout apply --version 1
fi
await_layout -ge 1 >/dev/null
garage key info "$key_id" >/dev/null 2>&1 \
  || until_ready garage key import --yes -n vauban "$key_id" "$key_secret"
garage bucket info "$bucket" >/dev/null 2>&1 || until_ready garage bucket create "$bucket"
until_ready garage bucket allow --read --write --owner "$bucket" --key "$key_id"
