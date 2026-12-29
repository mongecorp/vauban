#!/usr/bin/env bash
# An image runs its own process and nothing else: no shell, no package manager, no other command.
# Usage: run.sh <image>
set -euo pipefail

image=${1:?the image}
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null' EXIT

runs=$(docker inspect --format '{{ index .Config.Entrypoint 0 }}' "$container")
found=$(docker export "$container" | tar -tv | awk '$1 ~ /^[-h]..x/ { print "/" $6 }' |
  grep -vE '^/\.dockerenv$|^/(dev|etc)/|\.so(\.[0-9.]+)?$' | grep -vxF "$runs" || true)
[[ -z "$found" ]] || { printf '%s holds more to run than %s:\n%s\n' "$image" "$runs" "$found" >&2; exit 1; }
echo "ok   $image holds nothing to run but $runs"
