#!/usr/bin/env bash
# Pushes a packaged chart, again when the registry does not find what it has just taken, and waits for it.
# Usage: push-chart.sh <packaged chart> <reference>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
package=$1 chart=$2

for _ in $(seq 5); do
  if said=$(helm push "$package" "oci://$(dirname "$chart")" 2>&1); then
    exec "$release/served.sh" "$chart" "$(sed -n 's/^Digest: //p' <<<"$said")"
  fi
  echo "$said" >&2
  grep -qE 'sha256:[0-9a-f]{64}: not found' <<<"$said" || exit 1
  sleep 5
done
echo "the registry never found $chart, pushed five times" >&2
exit 1
