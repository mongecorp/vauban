#!/usr/bin/env bash
# The development server forwards to serve every path the chart's edge forwards, and no other.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

forwarded_by_the_chart() {
  sed -n 's/^  pathPrefixes: \[\(.*\)\]$/\1/p' "${ROOT}/deploy/chart/vauban/values.yaml" |
    tr ',' '\n' | tr -d ' ' | grep . | sort
}
forwarded_by_the_development_server() {
  grep -oE '^  "/[^"]*"' "${ROOT}/web/proxy.conf.json" | tr -d ' "' | sort
}

chart=$(forwarded_by_the_chart | paste -sd ' ')
development=$(forwarded_by_the_development_server | paste -sd ' ')
if [[ -z "${chart}" ]]; then
  echo "FAIL the chart's serve.pathPrefixes cannot be read"
  exit 1
fi
if [[ "${chart}" == "${development}" ]]; then
  echo "ok   the development server forwards to serve what the chart's edge forwards: ${chart}"
else
  echo "FAIL the chart forwards ${chart} to serve; the development server forwards ${development}"
  exit 1
fi
