#!/usr/bin/env bash
# Refuses a version the code does not carry; a candidate is of the version it is a candidate for.
# Usage: check-version.sh <version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
released=${1%%-*}

carries() {
  [[ "$2" == "$released" ]] ||
    { echo "$1 says $2, not $released: raise it, or tag the version it says" >&2; exit 1; }
}
chart=deploy/chart/vauban/Chart.yaml
carries "$chart" "$(sed -n 's/^version: //p' "$chart")"
carries "$chart" "$(sed -n 's/^appVersion: "\(.*\)"/\1/p' "$chart")"
carries Cargo.toml "$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= "\(.*\)"/\1/p' Cargo.toml)"
carries web/package.json "$(sed -n 's/^  "version": "\(.*\)",$/\1/p' web/package.json)"
