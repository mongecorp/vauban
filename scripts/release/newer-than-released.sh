#!/usr/bin/env bash
# Refuses a commit after a release whose chart would sort below it, or whose contract is compared with an older one.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

line() { sed -E 's/^v?([0-9]+\.[0-9]+\.[0-9]+).*/\1/'; }
tag=$(git tag --list 'v[0-9]*' --merged HEAD --no-contains HEAD | sed 's/-/~/' | sort -V | tail -1 | tr '~' '-')
[[ -n "$tag" ]] || exit 0
released=$(line <<<"$tag")
chart=$(sed -n 's/^version: //p' deploy/chart/vauban/Chart.yaml | line)
if [[ "$chart" == "$released" || "$(printf '%s\n' "$chart" "$released" | sort -V | tail -1)" != "$chart" ]]; then
  echo "main's charts, $chart-main.N, would sort below $tag: raise the version in deploy/chart/vauban/Chart.yaml" >&2
  exit 1
fi
git show "$tag:contract/openapi.json" | cmp -s - contract/openapi.base.json || {
  echo "$tag is released: copy its contract/openapi.json to contract/openapi.base.json" >&2; exit 1; }
