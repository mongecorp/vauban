#!/usr/bin/env bash
# A version tag's release, under its version, then the tags that follow it and its page with its notes
# and its chart, signed.
# Usage: release.sh <version tag>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "not a version tag: $tag" >&2; exit 1; }
version=${tag#v}
"$release/check-version.sh" "$version"
"$release/check-notes.sh" "$tag"
"$release/check-unpublished.sh" "$version"
"$release/promote.sh" "$version" "$version"
chart="dist/vauban-$version.tgz"
"$release/sign-file.sh" "$chart"
"$release/move-tags.sh" "$version"
"$release/publish-notes.sh" "$tag" "$chart" "$chart.sigstore.json" "$chart.intoto.jsonl"
