#!/usr/bin/env bash
# Creates the release's page with its notes and files, or corrects the notes where it exists.
# Usage: publish-notes.sh <version tag> <file>...
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1 files=("${@:2}")

asked=(create "$tag" --verify-tag)
! gh release view "$tag" >/dev/null 2>&1 || { asked=(edit "$tag"); files=(); }
[[ "$tag" != *-* ]] || prerelease=--prerelease
gh release "${asked[@]}" --title "Vauban ${tag#v}" --notes-file "releases/$tag.md" \
  ${prerelease:+"$prerelease"} "${files[@]}"
