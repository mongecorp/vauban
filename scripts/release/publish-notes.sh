#!/usr/bin/env bash
# Creates the release's page with its notes, or corrects them where it exists.
# Usage: publish-notes.sh <version tag>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1

asked=(create "$tag" --verify-tag)
! gh release view "$tag" >/dev/null 2>&1 || asked=(edit "$tag")
[[ "$tag" != *-* ]] || prerelease=--prerelease
gh release "${asked[@]}" --title "Vauban ${tag#v}" --notes-file "releases/$tag.md" \
  ${prerelease:+"$prerelease"}
