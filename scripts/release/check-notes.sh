#!/usr/bin/env bash
# Refuses a tag whose notes are missing, or leave out what someone acts on.
# Usage: check-notes.sh <version tag>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1

notes="releases/$tag.md"
[[ -s "$notes" ]] || { echo "write $notes before tagging $tag" >&2; exit 1; }
for section in "What it brings" "Before you upgrade" "After you upgrade" "Known limits" "Verify it"; do
  grep -qx "## $section" "$notes" || { echo "$notes has no section '$section'" >&2; exit 1; }
done
