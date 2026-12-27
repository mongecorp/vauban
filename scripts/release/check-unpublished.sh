#!/usr/bin/env bash
# Refuses a version an image or the chart already carries in the registry: a release never replaces another.
# Usage: check-unpublished.sh <version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
version=$1

for name in vauban vauban-web charts/vauban; do
  artefact="$registry/$name:$version"
  if answer=$(digest_of "$artefact" 2>&1); then
    echo "$artefact is already published, as $answer: raise the version, or the candidate's number, and tag that" >&2
    exit 1
  fi
  [[ "$answer" == *": not found" ]] ||
    { echo "whether $artefact is already published is unknown; the registry answers: $answer" >&2; exit 1; }
done
