#!/usr/bin/env bash
# Waits until the registry serves what was just pushed; past `tries`, two seconds apart, refuses it.
# Usage: served.sh <artefact> <digest> [tries]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
artefact=$1 digest=$2 tries=${3:-30}

for _ in $(seq "$tries"); do
  found=$(digest_of "$artefact" 2>&1) || true
  [[ "$found" == "$digest" ]] && exit 0
  sleep 2
done
echo "the registry does not serve $artefact as $digest, just pushed; it answers: $found" >&2
exit 1
