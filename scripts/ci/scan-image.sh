#!/usr/bin/env bash
# Scans an image Vauban publishes for known vulnerabilities, its operating system's packages included.
# Usage: scan-image.sh <vauban|vauban-web> <main|release> <report, as SARIF>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../release/common.sh"
name=$1 line=$2 report=$3
image="$registry/$name"

case "$line" in
  main) mapfile -t tags < <(git rev-list --max-count=100 HEAD | cut -c1-12 | sed 's/^/sha-/') ;;
  release) mapfile -t tags < <(git tag --list 'v[0-9]*' | sed 's/^v//; s/-/~/' | sort -rV | tr '~' '-' | head -1) ;;
  *) echo "neither main nor release: $line" >&2; exit 1 ;;
esac

digest=""
for tag in "${tags[@]}"; do
  digest=$(digest_of "$image:$tag" 2>/dev/null) && break
done
[[ -n "$digest" ]] || { echo "no image of $line is published as $image" >&2; exit 1; }
echo "→ $name of $line: $tag, $digest"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker pull --quiet "$image@$digest"
docker save --output "$work/$name.tar" "$image@$digest"
scanner=$(just pulled osv-scanner)
status=0
docker run --rm --volume "$work:/scanned" --workdir /scanned "$scanner" \
  scan image --archive "$name.tar" --format sarif --output-file found.sarif || status=$?
# The scanner exits 1 on a vulnerability found, and above when it could not scan.
((status <= 1)) || { echo "$image@$digest could not be scanned" >&2; exit 1; }
cp "$work/found.sarif" "$report"
echo "→ vulnerabilities: $(jq '[.runs[].results[]?] | length' "$report") found"
docker run --rm --volume "$work:/scanned" --workdir /scanned "$scanner" \
  scan image --archive "$name.tar" --format table 2>/dev/null | grep -E '^Total|can be fixed' || true
