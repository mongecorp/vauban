#!/usr/bin/env bash
# Signs a file a release's page offers as this workflow, and attests its SLSA provenance, each beside it.
# Usage: sign-file.sh <file>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
file=$1 name=$(basename "$1")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$file" "$work/$name"
"$release/provenance.sh" > "$work/provenance.json"
cosign=$(just pulled cosign)
signed=(--yes ${SIGNING_KEY:+--key signing.key --signing-config signing-config.json})
[[ -z "${SIGNING_KEY:-}" ]] || { cp "$SIGNING_KEY" "$work/signing.key"; cp "$SIGNING_CONFIG" "$work/signing-config.json"; }
run() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "$work:/work" -w /work \
    -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e COSIGN_PASSWORD "$cosign" "$@"
}
run sign-blob "${signed[@]}" --bundle "$name.sigstore.json" "$name"
run attest-blob "${signed[@]}" --type slsaprovenance1 --predicate provenance.json --bundle "$name.intoto.jsonl" "$name"
cp "$work/$name.sigstore.json" "$work/$name.intoto.jsonl" "$(dirname "$file")"
