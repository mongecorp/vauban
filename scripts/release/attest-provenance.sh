#!/usr/bin/env bash
# Attests the SLSA provenance of this run for a published artefact, signed as this workflow.
# Usage: attest-provenance.sh <artefact>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
artefact=$1

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
run() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "$work:/work" -w /work \
    -v "${DOCKER_CONFIG:-$HOME/.docker}:/docker:ro" -e DOCKER_CONFIG=/docker \
    -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e COSIGN_PASSWORD "$@"
}
oras=$(just pulled oras)
cosign=$(just pulled cosign)
subject="${artefact%:*}@$(run "$oras" resolve ${RELEASE_PLAIN_HTTP:+--plain-http} "$artefact")"
"$release/provenance.sh" > "$work/provenance.json"
signed=(--yes ${SIGNING_KEY:+--key signing.key --signing-config signing-config.json})
signed+=(${RELEASE_PLAIN_HTTP:+--allow-http-registry})
[[ -z "${SIGNING_KEY:-}" ]] || { cp "$SIGNING_KEY" "$work/signing.key"; cp "$SIGNING_CONFIG" "$work/signing-config.json"; }
run "$cosign" attest "${signed[@]}" --type slsaprovenance1 --predicate provenance.json "$subject"
