#!/usr/bin/env bash
# Signs a published artefact keyless as this workflow, with its CycloneDX SBOM.
# Usage: sign.sh <artefact> [sbom:<file>, where Syft would not make the SBOM]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
artefact=$1 source=${2:-registry:$1}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
run() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "$work:/work" -w /work \
    -v "${DOCKER_CONFIG:-$HOME/.docker}:/docker:ro" -e DOCKER_CONFIG=/docker \
    -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e COSIGN_PASSWORD \
    ${RELEASE_PLAIN_HTTP:+-e SYFT_REGISTRY_INSECURE_USE_HTTP=true} "$@"
}
oras=$(just pulled oras)
syft=$(just pulled syft)
cosign=$(just pulled cosign)
subject="${artefact%:*}@$(run "$oras" resolve ${RELEASE_PLAIN_HTTP:+--plain-http} "$artefact")"
case "$source" in
  sbom:*) cp "${source#sbom:}" "$work/sbom.json" ;;
  *) run "$syft" scan "$source" -q -o cyclonedx-json=/work/sbom.json ;;
esac
signed=(--yes ${SIGNING_KEY:+--key signing.key --signing-config signing-config.json})
signed+=(${RELEASE_PLAIN_HTTP:+--allow-http-registry})
[[ -z "${SIGNING_KEY:-}" ]] || { cp "$SIGNING_KEY" "$work/signing.key"; cp "$SIGNING_CONFIG" "$work/signing-config.json"; }
run "$cosign" sign "${signed[@]}" "$subject"
run "$cosign" attest "${signed[@]}" --type cyclonedx --predicate sbom.json "$subject"
[[ "$source" == sbom:* ]] || exit 0
attached=$(run "$oras" attach ${RELEASE_PLAIN_HTTP:+--plain-http} --no-tty --format go-template='{{.digest}}' \
  --artifact-type application/vnd.cyclonedx+json "$subject" sbom.json:application/vnd.cyclonedx+json)
"$release/served.sh" "${artefact%:*}@$attached" "$attached"
run "$cosign" sign "${signed[@]}" "${artefact%:*}@$attached"
