#!/usr/bin/env bash
# An artefact Vauban publishes verifies with egress blocked — its signature, its
# CycloneDX SBOM and its SLSA provenance — against the workflow that publishes it. A chart
# also has its SBOM attached as a referrer, signed.
set -euo pipefail

ARTEFACT="${1:?the artefact to verify}"
TRUSTED_ROOT=scripts/release/trusted_root.json
IDENTITY='^https://github\.com/mongecorp/vauban/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9].*)$'
ISSUER=https://token.actions.githubusercontent.com
ORAS_IMAGE="$(just pulled oras)"
COSIGN_IMAGE="$(just pulled cosign)"
REGISTRY_IMAGE="$(just pulled distribution)"

WORK="$(mktemp -d)"
OFFLINE="vauban-offline-$$"
cleanup() {
  docker rm -f "${OFFLINE}" >/dev/null 2>&1 || true
  docker network rm "${OFFLINE}" >/dev/null 2>&1 || true
  rm -rf "${WORK}"
}
trap cleanup EXIT

in_work() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work -v "${WORK}:/work" -w /work \
    -v "${DOCKER_CONFIG:-${HOME}/.docker}:/docker:ro" -e DOCKER_CONFIG=/docker "$@"
}

echo "→ copying ${ARTEFACT} and its referrers"
digest="$(in_work --network host "${ORAS_IMAGE}" resolve ${RELEASE_PLAIN_HTTP:+--plain-http} "${ARTEFACT}")"
in_work --network host "${ORAS_IMAGE}" copy --include-referrers ${RELEASE_PLAIN_HTTP:+--from-plain-http} \
  "${ARTEFACT%:*}@${digest}" --to-oci-layout "layout@${digest}" >/dev/null

docker network create --internal "${OFFLINE}" >/dev/null
docker run -d --name "${OFFLINE}" --network "${OFFLINE}" "${REGISTRY_IMAGE}" >/dev/null
until docker exec "${OFFLINE}" wget -q -O /dev/null http://localhost:5000/v2/ 2>/dev/null; do sleep 0.2; done
if docker exec "${OFFLINE}" ip route | grep -q '^default'; then
  echo "the verification network has a route out" >&2; exit 1
fi

offline() {
  in_work --network "container:${OFFLINE}" -v "${PWD}/${TRUSTED_ROOT}:/trusted_root.json:ro" "$@"
}
copy="localhost:5000/artefact@${digest}"
offline "${ORAS_IMAGE}" copy --include-referrers --from-oci-layout "layout@${digest}" --to-plain-http "${copy}" >/dev/null

if [[ -n "${VERIFY_KEY:-}" ]]; then
  cp "${VERIFY_KEY}" "${WORK}/verify.pub"
  signer=(--key verify.pub --rekor-threshold=0)
else
  signer=(--certificate-identity-regexp "${IDENTITY}" --certificate-oidc-issuer "${ISSUER}")
fi
verified=(--trusted-root /trusted_root.json "${signer[@]}")

echo "→ verifying ${digest} with egress blocked"
offline "${COSIGN_IMAGE}" verify "${verified[@]}" "${copy}" >/dev/null
for predicate in cyclonedx slsaprovenance1; do
  offline "${COSIGN_IMAGE}" verify-attestation "${verified[@]}" --type "${predicate}" "${copy}" >/dev/null
done
if [[ "${ARTEFACT}" == */charts/* ]]; then
  attached="$(offline "${ORAS_IMAGE}" discover --plain-http --format json \
    --artifact-type application/vnd.cyclonedx+json "${copy}" | jq -r '.referrers[]?.digest')"
  [[ -n "${attached}" ]] || { echo "${ARTEFACT} comes without an SBOM attached" >&2; exit 1; }
  for sbom in ${attached}; do
    offline "${COSIGN_IMAGE}" verify "${verified[@]}" "${copy%@*}@${sbom}" >/dev/null
  done
fi
echo "✓ ${ARTEFACT%:*}@${digest}: signature, SBOM and provenance verified offline"
