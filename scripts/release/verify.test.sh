#!/usr/bin/env bash
# Offline verification as an operator meets it: what `sign` and `attest-provenance` publish verifies with egress
# blocked, and nothing else does. A throwaway key stands in for the workflow identity CI signs with.
set -euo pipefail

CRANE_IMAGE="$(just pulled crane)"
COSIGN_IMAGE="$(just pulled cosign)"
REGISTRY_IMAGE="$(just pulled distribution)"

WORK="$(mktemp -d)"
REGISTRY_CONTAINER="vauban-release-test-$$"
cleanup() {
  docker rm -f "${REGISTRY_CONTAINER}" >/dev/null 2>&1 || true
  rm -rf "${WORK}"
}
trap cleanup EXIT

crane() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "${WORK}:/work" -w /work "${CRANE_IMAGE}" "$@"
}

docker run -d --name "${REGISTRY_CONTAINER}" -p 127.0.0.1::5000 "${REGISTRY_IMAGE}" >/dev/null
PORT="$(docker port "${REGISTRY_CONTAINER}" 5000/tcp | head -1 | sed 's/.*://')"
until crane catalog --insecure "127.0.0.1:${PORT}" >/dev/null 2>&1; do sleep 0.2; done

publish() {
  mkdir -p "${WORK}/$1" && echo "$1" > "${WORK}/$1/name" && tar cf "${WORK}/$1.tar" -C "${WORK}/$1" name
  crane append -f "/work/$1.tar" -t "127.0.0.1:${PORT}/$1:v1" >/dev/null 2>&1 \
    && echo "127.0.0.1:${PORT}/$1:v1"
}

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work -v "${WORK}:/work" -w /work -e COSIGN_PASSWORD= "${COSIGN_IMAGE}" \
  generate-key-pair --output-key-prefix=release >/dev/null 2>&1
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work -v "${WORK}:/work" -w /work -e COSIGN_PASSWORD= "${COSIGN_IMAGE}" \
  generate-key-pair --output-key-prefix=stranger >/dev/null 2>&1

docker run --rm -u "$(id -u):$(id -g)" -v "${WORK}:/work" -w /work "${COSIGN_IMAGE}" \
  signing-config create --out signing-config.json

export RELEASE_PLAIN_HTTP=true COSIGN_PASSWORD='' SIGNING_CONFIG="${WORK}/signing-config.json"
export GITHUB_SERVER_URL=https://github.com GITHUB_REPOSITORY=mongecorp/vauban \
  GITHUB_SHA=0000000000000000000000000000000000000000 GITHUB_REF=refs/heads/main \
  GITHUB_WORKFLOW_REF=mongecorp/vauban/.github/workflows/ci.yml@refs/heads/main \
  GITHUB_EVENT_NAME=push GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1

refused() {
  local reason="$1" key="$2" artefact="$3"
  if VERIFY_KEY="${WORK}/${key}.pub" ./scripts/release/verify.sh "${artefact}" > "${WORK}/refused.out" 2>&1; then
    echo "verify.sh accepted ${artefact}" >&2; exit 1
  fi
  grep -q "${reason}" "${WORK}/refused.out" \
    || { cat "${WORK}/refused.out" >&2; echo "refused, but not for: ${reason}" >&2; exit 1; }
}

echo "→ an unsigned artefact is refused"
refused "no signatures found" release "$(publish unsigned)"

cosign() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "${WORK}:/work" -w /work -e COSIGN_PASSWORD= "${COSIGN_IMAGE}" \
    "$@" --yes --key release.key --signing-config signing-config.json --allow-http-registry
}
echo '{}' > "${WORK}/predicate.json"
signed_with_only() {
  local artefact
  artefact="$(publish "$1")"
  local subject
  subject="${artefact%:*}@$(crane digest "${artefact}")"
  cosign sign "${subject}" >/dev/null 2>&1
  cosign attest --type "$2" --predicate predicate.json "${subject}" >/dev/null 2>&1
  echo "${artefact}"
}

echo "→ a signed artefact without its SBOM is refused"
refused "none of the attestations matched the predicate type: cyclonedx" release \
  "$(signed_with_only without-sbom slsaprovenance1)"

echo "→ a signed artefact without its provenance is refused"
refused "none of the attestations matched the predicate type: slsaprovenance1" release \
  "$(signed_with_only without-provenance cyclonedx)"

echo "→ a signed artefact verifies offline, its SBOM and provenance with it"
signed="$(publish signed)"
SIGNING_KEY="${WORK}/release.key" ./scripts/release/sign.sh "${signed}" > "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
SIGNING_KEY="${WORK}/release.key" ./scripts/release/attest-provenance.sh "${signed}" >> "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
VERIFY_KEY="${WORK}/release.pub" ./scripts/release/verify.sh "${signed}" > "${WORK}/signed.out" 2>&1 \
  || { cat "${WORK}/signed.out" >&2; echo "verify.sh refused what sign published" >&2; exit 1; }

echo "→ an artefact signed by anyone else is refused"
refused "accepted signatures do not match threshold" stranger "${signed}"

echo "→ a chart without a signed SBOM attached is refused"
chart="$(publish charts/vauban)"
SIGNING_KEY="${WORK}/release.key" ./scripts/release/sign.sh "${chart}" >> "${WORK}/signing.out" 2>&1
SIGNING_KEY="${WORK}/release.key" ./scripts/release/attest-provenance.sh "${chart}" >> "${WORK}/signing.out" 2>&1
refused "comes without an SBOM attached" release "${chart}"

echo "→ a chart whose attached SBOM is unsigned is refused"
oras() {
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "${WORK}:/work" -w /work \
    "$(just pulled oras)" "$@"
}
echo '{}' > "${WORK}/unsigned.cdx.json"
oras attach --plain-http --artifact-type application/vnd.cyclonedx+json "${chart}" \
  unsigned.cdx.json:application/vnd.cyclonedx+json >/dev/null
refused "no signatures found" release "${chart}"

echo "→ a chart comes with a signed SBOM naming the images it installs, by digest"
chart="$(publish charts/named)"
images="$(for name in vauban vauban-web; do echo "${name}@$(crane digest "$(publish "${name}")")"; done)"
VAUBAN_REGISTRY="127.0.0.1:${PORT}" ./scripts/release/chart-sbom.sh v1 1.0.0 > "${WORK}/chart.cdx.json"
SIGNING_KEY="${WORK}/release.key" ./scripts/release/sign.sh "${chart}" "sbom:${WORK}/chart.cdx.json" >> "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
SIGNING_KEY="${WORK}/release.key" ./scripts/release/attest-provenance.sh "${chart}" >> "${WORK}/signing.out" 2>&1
VERIFY_KEY="${WORK}/release.pub" ./scripts/release/verify.sh "${chart}" > "${WORK}/chart.out" 2>&1 \
  || { cat "${WORK}/chart.out" >&2; echo "verify.sh refused the chart" >&2; exit 1; }
attached="$(oras discover --plain-http --format json --artifact-type application/vnd.cyclonedx+json "${chart}" |
  jq -r '.referrers[0].digest')"
layer="$(oras manifest fetch --plain-http "${chart%:*}@${attached}" | jq -r '.layers[0].digest')"
named="$(oras blob fetch --plain-http --output - "${chart%:*}@${layer}" | jq -r '.components[] | "\(.name)@\(.version)"')"
[[ "${named//"127.0.0.1:${PORT}/"/}" == "${images}" ]] ||
  { echo "the chart's SBOM names ${named}, and not ${images}" >&2; exit 1; }

echo "→ a file a release's page offers verifies offline, its provenance with it, and once changed is refused"
file="${WORK}/vauban-1.0.0.tgz"
echo "a chart" > "${file}"
SIGNING_KEY="${WORK}/release.key" ./scripts/release/sign-file.sh "${file}" >> "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
verifies() {
  docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work -v "${WORK}:/work" -w /work \
    -v "${PWD}/scripts/release/trusted_root.json:/trusted_root.json:ro" "${COSIGN_IMAGE}" "$@" \
    --trusted-root /trusted_root.json --key release.pub --rekor-threshold=0 vauban-1.0.0.tgz >> "${WORK}/file.out" 2>&1
}
signature=(verify-blob --bundle vauban-1.0.0.tgz.sigstore.json)
provenance=(verify-blob-attestation --type slsaprovenance1 --bundle vauban-1.0.0.tgz.intoto.jsonl)
verifies "${signature[@]}" && verifies "${provenance[@]}" ||
  { cat "${WORK}/file.out" >&2; echo "cosign refused the file" >&2; exit 1; }
echo "another chart" > "${file}"
if verifies "${signature[@]}" || verifies "${provenance[@]}"; then echo "cosign accepted a changed file" >&2; exit 1; fi

echo "→ publishing and verifying use nothing deprecated"
if grep -i "deprecated" "${WORK}/signing.out" "${WORK}/signed.out" "${WORK}/chart.out" "${WORK}/file.out" >&2; then exit 1; fi

echo "✓ release artefacts verify offline, and only those sign published"
