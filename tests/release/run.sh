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
  if VERIFY_KEY="${WORK}/${key}.pub" just release-verify "${artefact}" > "${WORK}/refused.out" 2>&1; then
    echo "release-verify accepted ${artefact}" >&2; exit 1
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
SIGNING_KEY="${WORK}/release.key" just sign "${signed}" > "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
SIGNING_KEY="${WORK}/release.key" just attest-provenance "${signed}" >> "${WORK}/signing.out" 2>&1 \
  || { cat "${WORK}/signing.out" >&2; exit 1; }
VERIFY_KEY="${WORK}/release.pub" just release-verify "${signed}" > "${WORK}/signed.out" 2>&1 \
  || { cat "${WORK}/signed.out" >&2; echo "release-verify refused what sign published" >&2; exit 1; }

echo "→ an artefact signed by anyone else is refused"
refused "accepted signatures do not match threshold" stranger "${signed}"

echo "→ publishing and verifying use nothing deprecated"
if grep -i "deprecated" "${WORK}/signing.out" "${WORK}/signed.out" >&2; then exit 1; fi

echo "✓ release artefacts verify offline, and only those sign published"
