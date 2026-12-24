#!/usr/bin/env bash
# podman and Helm, unmodified, against `serve` with `work` beside it: each signs in with a token and
# pushes, then pulls back what it pushed; where components must be known, Helm pushes a chart once its
# SBOM is attached and signed; and where a signature is required, podman is refused an unsigned image
# and Helm an unsigned chart, each printing why and the page to open; and a chart signed with cosign
# where no signature is required is promoted where one is, and Helm pulls it there. Real installs use
# TLS: the plain HTTP both are let use here is the test's alone.

set -euo pipefail

cd "$(dirname "$0")/../.."

PODMAN_IMAGE="$(just image podman)"
ORAS_IMAGE="$(just image oras)"
COSIGN_IMAGE="$(just image cosign-2)"
PORT="${VAUBAN_OCI_CLIENTS_PORT:-18086}"
STAMP="$(date +%s)"
PRINCIPAL="oci-clients-${STAMP}"
IMAGES="clients/images-${STAMP}"
# Helm adds the chart's name to the address it is given: the repository ends in it.
CHARTS="clients/charts-${STAMP}/hello"
GUARDED="clients/guarded-${STAMP}"
GUARDED_CHARTS="clients/guarded-charts-${STAMP}/hello"
STAGED="clients/staged-${STAMP}/hello"
RELEASED="clients/released-${STAMP}/hello"
PODMAN="vauban-oci-clients-${STAMP}"
RULE="oci-clients-signed-${STAMP}"
REGISTRY="localhost:${PORT}"
WORK="$(mktemp -d)"
started=$(date +%s)
source tests/support/serve.sh

fail() { echo "oci-clients: $*" >&2; exit 1; }

# podman in a container that lasts the run, and keeps its sign-in and its images.
podman() { docker exec -i -w /work "${PODMAN}" podman "$@"; }

helm() {
  HELM_CONFIG_HOME="${WORK}/helm" HELM_CACHE_HOME="${WORK}/helm" HELM_DATA_HOME="${WORK}/helm" command helm "$@"
}

# cosign's and oras's own images, signed in to the registry and working among the files they share.
signing() {
  local -A images=([cosign]="${COSIGN_IMAGE}" [oras]="${ORAS_IMAGE}")
  docker run --rm --network host -u "$(id -u):$(id -g)" -v "${WORK}/signing:/signing" -w /signing \
    -e HOME=/signing -e DOCKER_CONFIG=/signing -e COSIGN_PASSWORD= "${images[$1]}" "${@:2}"
}

api() { curl -s -H "cookie: ${session}" -H 'sec-fetch-site: same-origin' "$@"; }

# Puts the policy read from standard input in force.
put_policy() {
  local etag status
  etag="$(api -o /dev/null -D - "${BASE}/api/policy" | tr -d '\r' | sed -n 's/^etag: //Ip')"
  status="$(api -o /dev/null -w '%{http_code}' -X PUT -H "if-match: ${etag}" -H 'content-type: text/plain' \
    --data-binary @- "${BASE}/api/policy")"
  [[ "${status}" == 20[04] ]] || { echo "oci-clients: the policy was not saved: ${status}" >&2; return 1; }
}

restore() {
  # The policy found in force, so the database the next suite meets is as this one met it.
  [[ ! -s "${WORK}/policy.json" ]] || jq -r .text "${WORK}/policy.json" | put_policy || true
  kill "${WORK_PID:-}" 2>/dev/null || true
  stop_vauban
  docker rm -fv "${PODMAN}" >/dev/null 2>&1 || true
  rm -rf "${WORK}"
}
trap restore EXIT

docker run -d --privileged --network host --name "${PODMAN}" -e STORAGE_DRIVER=vfs \
  -e PODMAN_IGNORE_CGROUPSV1_WARNING=1 -v "${WORK}:/work:ro" \
  "${PODMAN_IMAGE}" sleep infinity >/dev/null
podman --version
echo "helm $(helm version --short)"

echo "→ serving on ${REGISTRY}, with work beside it"
export VAUBAN_PUBLIC_URL="http://${REGISTRY}"
serve_vauban "${PORT}" "$(printf '%s,%s,%s,%s,%s,%s' \
  "${IMAGES};read=${PRINCIPAL};write=${PRINCIPAL}" \
  "${CHARTS};read=${PRINCIPAL};write=${PRINCIPAL}" \
  "${GUARDED_CHARTS};read=${PRINCIPAL};write=${PRINCIPAL};set-policy=${PRINCIPAL};enforce" \
  "${GUARDED};read=${PRINCIPAL};write=${PRINCIPAL};enforce" \
  "${STAGED};read=${PRINCIPAL};write=${PRINCIPAL};promote=${PRINCIPAL}" \
  "${RELEASED};read=${PRINCIPAL};promote=${PRINCIPAL};set-policy=${PRINCIPAL};enforce")"
./target/debug/vauban work --listen 127.0.0.1:0 > "${WORK}/work.log" 2>&1 &
WORK_PID=$!
TOKEN="$(mint_token)"

echo "→ podman pushes an image and pulls it back"
podman login --tls-verify=false --username "${PRINCIPAL}" --password-stdin "${REGISTRY}" <<< "${TOKEN}" >/dev/null
image="${REGISTRY}/${IMAGES}:v1"
echo "${STAMP}" > "${WORK}/hello"
printf 'FROM scratch\nCOPY hello /hello\n' > "${WORK}/Containerfile"
podman build --quiet --tag "${image}" /work >/dev/null
built="$(podman image inspect --format '{{.Id}}' "${image}")"
podman push --quiet --tls-verify=false "${image}"
podman image rm --force "${image}" >/dev/null
podman pull --quiet --tls-verify=false "${image}" >/dev/null
[[ "$(podman image inspect --format '{{.Id}}' "${image}")" == "${built}" ]] ||
  fail "podman pulled another image than the one it pushed"

echo "→ Helm pushes a chart and pulls it back"
helm registry login --plain-http --username "${PRINCIPAL}" --password-stdin "${REGISTRY}" <<< "${TOKEN}" 2>/dev/null
mkdir -p "${WORK}/chart/templates" "${WORK}/pulled"
printf 'apiVersion: v2\nname: hello\nversion: 1.0.0\n' > "${WORK}/chart/Chart.yaml"
helm package --destination "${WORK}" "${WORK}/chart" >/dev/null
helm push --plain-http "${WORK}/hello-1.0.0.tgz" "oci://${REGISTRY}/${CHARTS%/*}" 2>/dev/null
helm pull --plain-http --version 1.0.0 --destination "${WORK}/pulled" "oci://${REGISTRY}/${CHARTS}" 2>/dev/null
cmp "${WORK}/hello-1.0.0.tgz" "${WORK}/pulled/hello-1.0.0.tgz" ||
  fail "Helm pulled another chart than the one it pushed"

echo "→ where components must be known, Helm pushes a chart once its SBOM is attached and signed"
session="$(curl -sf -i -H 'content-type: application/json' -H 'sec-fetch-site: same-origin' \
  -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/api/session" |
  sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
api "${BASE}/api/policy" > "${WORK}/policy.json"
printf '[[rules]]\nid = "%s-components"\nrule = { kind = "components_known" }\n' "${RULE}" | put_policy
mkdir "${WORK}/signing"
chmod 0777 "${WORK}/signing"
jq -n --arg registry "${REGISTRY}" --arg auth "$(printf '%s:%s' "${PRINCIPAL}" "${TOKEN}" | base64 -w0)" \
  '{auths: {($registry): {auth: $auth}}}' > "${WORK}/signing/config.json"
chmod 0644 "${WORK}/signing/config.json"
signing cosign generate-key-pair 2>/dev/null
trust="${BASE}/api/repository-trust/${GUARDED_CHARTS}"
version="$(api "${trust}" | jq .version)"
jq -n --rawfile key "${WORK}/signing/cosign.pub" '{signers: [], keys: [$key]}' |
  api -f -X PUT -H "if-match: \"${version}\"" -H 'content-type: application/json' -d @- "${trust}" >/dev/null
guarded_push() { helm push --plain-http "${WORK}/hello-1.0.0.tgz" "oci://${REGISTRY}/${GUARDED_CHARTS%/*}" 2>&1; }
! guarded_push > "${WORK}/chart-refused" || fail "Helm pushed a chart whose components are not known"
grep -qF "rule \`${RULE}-components\`" "${WORK}/chart-refused" ||
  { cat "${WORK}/chart-refused" >&2; fail "Helm did not print the rule that refused the chart"; }
chart="${REGISTRY}/${GUARDED_CHARTS}@$(grep -om1 'sha256:[0-9a-f]\{64\}' "${WORK}/chart-refused" | head -n 1)"
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"zlib1g","purl":"pkg:deb/debian/zlib1g@1.3?distro=debian-12"}]}' \
  > "${WORK}/signing/sbom.json"
sbom="$(signing oras attach --plain-http --registry-config config.json --no-tty --format go-template='{{.digest}}' \
  --artifact-type application/vnd.cyclonedx+json "${chart}" sbom.json:application/vnd.cyclonedx+json)"
signing cosign sign --key cosign.key --tlog-upload=false --allow-http-registry --yes "${chart%@*}@${sbom}" 2>/dev/null
# Until `work` has read the signature, the chart is still refused.
for _ in $(seq 60); do
  ! guarded_push > "${WORK}/chart-pushed" || break
  sleep 1
done
helm pull --plain-http --version 1.0.0 --destination "${WORK}/pulled" "oci://${REGISTRY}/${GUARDED_CHARTS}" 2>/dev/null ||
  { cat "${WORK}/chart-pushed" >&2; tail -n 20 "${WORK}/work.log" >&2; fail "Helm could not push the chart once its SBOM was signed"; }

echo "→ where a signature is required, podman is refused an unsigned image, told why and where to look"
printf '[[rules]]\nid = "%s"\nauthor = "%s"\nmodified_at = "2026-12-24T00:00:00Z"\nrule = { kind = "signature_required" }\n' \
  "${RULE}" "${PRINCIPAL}" | put_policy
unsigned="${REGISTRY}/${GUARDED}:v1"
podman tag "${image}" "${unsigned}"
podman push --quiet --tls-verify=false "${unsigned}"
podman image rm --force "${unsigned}" >/dev/null
# Until `work` has read it, a pull is told to try again.
for _ in $(seq 60); do
  ! podman pull --quiet --tls-verify=false "${unsigned}" > "${WORK}/refused" 2>&1 ||
    fail "podman pulled an unsigned image where a signature is required"
  ! grep -q "refused by policy" "${WORK}/refused" || break
  sleep 1
done
for told in "rule \`${RULE}\`" "It is unsigned" "${VAUBAN_PUBLIC_URL}/supply/denials/dn_"; do
  grep -qF "${told}" "${WORK}/refused" ||
    { cat "${WORK}/refused" >&2; tail -n 20 "${WORK}/work.log" >&2; fail "podman did not print: ${told}"; }
done
tail -n 1 "${WORK}/refused"

echo "→ there, Helm is refused an unsigned chart too, told why and where to look"
mkdir -p "${WORK}/refused-chart"
for _ in $(seq 60); do
  ! helm pull --plain-http --version 1.0.0 --destination "${WORK}/refused-chart" \
    "oci://${REGISTRY}/${GUARDED_CHARTS}" > "${WORK}/refused" 2>&1 ||
    fail "Helm pulled an unsigned chart where a signature is required"
  ! grep -q "refused by policy" "${WORK}/refused" || break
  sleep 1
done
for told in "rule \`${RULE}\`" "It is unsigned" "${VAUBAN_PUBLIC_URL}/supply/denials/dn_"; do
  grep -qF "${told}" "${WORK}/refused" ||
    { cat "${WORK}/refused" >&2; tail -n 20 "${WORK}/work.log" >&2; fail "Helm did not print: ${told}"; }
done
tail -n 1 "${WORK}/refused"

echo "→ Helm pushes a chart where no signature is required, cosign signs it there, and Helm pulls it where it is promoted"
helm push --plain-http "${WORK}/hello-1.0.0.tgz" "oci://${REGISTRY}/${STAGED%/*}" 2>/dev/null
bearer="$(curl -s -u "${PRINCIPAL}:${TOKEN}" "${BASE}/v2/token" | jq -r .token)"
staged="$(curl -s -o /dev/null -D - -H "authorization: Bearer ${bearer}" \
  -H 'accept: application/vnd.oci.image.manifest.v1+json' "${BASE}/v2/${STAGED}/manifests/1.0.0" |
  tr -d '\r' | sed -n 's/^docker-content-digest: //Ip')"
signing cosign sign --key cosign.key --tlog-upload=false --allow-http-registry --yes "${REGISTRY}/${STAGED}@${staged}" \
  > "${WORK}/sign.out" 2>&1 || { cat "${WORK}/sign.out" >&2; fail "cosign did not sign the chart"; }
trust="${BASE}/api/repository-trust/${RELEASED}"
version="$(api "${trust}" | jq .version)"
jq -n --rawfile key "${WORK}/signing/cosign.pub" '{signers: [], keys: [$key]}' |
  api -f -X PUT -H "if-match: \"${version}\"" -H 'content-type: application/json' -d @- "${trust}" >/dev/null ||
  fail "the chart's key was not declared trusted where it is promoted"
promotion="{\"source\":\"${STAGED}\",\"target\":\"${RELEASED}\",\"digest\":\"${staged}\",\"tag\":\"1.0.0\"}"
for _ in $(seq 60); do
  status="$(api -o "${WORK}/promoted" -w '%{http_code}' -H 'content-type: application/json' -d "${promotion}" \
    "${BASE}/api/promotions")"
  [[ "${status}" == 201 ]] && break
  sleep 1
done
[[ "${status}" == 201 ]] || { cat "${WORK}/promoted" >&2; fail "the signed chart was not promoted: ${status}"; }
mkdir -p "${WORK}/released"
helm pull --plain-http --version 1.0.0 --destination "${WORK}/released" "oci://${REGISTRY}/${RELEASED}" 2>/dev/null ||
  fail "Helm did not pull the signed chart where it was promoted"
cmp "${WORK}/hello-1.0.0.tgz" "${WORK}/released/hello-1.0.0.tgz" ||
  fail "Helm pulled another chart than the one promoted"

echo "oci-clients: pass in $(( $(date +%s) - started )) s"
