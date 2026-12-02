#!/usr/bin/env bash
# The OCI distribution conformance suite, run for the categories Vauban implements so far, signed
# in as a principal allowed to push, the way a registry client is: with a Vauban token.

set -euo pipefail

cd "$(dirname "$0")/../.."

IMAGE="${OCI_CONFORMANCE_IMAGE:-ghcr.io/opencontainers/distribution-spec/conformance:v1.1.1}"
PORT="${VAUBAN_CONFORMANCE_PORT:-18081}"
BASE="http://127.0.0.1:${PORT}"
# A principal of this run's own: a database kept between runs keeps every earlier one.
PRINCIPAL="conformance-$(date +%s)"
PASSWORD="$(openssl rand -base64 24)"
SIGNING_KEY="$(openssl rand -base64 32 | tr -d '\n')"

echo "→ serving on 127.0.0.1:${PORT}"
cargo build --quiet --bin vauban
CACHE_DIRECTORY="$(mktemp -d)"
VAUBAN_OCI_ENABLED=true \
VAUBAN_BOOTSTRAP_PRINCIPAL="${PRINCIPAL}" \
VAUBAN_BOOTSTRAP_PASSWORD="${PASSWORD}" \
VAUBAN_TOKEN_SIGNING_KEYS="conformance=${SIGNING_KEY}" \
VAUBAN_CACHE_MEMORY_SIZE=$((8 * 1024 * 1024)) \
VAUBAN_CACHE_DISK_SIZE=$((64 * 1024 * 1024)) \
VAUBAN_CACHE_DIRECTORY="${CACHE_DIRECTORY}" \
VAUBAN_REPOSITORIES="conformance/vauban;anonymous-read;write=${PRINCIPAL},conformance/vauban-crossmount;anonymous-read;write=${PRINCIPAL}" \
  ./target/debug/vauban serve --listen "127.0.0.1:${PORT}" &
pid=$!
trap 'kill ${pid} 2>/dev/null || true; rm -rf "${CACHE_DIRECTORY}"' EXIT

for _ in $(seq 50); do
  curl -sf -m 2 "${BASE}/health" >/dev/null && break
  sleep 0.2
done

echo "→ minting a token"
same_origin=(-H "content-type: application/json" -H "sec-fetch-site: same-origin")
cookie="$(curl -sf -i "${same_origin[@]}" \
  -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/api/session" \
  | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
token="$(curl -sf "${same_origin[@]}" -H "cookie: ${cookie}" \
  -d "{\"name\":\"suite\",\"expiresInDays\":1}" "${BASE}/api/tokens" \
  | jq -r .secret)"

echo "→ ${IMAGE}"
docker run --rm --network host \
  -e OCI_ROOT_URL="${BASE}" \
  -e OCI_NAMESPACE="conformance/vauban" \
  -e OCI_CROSSMOUNT_NAMESPACE="conformance/vauban-crossmount" \
  -e OCI_USERNAME="${PRINCIPAL}" \
  -e OCI_PASSWORD="${token}" \
  -e OCI_TEST_PULL=1 \
  -e OCI_TEST_PUSH=1 \
  -e OCI_TEST_CONTENT_DISCOVERY=1 \
  -e OCI_TEST_CONTENT_MANAGEMENT=1 \
  -e OCI_HIDE_SKIPPED_WORKFLOWS=1 \
  -e OCI_DEBUG=0 \
  "${IMAGE}"

echo "conformance: pass"
