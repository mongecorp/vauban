#!/usr/bin/env bash
# The OCI distribution conformance suite, run for the categories Vauban implements so far, signed
# in as a principal allowed to push, the way a registry client is: with a Vauban token.

set -euo pipefail

cd "$(dirname "$0")/../.."

IMAGE="${OCI_CONFORMANCE_IMAGE:-ghcr.io/opencontainers/distribution-spec/conformance:v1.1.1}"
PORT="${VAUBAN_CONFORMANCE_PORT:-18081}"
PRINCIPAL="conformance-$(date +%s)"
source tests/support/serve.sh

echo "→ serving on 127.0.0.1:${PORT}"
trap stop_vauban EXIT
serve_vauban "${PORT}" \
  "conformance/vauban;anonymous-read;write=${PRINCIPAL},conformance/vauban-crossmount;anonymous-read;write=${PRINCIPAL}"

echo "→ minting a token"
token="$(mint_token)"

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
