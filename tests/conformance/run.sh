#!/usr/bin/env bash
# The OCI distribution conformance suite. Turns itself on when /v2/ reaches the contract.

set -euo pipefail

cd "$(dirname "$0")/../.."

CONTRACT="contract/openapi.json"
IMAGE="${OCI_CONFORMANCE_IMAGE:-ghcr.io/opencontainers/distribution-spec/conformance:v1.1.1}"
PORT="${VAUBAN_CONFORMANCE_PORT:-18081}"

if ! grep -q '"/v2/' "${CONTRACT}"; then
  echo "conformance: SKIP — no /v2/ route in ${CONTRACT} yet."
  exit 0
fi

echo "→ serving on 127.0.0.1:${PORT}"
cargo build --quiet --bin vauban
./target/debug/vauban serve --listen "127.0.0.1:${PORT}" &
pid=$!
trap 'kill ${pid} 2>/dev/null || true' EXIT

for _ in $(seq 50); do
  curl -sf -m 2 "http://127.0.0.1:${PORT}/health" >/dev/null && break
  sleep 0.2
done

echo "→ ${IMAGE}"
docker run --rm --network host \
  -e OCI_ROOT_URL="http://127.0.0.1:${PORT}" \
  -e OCI_NAMESPACE="conformance/vauban" \
  -e OCI_CROSSMOUNT_NAMESPACE="conformance/vauban-crossmount" \
  -e OCI_TEST_PULL=1 \
  -e OCI_TEST_PUSH=1 \
  -e OCI_TEST_CONTENT_DISCOVERY=1 \
  -e OCI_TEST_CONTENT_MANAGEMENT=1 \
  -e OCI_HIDE_SKIPPED_WORKFLOWS=1 \
  -e OCI_DEBUG=0 \
  "${IMAGE}"

echo "conformance: pass"
