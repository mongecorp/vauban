#!/usr/bin/env bash
# The OCI distribution conformance suite, run for the categories Vauban implements so far.

set -euo pipefail

cd "$(dirname "$0")/../.."

IMAGE="${OCI_CONFORMANCE_IMAGE:-ghcr.io/opencontainers/distribution-spec/conformance:v1.1.1}"
PORT="${VAUBAN_CONFORMANCE_PORT:-18081}"

echo "→ serving on 127.0.0.1:${PORT}"
cargo build --quiet --bin vauban
CACHE_DIRECTORY="$(mktemp -d)"
VAUBAN_OCI_ENABLED=true \
VAUBAN_CACHE_MEMORY_SIZE=$((8 * 1024 * 1024)) \
VAUBAN_CACHE_DISK_SIZE=$((64 * 1024 * 1024)) \
VAUBAN_CACHE_DIRECTORY="${CACHE_DIRECTORY}" \
VAUBAN_REPOSITORIES="conformance/vauban;anonymous-read,conformance/vauban-crossmount;anonymous-read" \
  ./target/debug/vauban serve --listen "127.0.0.1:${PORT}" &
pid=$!
trap 'kill ${pid} 2>/dev/null || true; rm -rf "${CACHE_DIRECTORY}"' EXIT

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
