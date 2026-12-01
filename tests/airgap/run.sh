#!/usr/bin/env bash
# Serves with egress blocked: a network namespace with loopback and nothing else.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_AIRGAP_PORT:-18080}"

# Built outside the namespace, where cargo can still reach a registry.
echo "→ building the binary"
cargo build --quiet --bin vauban

if ! unshare -rn true 2>/dev/null; then
  echo "FAIL: unprivileged network namespaces are unavailable, so egress cannot be blocked" >&2
  exit 1
fi

echo "→ serving in a namespace with loopback only"
unshare -rn bash -euo pipefail -c '
  PORT="'"$PORT"'"
  ip link set lo up

  if curl -s -m 3 -o /dev/null https://crates.io; then
    echo "FAIL: egress is not blocked — the namespace did not isolate" >&2
    exit 1
  fi
  echo "  egress: blocked"

  # Loopback only, so no database: serve runs without the parts that need one.
  env -u DATABASE_URL ./target/debug/vauban serve --listen "127.0.0.1:${PORT}" >/tmp/vauban-airgap.log 2>&1 &
  pid=$!
  trap "kill ${pid} 2>/dev/null || true" EXIT

  for _ in $(seq 50); do
    if curl -sf -m 2 "http://127.0.0.1:${PORT}/health" >/tmp/vauban-airgap-health.json; then
      break
    fi
    kill -0 "${pid}" 2>/dev/null || { echo "FAIL: serve exited"; cat /tmp/vauban-airgap.log; exit 1; }
    sleep 0.2
  done

  grep -q "\"status\":\"ok\"" /tmp/vauban-airgap-health.json || {
    echo "FAIL: /health did not answer ok with egress blocked" >&2
    cat /tmp/vauban-airgap.log >&2
    exit 1
  }
  echo "  /health: ok"

  curl -sf -m 5 "http://127.0.0.1:${PORT}/api/reference" >/tmp/vauban-airgap-reference.html || {
    echo "FAIL: /api/reference did not render with egress blocked" >&2
    exit 1
  }
  if grep -q "cdn\." /tmp/vauban-airgap-reference.html; then
    echo "FAIL: /api/reference asks a CDN for its bundle" >&2
    exit 1
  fi
  curl -sf -m 10 -o /dev/null "http://127.0.0.1:${PORT}/api/reference/scalar.js" || {
    echo "FAIL: the reference bundle is not served by the binary" >&2
    exit 1
  }
  echo "  /api/reference: ok"
'

echo "airgap: pass"
