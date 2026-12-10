#!/usr/bin/env bash
# The SPA's journeys against a real serve: the dev server sends /api to it, and the journeys sign
# in as the bootstrap principal it creates.

set -euo pipefail

cd "$(dirname "$0")/../.."

# Where the dev server sends /api (web/proxy.conf.json), and where people reach Vauban.
LISTEN="127.0.0.1:8080"
export VAUBAN_PUBLIC_URL="http://localhost:4200"
export VAUBAN_BOOTSTRAP_PRINCIPAL="operator"
export VAUBAN_BOOTSTRAP_PASSWORD="journeys-walk-the-supply-frame"
# Seals the journeys' TOTP secrets: a local test key, 32 zero bytes.
export VAUBAN_TOTP_KEYS="journeys=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# The registry, over the durable store `just up` starts.
export VAUBAN_OCI_ENABLED=true
export VAUBAN_TOKEN_SIGNING_KEYS="journeys=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# The repositories journeys walk, applied as a deployment applies them, once serve has created the
# principal they grant to: a journey that needs another adds it here.
DECLARATION="journeys/waivers;read=operator;waive=operator"

# Every journey reaches serve from 127.0.0.1, so one run's deliberate refusals throttle the next.
psql "${DATABASE_URL}" -qc "DELETE FROM sign_in_throttle"

pid=""
trap '[[ -n ${pid} ]] && kill ${pid} 2>/dev/null || true' EXIT

echo "→ serving on ${LISTEN}"
cargo build --quiet --bin vauban
./target/debug/vauban serve --listen "${LISTEN}" &
pid=$!

for _ in $(seq 50); do
  curl -sf -m 2 "http://${LISTEN}/health" >/dev/null && break
  sleep 0.2
done

VAUBAN_REPOSITORIES="${DECLARATION}" ./target/debug/vauban maintain --apply-declaration

(cd web && pnpm e2e "$@")
