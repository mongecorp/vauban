#!/usr/bin/env bash
# The provider sign-in journey: the login screen's provider button, a real OIDC provider (Dex,
# from deploy/local/compose.yaml), and back to Vauban signed in.

set -euo pipefail

cd "$(dirname "$0")/../.."

COMPOSE=(docker compose -f deploy/local/compose.yaml)
# Where the dev server sends /api (web/proxy.conf.json), and where people reach Vauban.
LISTEN="127.0.0.1:8080"
PUBLIC_URL="http://localhost:4200"

pid=""
trap '[[ -n ${pid} ]] && kill ${pid} 2>/dev/null; "${COMPOSE[@]}" rm --stop --force dex >/dev/null 2>&1 || true' EXIT

echo "→ Dex"
just pulled dex >/dev/null
"${COMPOSE[@]}" up -d --wait dex

echo "→ serving on ${LISTEN}"
cargo build --quiet --bin vauban
VAUBAN_PUBLIC_URL="${PUBLIC_URL}" \
VAUBAN_OIDC_ISSUER="http://127.0.0.1:5556/dex" \
VAUBAN_OIDC_CLIENT_ID="vauban" \
VAUBAN_OIDC_CLIENT_SECRET="local-dex-client-secret" \
VAUBAN_OIDC_NAME_CLAIM="name" \
  ./target/debug/vauban serve --listen "${LISTEN}" &
pid=$!

for _ in $(seq 50); do
  curl -sf -m 2 "http://${LISTEN}/health" >/dev/null && break
  sleep 0.2
done

(cd web && pnpm exec playwright test --config playwright.provider.config.ts)
