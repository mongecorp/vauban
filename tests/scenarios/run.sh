#!/usr/bin/env bash
# What a person does in Vauban, as the images serve it: the SPA's web server behind an edge that
# sends /api and /v2 to serve, with work beside it, signed in as the bootstrap principal.
# Usage: run.sh <web-image> <backend-image> [playwright arguments]
set -euo pipefail

web_image=${1:?the vauban-web image}
backend_image=${2:?the vauban image}
shift 2

cd "$(dirname "$0")/../.."

export VAUBAN_URL="http://localhost:8000"
export VAUBAN_PUBLIC_URL="${VAUBAN_URL}"
export VAUBAN_BOOTSTRAP_PRINCIPAL="operator"
export VAUBAN_BOOTSTRAP_PASSWORD="scenarios-walk-what-people-do"
export VAUBAN_OCI_ENABLED=true
# Local test keys, 32 zero bytes each.
export VAUBAN_TOTP_KEYS="scenarios=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
export VAUBAN_TOKEN_SIGNING_KEYS="scenarios=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# The repositories scenarios walk, applied as a deployment applies them.
export VAUBAN_REPOSITORIES="scenarios/get-started;read=operator;write=operator"

SETTINGS=(DATABASE_URL VAUBAN_MIGRATION_DATABASE_URL VAUBAN_AUDIT_DATABASE_URL VAUBAN_PUBLIC_URL
  VAUBAN_BOOTSTRAP_PRINCIPAL VAUBAN_BOOTSTRAP_PASSWORD VAUBAN_OCI_ENABLED VAUBAN_TOTP_KEYS
  VAUBAN_TOKEN_SIGNING_KEYS VAUBAN_REPOSITORIES VAUBAN_S3_ENDPOINT VAUBAN_S3_REGION VAUBAN_S3_BUCKET
  VAUBAN_S3_ACCESS_KEY_ID VAUBAN_S3_SECRET_ACCESS_KEY)
settings=()
for name in "${SETTINGS[@]}"; do settings+=(--env "${name}"); done

containers=(scenarios-serve scenarios-work scenarios-web scenarios-edge)
down() { docker rm -f "${containers[@]}" >/dev/null 2>&1 || true; }
trap down EXIT
down

backend() { docker run --network host "${settings[@]}" "$@"; }

docker compose -f deploy/local/compose.yaml up -d --wait postgres garage
./deploy/local/garage-bootstrap.sh
backend --rm "${backend_image}" migrate
# Every scenario signs in from 127.0.0.1, so one run's refusals would throttle the next.
psql "${DATABASE_URL}" -qc "DELETE FROM sign_in_throttle"

backend -d --name scenarios-serve --env VAUBAN_LISTEN=127.0.0.1:8090 "${backend_image}" serve >/dev/null
backend -d --name scenarios-work "${backend_image}" work --listen 127.0.0.1:0 >/dev/null
docker run -d --name scenarios-web --network host "${web_image}" >/dev/null
docker run -d --name scenarios-edge --network host \
  -v "$(pwd)/tests/scenarios/edge.conf:/etc/nginx/conf.d/default.conf:ro" "${web_image}" >/dev/null

# Signed out, serve answers the session through the edge with a 401 once it is up.
for _ in $(seq 100); do
  [[ $(curl -s -m 2 -o /dev/null -w '%{http_code}' "${VAUBAN_URL}/api/session") == 401 ]] && break
  sleep 0.3
done
backend --rm "${backend_image}" maintain --apply-declaration

(cd web && pnpm exec playwright test --config playwright.scenarios.config.ts "$@") || {
  docker logs scenarios-serve 2>&1 | tail -50
  exit 1
}
