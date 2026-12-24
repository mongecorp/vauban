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
DECLARATION="journeys/waivers;read=operator;waive=operator,journeys/robin;read=operator;write=operator,journeys/jordan;enforce;read=operator;write=operator;waive=operator,journeys/alex;read=operator;write=operator;set-policy=operator,journeys/npm;ecosystem=npm;read=operator"
# The advisories journeys ask about, as a feed's mirror bundle holds them: a journey that needs
# another adds its OSV record to tests/e2e/advisories.
FEED="journeys"

# Every journey reaches serve from 127.0.0.1, so one run's deliberate refusals throttle the next.
psql "${DATABASE_URL}" -qc "DELETE FROM sign_in_throttle"

pids=()
mirror=$(mktemp -d)
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "${mirror}"' EXIT

echo "→ serving on ${LISTEN}"
cargo build --quiet --bin vauban
# The advisories keep the dates they are written with, so serve calls none of them old: a century, in hours.
VAUBAN_ADVISORY_STALE_AFTER_HOURS=876000 ./target/debug/vauban serve --listen "${LISTEN}" &
pids+=($!)
# Composes and matches what journeys push, as a deployment's work does.
./target/debug/vauban work --listen 127.0.0.1:0 >/dev/null &
pids+=($!)

for _ in $(seq 50); do
  curl -sf -m 2 "http://${LISTEN}/health" >/dev/null && break
  sleep 0.2
done

VAUBAN_REPOSITORIES="${DECLARATION}" ./target/debug/vauban maintain --apply-declaration

mkdir "${mirror}/${FEED}"
(cd tests/e2e/advisories && zip -qj "${mirror}/${FEED}/all.zip" ./*.json)
VAUBAN_ADVISORY_FEEDS="${FEED}" VAUBAN_ADVISORY_MIRROR="${mirror}" ./target/debug/vauban maintain

# The policy journeys are judged by, set as an operator sets it: through the API, signed in.
session="${mirror}/session"
curl -sf -c "${session}" -H 'content-type: application/json' -H 'sec-fetch-site: same-origin' \
  -d "{\"name\":\"${VAUBAN_BOOTSTRAP_PRINCIPAL}\",\"password\":\"${VAUBAN_BOOTSTRAP_PASSWORD}\"}" \
  "http://${LISTEN}/api/session" >/dev/null
version=$(curl -sf -b "${session}" -o /dev/null -D - "http://${LISTEN}/api/policy" |
  tr -d '\r' | sed -n 's/^etag: //Ip')
curl -sf -b "${session}" -X PUT -H "if-match: ${version}" -H 'content-type: text/plain' \
  -H 'sec-fetch-site: same-origin' --data-binary @tests/e2e/policy.toml "http://${LISTEN}/api/policy"

(cd web && pnpm e2e "$@")
