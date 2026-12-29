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
# Where the scenarios push through the registry API: the edge, as a client reaches it.
export VAUBAN_REGISTRY_URL="${VAUBAN_URL}"
export VAUBAN_PUBLIC_URL="${VAUBAN_URL}"
export VAUBAN_BOOTSTRAP_PRINCIPAL="operator"
export VAUBAN_BOOTSTRAP_PASSWORD="journeys-walk-the-supply-frame"
export VAUBAN_OCI_ENABLED=true
# Local test keys, 32 zero bytes each.
export VAUBAN_TOTP_KEYS="journeys=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
export VAUBAN_TOKEN_SIGNING_KEYS="journeys=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# The identity provider deploy/local/compose.yaml runs as dex, and the client it knows Vauban as.
export VAUBAN_OIDC_ISSUER="http://127.0.0.1:5556/dex"
export VAUBAN_OIDC_CLIENT_ID="vauban"
export VAUBAN_OIDC_CLIENT_SECRET="local-dex-client-secret"
export VAUBAN_OIDC_NAME_CLAIM="name"

SETTINGS=(DATABASE_URL VAUBAN_MIGRATION_DATABASE_URL VAUBAN_AUDIT_DATABASE_URL VAUBAN_PUBLIC_URL
  VAUBAN_BOOTSTRAP_PRINCIPAL VAUBAN_BOOTSTRAP_PASSWORD VAUBAN_OCI_ENABLED VAUBAN_TOTP_KEYS
  VAUBAN_TOKEN_SIGNING_KEYS VAUBAN_S3_ENDPOINT VAUBAN_S3_REGION VAUBAN_S3_BUCKET
  VAUBAN_S3_ACCESS_KEY_ID VAUBAN_S3_SECRET_ACCESS_KEY VAUBAN_OIDC_ISSUER VAUBAN_OIDC_CLIENT_ID
  VAUBAN_OIDC_CLIENT_SECRET VAUBAN_OIDC_NAME_CLAIM)
settings=()
for name in "${SETTINGS[@]}"; do settings+=(--env "${name}"); done
settings+=(--env PGSSLMODE --env PGSSLROOTCERT -v "${PGSSLROOTCERT}:${PGSSLROOTCERT}:ro")

containers=(scenarios-serve scenarios-work scenarios-web scenarios-edge)
mirror=$(mktemp -d)
# The scenarios' own PostgreSQL and Garage, apart from `just up`'s: a fresh install each run, as a
# person first meets one, removed with its volumes when the run ends.
export COMPOSE_PROJECT_NAME=vauban-scenarios
compose=(docker compose -f deploy/local/compose.yaml --profile provider)
down() {
  docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
  "${compose[@]}" down -v >/dev/null 2>&1 || true
}
trap 'down; rm -rf "${mirror}"' EXIT
down
if docker ps --format '{{.Ports}}' | grep -qE ':(5432|5556|9000)->'; then
  echo "run.sh: another stack holds 5432, 5556 or 9000; stop it first (docker compose -f deploy/local/compose.yaml stop keeps its data)" >&2
  exit 1
fi

# Every backend container checks signatures against the scenarios' own trusted root, which the
# signed images in tests/scenarios/signatures are signed under. Each writes where the chart lets it.
backend() {
  docker run --read-only --network host "${settings[@]}" -v "$(pwd)/tests/scenarios/signatures:/signatures:ro" \
    --env VAUBAN_TRUSTED_ROOT=/signatures/trusted_root.json "$@"
}

./deploy/local/postgres/certificates.sh
for service in postgres garage dex; do just pulled "${service}" >/dev/null; done
"${compose[@]}" up -d --wait postgres garage dex
./deploy/local/garage-bootstrap.sh
backend --rm "${backend_image}" migrate

# The advisories scenarios ask about, as a feed's mirror bundle holds them: a scenario that needs
# another adds its OSV record to tests/scenarios/advisories.
mkdir "${mirror}/scenarios"
(cd tests/scenarios/advisories && zip -qj "${mirror}/scenarios/all.zip" ./*.json)
# A carried bundle is as old as its newest advisory: this one is a run's own.
printf '{ "id": "scenarios-newest", "modified": "%s" }' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  >"${mirror}/scenarios-newest.json"
zip -qjm "${mirror}/scenarios/all.zip" "${mirror}/scenarios-newest.json"
chmod -R a+rX "${mirror}"
backend --rm -v "${mirror}:/mirror:ro" --env VAUBAN_ADVISORY_FEEDS=scenarios \
  --env VAUBAN_ADVISORY_MIRROR=/mirror "${backend_image}" maintain >/dev/null

# serve sees the mirror too, so a scenario can publish an advisory and sync it as maintain would.
export VAUBAN_SCENARIOS_MIRROR="${mirror}"
backend -d --name scenarios-serve --env VAUBAN_LISTEN=127.0.0.1:8090 -v "${mirror}:/mirror:ro" \
  "${backend_image}" serve >/dev/null
backend -d --name scenarios-work --tmpfs /tmp "${backend_image}" work --listen 127.0.0.1:0 >/dev/null
docker run -d --name scenarios-web --network host "${web_image}" >/dev/null
docker run -d --name scenarios-edge --network host \
  -v "$(pwd)/tests/scenarios/edge.conf:/etc/nginx/conf.d/default.conf:ro" "${web_image}" >/dev/null

# Signed out, serve answers the session through the edge with a 401 once it is up.
for _ in $(seq 100); do
  [[ $(curl -s -m 2 -o /dev/null -w '%{http_code}' "${VAUBAN_URL}/api/session") == 401 ]] && break
  sleep 0.3
done

# Every value a setting holds that a log could repeat, told as *** instead: whole values only, so a
# real secret given as part of one (a password inside a URL) would need its own setting here.
masked() {
  local line value name
  while IFS= read -r line; do
    for name in "${SETTINGS[@]}"; do
      value=${!name}
      [[ ${#value} -ge 8 ]] && line=${line//"${value}"/***}
    done
    printf '%s\n' "${line}"
  done
}

# What serve and work logged during each attempt that failed, a retried one included.
logs_of_failed_attempts() {
  jq -r '.. | objects | select(has("tests") and has("title")) | .title as $title
      | .tests[].results[] | select(.status != "passed" and .status != "skipped")
      | [$title, .startTime, ((.startTime | sub("\\.[0-9]+Z$"; "Z") | fromdate) + .duration / 1000 + 5 | todate)]
      | @tsv' "$1" |
    while IFS=$'\t' read -r title since until; do
      for container in scenarios-serve scenarios-work; do
        echo "── ${container} while \"${title}\" failed, ${since} to ${until}"
        docker logs --since "${since}" --until "${until}" "${container}" 2>&1 | masked ||
          echo "(${container}'s log could not be read)"
      done
    done
}

# The last lines of serve and work, for a run that failed with no attempt to show.
last_logs() {
  for container in scenarios-serve scenarios-work; do
    echo "── the last lines of ${container}"
    docker logs --tail 50 "${container}" 2>&1 | masked || echo "(${container}'s log could not be read)"
  done
}

results=$(mktemp)
export SCENARIO_RESULTS="${results}"
status=0
(cd web && pnpm exec playwright test --config playwright.scenarios.config.ts "$@") || status=$?
shown=$(logs_of_failed_attempts "${results}") || echo "the logs could not all be shown" >&2
if [[ -n "${shown}" ]]; then
  printf '%s\n' "${shown}"
elif [[ "${status}" -ne 0 ]]; then
  last_logs
fi
rm -f "${results}"
exit "${status}"
