#!/usr/bin/env bash
# Vauban as deploy/try/compose.yaml starts it from the images given: signed in to with the password
# it generated, then an image pushed to it, promoted, and pulled back with docker.
# Usage: run.sh <web-image> <backend-image>
set -euo pipefail

export VAUBAN_WEB_IMAGE=${1:?the vauban-web image}
export VAUBAN_IMAGE=${2:?the vauban image}
cd "$(dirname "$0")/../.."

export COMPOSE_PROJECT_NAME=vauban-try-check
export VAUBAN_PORT=${VAUBAN_PORT:-8180}
compose=(docker compose -f deploy/try/compose.yaml)
client=$(mktemp -d)
trap 'docker rm -f "${COMPOSE_PROJECT_NAME}-holder" >/dev/null 2>&1 || true; "${compose[@]}" down -v >/dev/null 2>&1 || true; rm -rf "${client}"' EXIT

fail() { echo "try: $*" >&2; "${compose[@]}" logs --tail 40 >&2 || true; exit 1; }

feeds() { "${compose[@]}" config --format json | jq -r .services.advisories.environment.VAUBAN_ADVISORY_FEEDS; }
[[ $(VAUBAN_ADVISORY_FEEDS='' feeds) == Alpine ]] || fail "it does not download Alpine's advisories by default"
[[ $(VAUBAN_ADVISORY_FEEDS=npm,Maven feeds) == npm,Maven ]] ||
  fail "VAUBAN_ADVISORY_FEEDS does not choose the feeds it downloads"
echo "→ downloads Alpine's advisories, or the feeds VAUBAN_ADVISORY_FEEDS names"

for service in postgres garage; do just pulled "${service}" >/dev/null; done

access_of() {
  "${compose[@]}" config --format json |
    jq -r --arg service "$1" '.services[$service] | "\(.environment.VAUBAN_ACCESS_FILE // "") \([.configs[]?.target] | join(","))"'
}
[[ $(access_of serve) == "/access.json /access.json" && $(access_of declare) == "/access.json /access.json" ]] ||
  fail "serve and declare do not both read deploy/try/access.json"
echo "→ serve and declare both read deploy/try/access.json"

"${compose[@]}" up -d --wait --no-build || fail "the file did not start"
echo "→ started"

address="http://localhost:${VAUBAN_PORT}"
password=$("${compose[@]}" logs --no-log-prefix secrets | sed -n 's/.* with the password //p' | tail -1)
[[ -n ${password} ]] || fail "the generated password is not printed"
asked=(curl -fsS -b "${client}/session" -c "${client}/session" -H "Origin: ${address}")
jq -n --arg password "${password}" '{name: "operator", password: $password}' |
  "${asked[@]}" --json @- "${address}/api/session" >/dev/null || fail "operator could not sign in"
echo "→ signed in as operator with the generated password"

declared=$("${asked[@]}" "${address}/api/repositories" | jq -r '[.repositories[].name] | sort | join(" ")')
[[ ${declared} == "dockerhub npm npmjs packages released staging" ]] || fail "it holds other repositories than it declares: ${declared}"
echo "→ holds staging, released, Docker Hub, and what npm publishes to and installs from"

upstream=$("${asked[@]}" "${address}/api/repositories/dockerhub" | jq -r .upstream)
[[ ${upstream} == https://registry-1.docker.io ]] || fail "dockerhub does not fetch from Docker Hub: ${upstream}"
echo "→ dockerhub fetches from Docker Hub"

token=$(jq -n '{name: "try", expiresInDays: 1}' | "${asked[@]}" --json @- "${address}/api/tokens" | jq -r .secret)
pushed="localhost:${VAUBAN_PORT}/staging:hello"
image="localhost:${VAUBAN_PORT}/released:hello"
printf 'FROM scratch\nCOPY os-release /etc/\nCOPY installed /lib/apk/db/\n' >"${client}/Dockerfile"
printf 'ID=alpine\nVERSION_ID=3.24.0\n' >"${client}/os-release"
printf 'P:hello\nV:1.0-r0\nA:x86_64\nL:MIT\n\n' >"${client}/installed"
export DOCKER_CONFIG="${client}"
docker login -u operator --password-stdin "localhost:${VAUBAN_PORT}" <<<"${token}" >/dev/null 2>&1 ||
  fail "docker could not log in with a token operator minted"
docker build -q --provenance=false -t "${pushed}" "${client}" >/dev/null
docker push -q "${pushed}" >/dev/null || fail "docker could not push ${pushed}"
digest=$("${asked[@]}" "${address}/api/artefacts" | jq -r '.artefacts[] | select(.repository == "staging") | .digest')
echo "→ pushed ${pushed}"

promotion=$(jq -n --arg digest "${digest}" '{source: "staging", target: "released", $digest, tag: "hello"}')
for _ in $(seq 60); do
  status=$(curl -sS -b "${client}/session" -H "Origin: ${address}" -o "${client}/answer" -w '%{http_code}' \
    --json "${promotion}" "${address}/api/promotions")
  [[ ${status} == 201 ]] && break
  sleep 1
done
[[ ${status} == 201 ]] || fail "operator could not promote ${pushed} into released: $(<"${client}/answer")"
docker image rm -f "${pushed}" >/dev/null
docker pull -q "${image}" >/dev/null || fail "docker could not pull ${image}"
echo "→ promoted it into released, and pulled ${image}"

"${asked[@]}" "${address}/api/waivers" | jq -e '.grantable | index("released")' >/dev/null ||
  fail "operator may not grant a waiver in released"
echo "→ operator may grant a waiver in released"

address_of_serve() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$("${compose[@]}" ps -q serve)"; }
held=$(address_of_serve)
"${compose[@]}" stop serve >/dev/null 2>&1
docker run -d --rm --name "${COMPOSE_PROJECT_NAME}-holder" --network "${COMPOSE_PROJECT_NAME}_default" \
  --entrypoint sleep "${VAUBAN_IMAGE}" 600 >/dev/null || fail "the address serve had could not be held"
"${compose[@]}" up -d --wait --no-build --force-recreate serve >/dev/null 2>&1 ||
  fail "serve did not start again"
[[ $(address_of_serve) != "${held}" ]] || fail "serve came back at the address it had, ${held}"
curl -fsS -o /dev/null --retry 10 --retry-all-errors --retry-delay 1 "${address}/api" ||
  fail "the interface does not answer once serve is recreated"
docker image rm -f "${image}" >/dev/null
docker pull -q "${image}" >/dev/null || fail "docker could not pull ${image} once serve is recreated"
echo "→ answers once serve is recreated at another address"

echo "try: pass"
