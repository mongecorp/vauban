#!/usr/bin/env bash
# What a team meets, end to end with real clients: an image released through a promotion, then an
# advisory published for a package it holds, which flips its verdict and refuses its next promotion
# without one byte of it read again from storage; and an enforcing repository that refuses, answers
# 503 while it cannot judge, and serves once the finding is waived. Its signature, made with cosign 2
# before the promotion, is verified by cosign where it is promoted.

set -euo pipefail

cd "$(dirname "$0")/../.."

CRANE_IMAGE="$(just pulled crane)"
COSIGN_IMAGE="$(just pulled cosign-2)"
PSQL_IMAGE="$(just pulled postgres-floor)"
PORT="${VAUBAN_ACCEPTANCE_PORT:-18084}"
PRINCIPAL="acceptance-$(date +%s)"
STAMP="$(date +%s)"
STAGING="acceptance/staging-${STAMP}"
RELEASED="acceptance/released-${STAMP}"
NEXT="acceptance/next-${STAMP}"
GUARDED="acceptance/guarded-${STAMP}"
BENCH="acceptance/bench-${STAMP}"
FLAWED="acceptance-flawed-${STAMP}"
PACKAGE="acceptance-lib-${STAMP}"
GARAGE_METRICS="${VAUBAN_ACCEPTANCE_STORAGE_METRICS:-http://127.0.0.1:3903/metrics}"
WORK="$(mktemp -d)"
started=$(date +%s)
source tests/support/serve.sh

crane() {
  docker run --rm --network host -v "${WORK}:/work" -w /work -e DOCKER_CONFIG=/work \
    "${CRANE_IMAGE}" "$@"
}

# cosign, signed in through this run's own config, with the keys it makes in ${WORK}.
cosign() {
  docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work -v "${WORK}:/work" -w /work \
    -e DOCKER_CONFIG=/work -e COSIGN_PASSWORD= \
    "${COSIGN_IMAGE}" "$@"
}

# docker, signed in through this run's own config, as crane is.
docker_as_principal() { DOCKER_CONFIG="${WORK}" docker "$@"; }

# Puts back the policy found in force, so the database the next suite meets is as this one met it.
policy_restored() {
  [[ -s "${WORK}/policy.json" ]] || return 0
  local etag status
  etag="$(api -o /dev/null -D - "${BASE}/api/policy" | tr -d '\r' | sed -n 's/^etag: //Ip')"
  status="$(jq -r .text "${WORK}/policy.json" \
    | api -o /dev/null -w '%{http_code}' -X PUT -H "if-match: ${etag}" -H 'content-type: text/plain' \
      --data-binary @- "${BASE}/api/policy")" || true
  [[ "${status}" == 20[04] ]] \
    || echo "acceptance: the policy in force before the run was not put back (${status:-no answer})" >&2
}

restore() {
  policy_restored
  kill "${WORK_PID:-}" 2>/dev/null || true
  docker image rm -f "${RELEASED_IMAGE:-none}" "127.0.0.1:${PORT}/${STAGING}:v1" >/dev/null 2>&1 || true
  docker image rm -f "127.0.0.1:${PORT}/${GUARDED}:"{refused,waiting,multi} >/dev/null 2>&1 || true
  stop_vauban
  rm -rf "${WORK}"
}
trap restore EXIT

fail() { echo "acceptance: $*" >&2; exit 1; }

# psql from the image of the PostgreSQL this build supports, so the runner needs no client.
psql_as() {
  docker run --rm --network host -i -e PGSSLMODE -e PGSSLROOTCERT \
    -v "${PGSSLROOTCERT}:${PGSSLROOTCERT}:ro" "${PSQL_IMAGE}" psql "$1" -v ON_ERROR_STOP=1 -qtA "${@:2}"
}

# Waits until work has composed the image $1, the delivery that reads it from the store, so the
# store's count holds still for it.
until_composed() {
  for _ in $(seq 120); do
    [[ "$(psql_as "${DATABASE_URL}" -v digest="$1" <<< "SELECT count(*) FROM outbox
          WHERE topic = 'artefact.ingested' AND payload->>'digest' = :'digest'")" == 0 ]] && return
    sleep 0.5
  done
  fail "work did not compose $1 within a minute: $(psql_as "${DATABASE_URL}" -v digest="$1" <<< \
    "SELECT string_agg(DISTINCT coalesce(d.subscriber || ': ' || d.failure, 'not delivered yet'), '; ')
       FROM outbox o LEFT JOIN outbox_delivery d ON d.event_id = o.id
       WHERE o.topic = 'artefact.ingested' AND o.payload->>'digest' = :'digest'")"
}

# What the flip of the image $1 waits on, for a wait that ran out: its findings and verdicts, the
# advisory sets, what the outbox still holds and when it was last analysed, and work's last words.
flip_state() {
  psql_as "${DATABASE_URL}" -P footer=off -F ' | ' -v digest="$1" <<'SQL' >&2
\echo findings of the image
SELECT feed, advisory_id, severity FROM finding WHERE artefact_digest = :'digest';
\echo verdicts of the image
SELECT repository, state, denial_ref, reason, advisory_set_version, matched_facts_version, valid_until
  FROM verdict WHERE artefact_digest = :'digest';
\echo latest advisory sets
SELECT version, committed_at, rematched_at FROM advisory_set ORDER BY version DESC LIMIT 3;
\echo events waiting in the outbox
SELECT topic, count(*), max(attempts), min(available_at), count(parked_at), max(failure)
  FROM outbox GROUP BY topic;
\echo deliveries not made
SELECT subscriber, topic, count(*), max(attempts), min(available_at), count(parked_at), max(failure)
  FROM outbox_delivery WHERE delivered_at IS NULL GROUP BY subscriber, topic;
\echo outbox statistics
SELECT relname, n_live_tup, n_dead_tup, last_analyze, last_autoanalyze
  FROM pg_stat_user_tables WHERE relname IN ('outbox', 'outbox_delivery');
SQL
  echo "the end of work's log:" >&2
  tail -n 40 "${WORK}/work.log" >&2
}

# Every object the store has handed out so far, as the store itself counts them.
objects_read() {
  curl -sf "${GARAGE_METRICS}" \
    | sed -n 's/^api_s3_request_counter{api_endpoint="GetObject"} //p' | awk '{s+=$1} END {print s+0}'
}

echo "→ serving on 127.0.0.1:${PORT}, with work beside it"
# A pull waits this long for a verdict before it is answered 503 with a retry.
export VAUBAN_PULL_EVALUATION_TIMEOUT_SECONDS=2
serve_vauban "${PORT}" "$(printf '%s,%s,%s,%s,%s' \
  "${STAGING};read=${PRINCIPAL};write=${PRINCIPAL};promote=${PRINCIPAL}" \
  "${RELEASED};read=${PRINCIPAL};promote=${PRINCIPAL};enforce" \
  "${NEXT};read=${PRINCIPAL};promote=${PRINCIPAL};enforce" \
  "${GUARDED};read=${PRINCIPAL};write=${PRINCIPAL};waive=${PRINCIPAL};enforce" \
  "${BENCH};read=${PRINCIPAL};write=${PRINCIPAL}")"

work_started() {
  ./target/debug/vauban work --listen 127.0.0.1:0 >> "${WORK}/work.log" 2>&1 &
  WORK_PID=$!
}
work_started

session="$(curl -sf -i -H 'content-type: application/json' -H 'sec-fetch-site: same-origin' \
  -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/api/session" \
  | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
api() { curl -s -H "cookie: ${session}" -H 'sec-fetch-site: same-origin' "$@"; }

echo "→ a policy refusing what has a critical finding, which an advisory stating no severity is, and what has no known composition"
etag="$(api -o "${WORK}/policy.json" -D - "${BASE}/api/policy" | tr -d '\r' | sed -n 's/^etag: //Ip')"
# The suite's own policy for its run, whatever an earlier suite left in force: put back on exit.
{ printf '\n[[rules]]\nid = "acceptance-critical-%s"\nauthor = "%s"\nmodified_at = "2026-12-22T00:00:00Z"\n\n[rules.rule]\nkind = "severity_threshold"\nminimum = "critical"\n\n[[rules]]\nid = "acceptance-known-%s"\nauthor = "%s"\nmodified_at = "2026-12-22T00:00:00Z"\n\n[rules.rule]\nkind = "composition_quality"\nrefuses_partial = false\n' "${STAMP}" "${PRINCIPAL}" "${STAMP}" "${PRINCIPAL}"; } > "${WORK}/policy.toml"
status="$(api -o /dev/null -w '%{http_code}' -X PUT -H "if-match: ${etag}" -H 'content-type: text/plain' \
  --data-binary "@${WORK}/policy.toml" "${BASE}/api/policy")"
[[ "${status}" == 204 ]] || fail "the policy was not saved: ${status}"

echo "→ pushing an image that holds ${PACKAGE} 1.0, with crane"
auth="$(printf '%s:%s' "${PRINCIPAL}" "$(mint_token)" | base64 -w0)"
printf '{"auths":{"127.0.0.1:%s":{"auth":"%s"}}}' "${PORT}" "${auth}" > "${WORK}/config.json"
# Pushes, with crane, an image holding the Debian package $3 1.0 as $1:$2; answers its digest. It is
# made on a bench repository and copied, since setting its platform reads it back.
pushed() {
  rm -rf "${WORK}/root" && mkdir -p "${WORK}/root/etc" "${WORK}/root/var/lib/dpkg"
  printf 'ID=debian\nVERSION_ID="12"\n' > "${WORK}/root/etc/os-release"
  printf 'Package: %s\nStatus: install ok installed\nVersion: 1.0\n' "$3" > "${WORK}/root/var/lib/dpkg/status"
  echo "$1:$2" > "${WORK}/root/etc/acceptance"
  tar -C "${WORK}/root" -cf "${WORK}/layer.tar" etc var
  chmod -R a+rX "${WORK}"
  crane append -f /work/layer.tar -t "127.0.0.1:${PORT}/${BENCH}:$2" >/dev/null
  crane mutate --set-platform "linux/$(docker version -f '{{.Server.Arch}}')" "127.0.0.1:${PORT}/${BENCH}:$2" >/dev/null
  crane copy "127.0.0.1:${PORT}/${BENCH}:$2" "127.0.0.1:${PORT}/$1:$2" >/dev/null
  crane digest "127.0.0.1:${PORT}/${BENCH}:$2"
}
digest="$(pushed "${STAGING}" v1 "${PACKAGE}")"

# The status a promotion of the image into $1, tagged v1, answers; its body in ${WORK}/promoted.
promoted() {
  api -o "${WORK}/promoted" -w '%{http_code}' -H 'content-type: application/json' \
    -d "{\"source\":\"${STAGING}\",\"target\":\"$1\",\"digest\":\"${digest}\",\"tag\":\"v1\"}" \
    "${BASE}/api/promotions"
}

echo "→ promoting it into ${RELEASED} once it is judged, and pulling it from there with crane"
for _ in $(seq 60); do
  status="$(promoted "${RELEASED}")"
  [[ "${status}" == 201 ]] && break
  sleep 1
done
[[ "${status}" == 201 ]] || { cat "${WORK}/promoted" >&2; fail "the clean image was not promoted: ${status}"; }
RELEASED_IMAGE="127.0.0.1:${PORT}/${RELEASED}:v1"
crane export "${RELEASED_IMAGE}" - >/dev/null || fail "crane did not pull the released image"

# Signs the image in ${STAGING} with the key $1, made for it in ${WORK}.
signed_with() {
  cosign generate-key-pair --output-key-prefix "$1" >/dev/null 2>&1
  cosign sign --key "$1.key" --tlog-upload=false --allow-http-registry --yes \
    "127.0.0.1:${PORT}/${STAGING}@${digest}" > "${WORK}/sign.out" 2>&1 \
    || { cat "${WORK}/sign.out" >&2; fail "cosign did not sign with $1"; }
}

# Whether cosign verifies the image's signature by the key $1 in the repository $2.
verified_in() {
  cosign verify --key "$1.pub" --insecure-ignore-tlog --allow-http-registry \
    "127.0.0.1:${PORT}/$2@${digest}" > "${WORK}/verify.out" 2>&1
}

echo "→ signed with cosign in ${STAGING}, the image is verified in ${RELEASED} once promoted"
signed_with first
verified_in first "${STAGING}" || { cat "${WORK}/verify.out" >&2; fail "cosign did not verify the signature where it was pushed"; }
status="$(promoted "${RELEASED}")"
[[ "${status}" == 201 ]] || { cat "${WORK}/promoted" >&2; fail "the signed image's promotion answered ${status}"; }
verified_in first "${RELEASED}" \
  || { cat "${WORK}/verify.out" >&2; fail "cosign did not verify the promoted image in ${RELEASED}"; }

until_composed "${digest}"
# From here only serve and maintain act: the flip is theirs, and nothing else reads the store.
kill "${WORK_PID}"; wait "${WORK_PID}" 2>/dev/null || true
# maintain reads once what is attached to the images held, the signature among them: not the flip's.
./target/debug/vauban maintain >/dev/null
read_before="$(objects_read)"
[[ "${read_before}" -gt 0 ]] || fail "the store counted no object read, not even the pull's: is ${GARAGE_METRICS} its metrics?"

echo "→ publishing an advisory for ${PACKAGE}, as the feed's mirror bundles it, and syncing it"
mkdir -p "${WORK}/mirror/acceptance"
printf '{"id":"ACCEPTANCE-%s","modified":"2026-12-22T00:00:00Z","summary":"A flaw in %s that no release has fixed yet.","affected":[{"package":{"ecosystem":"Debian:12","name":"%s"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}' \
  "${STAMP}" "${PACKAGE}" "${PACKAGE}" > "${WORK}/mirror/acceptance/record.json"
(cd "${WORK}/mirror/acceptance" && zip -qj all.zip record.json)
VAUBAN_ADVISORY_FEEDS=acceptance VAUBAN_ADVISORY_MIRROR="${WORK}/mirror" \
  ./target/debug/vauban maintain >/dev/null

echo "→ the released image's manifest is refused from now on, naming the rule"
bearer="$(curl -s -H "authorization: Basic ${auth}" "${BASE}/v2/token" | jq -r .token)"
for _ in $(seq 60); do
  status="$(curl -s -o "${WORK}/manifest.out" -w '%{http_code}' -H "authorization: Bearer ${bearer}" \
    -H 'accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "${BASE}/v2/${RELEASED}/manifests/v1")"
  [[ "${status}" == 503 ]] || break
  sleep 1
done
[[ "${status}" == 403 ]] && grep -q "refused by policy: rule \`acceptance-critical-${STAMP}\`" "${WORK}/manifest.out" \
  || { cat "${WORK}/manifest.out" >&2; flip_state "${digest}"; fail "the released image's manifest answered ${status}"; }

echo "→ and docker, which has never held it, is told so"
if docker_as_principal pull "${RELEASED_IMAGE}" > "${WORK}/docker.out" 2>&1; then
  fail "docker pulled the released image after the advisory"
fi
grep -q "refused by policy: rule \`acceptance-critical-${STAMP}\`" "${WORK}/docker.out" \
  || { cat "${WORK}/docker.out" >&2; fail "docker did not say which rule refused the released image"; }

echo "→ and its next promotion is refused"
status="$(promoted "${NEXT}")"
[[ "${status}" == 403 ]] && jq -e --arg rule "acceptance-critical-${STAMP}" '.rule == $rule' "${WORK}/promoted" >/dev/null \
  || { cat "${WORK}/promoted" >&2; fail "the flipped image's promotion answered ${status}"; }

echo "→ without one object read from the store since the advisory"
read_after="$(objects_read)"
[[ "${read_after}" == "${read_before}" ]] \
  || fail "the store handed out $((read_after - read_before)) objects while the verdict flipped"

echo "→ while docker still pulls it from ${STAGING}, which does not enforce"
docker_as_principal pull -q "127.0.0.1:${PORT}/${STAGING}:v1" >/dev/null || fail "docker did not pull from ${STAGING}"

work_started

echo "→ an advisory for ${FLAWED}, then an image holding it pushed into ${GUARDED}"
printf '{"id":"ACCEPTANCE-FLAWED-%s","modified":"2026-12-22T00:00:00Z","summary":"A flaw in %s that no release has fixed yet.","affected":[{"package":{"ecosystem":"Debian:12","name":"%s"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}' \
  "${STAMP}" "${FLAWED}" "${FLAWED}" > "${WORK}/mirror/acceptance/flawed.json"
(cd "${WORK}/mirror/acceptance" && rm -f all.zip && zip -qj all.zip ./*.json)
VAUBAN_ADVISORY_FEEDS=acceptance VAUBAN_ADVISORY_MIRROR="${WORK}/mirror" \
  ./target/debug/vauban maintain >/dev/null
pushed "${GUARDED}" refused "${FLAWED}" >/dev/null

# Pulls $1 from the guarded repository with docker, its output in ${WORK}/docker.out.
pulled_guarded() {
  docker_as_principal image rm -f "127.0.0.1:${PORT}/${GUARDED}:$1" >/dev/null 2>&1 || true
  docker_as_principal pull "127.0.0.1:${PORT}/${GUARDED}:$1" > "${WORK}/docker.out" 2>&1
}

# Waits until docker's pull of $1 is refused naming the rule; a pull served meanwhile fails the run.
refused_by_rule() {
  for _ in $(seq 60); do
    if pulled_guarded "$1"; then fail "docker pulled $1 before the advisory it holds was waived"; fi
    grep -q "refused by policy: rule \`acceptance-critical-${STAMP}\`" "${WORK}/docker.out" && return 0
    sleep 1
  done
  cat "${WORK}/docker.out" >&2
  return 1
}

echo "→ docker's pull is refused, naming the rule"
refused_by_rule refused || fail "the flawed image was not refused"

echo "→ with work stopped, a new image cannot be judged: docker meets a 503, not a refusal"
kill "${WORK_PID}"; wait "${WORK_PID}" 2>/dev/null || true
pushed "${GUARDED}" waiting "${FLAWED}" >/dev/null
status="$(curl -s -o "${WORK}/manifest.out" -w '%{http_code}' -H "authorization: Bearer ${bearer}" \
  -H 'accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "${BASE}/v2/${GUARDED}/manifests/waiting")"
[[ "${status}" == 503 ]] && grep -q "its composition is not recorded yet" "${WORK}/manifest.out" \
  || { cat "${WORK}/manifest.out" >&2; fail "an image not composed yet answered ${status}"; }
if pulled_guarded waiting; then fail "docker pulled an image no verdict was given for"; fi
grep -qE "its composition is not recorded yet|503 Service Unavailable" "${WORK}/docker.out" \
  && ! grep -q "refused by policy" "${WORK}/docker.out" \
  || { cat "${WORK}/docker.out" >&2; fail "docker did not meet the pull as unavailable"; }

echo "→ once work is back, the same pull is refused for what it holds"
work_started
refused_by_rule waiting || fail "the image was not refused once judged"

echo "→ a waiver of the advisory in ${GUARDED} lets docker pull both"
expires="$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"
status="$(api -o "${WORK}/waiver.json" -w '%{http_code}' -H 'content-type: application/json' \
  -d "{\"advisory\":\"ACCEPTANCE-FLAWED-${STAMP}\",\"scope\":{\"kind\":\"repository\",\"repository\":\"${GUARDED}\"},\"repository\":\"${GUARDED}\",\"justification\":\"Accepted until the upstream fix ships.\",\"expiresAt\":\"${expires}\"}" \
  "${BASE}/api/waivers")"
[[ "${status}" == 201 ]] || { cat "${WORK}/waiver.json" >&2; fail "the waiver was not granted: ${status}"; }
for tag in refused waiting; do
  served=""
  for _ in $(seq 60); do
    if pulled_guarded "${tag}"; then served=yes; break; fi
    sleep 1
  done
  [[ "${served}" == yes ]] || { cat "${WORK}/docker.out" >&2; fail "the waived image ${tag} was not served"; }
done

# How many pulls serve says it served without a verdict.
served_without_a_verdict() {
  curl -sf "${BASE}/metrics" | sed -n 's/^vauban_pulls_unevaluated_total //p'
}

echo "→ an index of both, pulled for its platform by docker and whole by crane, counts as no pull without a verdict"
index="127.0.0.1:${PORT}/${GUARDED}:multi"
before="$(served_without_a_verdict)"
crane index append -m "127.0.0.1:${PORT}/${GUARDED}:refused" -m "127.0.0.1:${PORT}/${GUARDED}:waiting" \
  -t "${index}" >/dev/null
pulled_guarded multi || { cat "${WORK}/docker.out" >&2; fail "docker did not pull the index's image"; }
crane copy "${index}" "127.0.0.1:${PORT}/${BENCH}:multi" >/dev/null || fail "crane did not pull the index whole"
after="$(served_without_a_verdict)"
[[ -n "${after}" && "${after}" == "${before}" ]] \
  || fail "pulling an index counted as served without a verdict: ${before:-none}, then ${after:-none}"

echo "acceptance: pass in $(( $(date +%s) - started )) s"
