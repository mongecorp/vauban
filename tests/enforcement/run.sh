#!/usr/bin/env bash
# A refused pull as docker and crane meet it: a pull a repository's policy refuses answers DENIED with the
# rule and the denial, and with policy's inputs unreadable the same pull is refused as unavailable,
# 503 with a retry, and counted, so a client can tell a refusal from an outage. No worker composes
# here, so an image pushed waits for its composition, while an index, never composed, is served. The
# enforcing flag and the verdict are fixtures.

set -euo pipefail

cd "$(dirname "$0")/../.."

CRANE_IMAGE="$(just pulled crane)"
PSQL_IMAGE="$(just pulled postgres-floor)"
PORT="${VAUBAN_ENFORCEMENT_PORT:-18082}"
PRINCIPAL="enforcement-$(date +%s)"
REPOSITORY="enforcement/run-$(date +%s)"
WORK="$(mktemp -d)"
started=$(date +%s)
source tests/support/serve.sh

# psql from the image of the PostgreSQL this build supports, so the runner needs no client.
psql_as() {
  docker run --rm --network host -i -e PGSSLMODE -e PGSSLROOTCERT \
    -v "${PGSSLROOTCERT}:${PGSSLROOTCERT}:ro" "${PSQL_IMAGE}" \
    psql "$1" -v ON_ERROR_STOP=1 -qtA "${@:2}"
}

crane() {
  docker run --rm --network host -v "${WORK}:/work" -w /work -e DOCKER_CONFIG=/work \
    "${CRANE_IMAGE}" "$@"
}

restore() {
  psql_as "${VAUBAN_MIGRATION_DATABASE_URL}" -c "GRANT SELECT ON verdict TO vauban_app" || true
  docker image rm -f "${IMAGE}" >/dev/null 2>&1 || true
  stop_vauban
  rm -rf "${WORK}"
}
trap restore EXIT

echo "→ serving on 127.0.0.1:${PORT}"
serve_vauban "${PORT}" "${REPOSITORY};anonymous-read;write=${PRINCIPAL}"
IMAGE="127.0.0.1:${PORT}/${REPOSITORY}:v1"

echo "→ pushing ${IMAGE}"
auth="$(printf '%s:%s' "${PRINCIPAL}" "$(mint_token)" | base64 -w0)"
printf '{"auths":{"127.0.0.1:%s":{"auth":"%s"}}}' "${PORT}" "${auth}" > "${WORK}/config.json"
echo "enforced" > "${WORK}/payload"
tar -C "${WORK}" -cf "${WORK}/layer.tar" payload
chmod -R a+rX "${WORK}"
crane append -f /work/layer.tar -t "${IMAGE}" >/dev/null
crane mutate --set-platform "linux/$(docker version -f '{{.Server.Arch}}')" "${IMAGE}" >/dev/null
digest="$(crane digest "${IMAGE}")"
crane index append -m "${IMAGE}" -t "${IMAGE%:*}:index" >/dev/null

echo "→ enforcing, with a non-compliant verdict under ${digest}'s current key"
psql_as "${DATABASE_URL}" -v repository="${REPOSITORY}" -v digest="${digest}" <<'SQL'
UPDATE repository SET is_enforcement_enabled = true WHERE name = :'repository';
INSERT INTO denial (ref, rule, rule_author, rule_modified_at)
VALUES ('dn_' || :'digest', 'enforcement-run', 'enforcement', now());
INSERT INTO verdict (repository, artefact_digest, artefact_facts_version, policy_version,
                     advisory_set_version, waiver_set_version, signing_indexes, state,
                     denial_ref)
SELECT :'repository', :'digest',
       coalesce((SELECT facts_version FROM artefact_facts WHERE digest = :'digest'), 0),
       coalesce((SELECT max(version) FROM policy), 0),
       coalesce((SELECT max(version) FROM advisory_set WHERE committed_at IS NOT NULL), 0),
       coalesce((SELECT max(version) FROM waiver_set), 0),
       -- What counts of the indexes listing it here, then each `digest@revision`, sorted, joined
       -- and hashed.
       coalesce((SELECT encode(sha256(convert_to(
                          E'signatures and provenances\n' || string_agg(listing, E'\n' ORDER BY listing COLLATE "C"), 'UTF8')), 'hex')
                   FROM (SELECT a.digest || '@' || (
                                coalesce((SELECT p.revision FROM provenance_recorded p
                                           WHERE p.artefact_digest = a.digest), 0)
                              + coalesce((SELECT max(t.version) FROM trust_policy t
                                           WHERE t.repository = coalesce(r.declared_by, r.id)), 0)
                            ) AS listing
                           FROM listed_manifest l
                           JOIN repository r ON r.id = l.repository_id
                           JOIN artefact a ON a.id = l.artefact_id
                          WHERE r.name = :'repository' AND l.digest = :'digest') AS listed), ''),
       'non_compliant', 'dn_' || :'digest';
SQL

echo "→ a refused pull reads as a refusal"
if docker pull "${IMAGE}" > "${WORK}/docker.out" 2>&1; then
  echo "docker pulled an image its repository's policy refuses" >&2; exit 1
fi
grep -q "refused by policy: rule \`enforcement-run\`, denial dn_sha256" "${WORK}/docker.out" \
  || { cat "${WORK}/docker.out" >&2; echo "docker did not report the refusal" >&2; exit 1; }
if crane manifest "${IMAGE}" > "${WORK}/crane.out" 2>&1; then
  echo "crane read a manifest its repository's policy refuses" >&2; exit 1
fi
grep -q "DENIED" "${WORK}/crane.out" && grep -q "dn_sha256" "${WORK}/crane.out" \
  || { cat "${WORK}/crane.out" >&2; echo "crane did not report the refusal" >&2; exit 1; }

# The status and body a pull of the manifest `$1` answers, in ${WORK}/pulled.
pulled() {
  curl -s -o "${WORK}/pulled" -w '%{http_code}' \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "${BASE}/v2/${REPOSITORY}/manifests/$1"
}

echo "→ an image whose composition is not recorded yet is refused as being evaluated"
echo "waiting" > "${WORK}/payload"
tar -C "${WORK}" -cf "${WORK}/layer.tar" payload
crane append -f /work/layer.tar -t "${IMAGE%:*}:waiting" >/dev/null
status="$(pulled waiting)"
[[ "${status}" == 503 ]] && grep -q "its composition is not recorded yet" "${WORK}/pulled" \
  || { cat "${WORK}/pulled" >&2; echo "an image not composed yet answered ${status}" >&2; exit 1; }

if docker pull "${IMAGE%:*}:waiting" > "${WORK}/docker.out" 2>&1; then
  echo "docker pulled an image not composed yet" >&2; exit 1
fi
# Docker 29 relays the registry's words, Docker 28 only the 503.
grep -qE "its composition is not recorded yet|503 Service Unavailable" "${WORK}/docker.out" \
  || { cat "${WORK}/docker.out" >&2; echo "docker did not report the pull as unavailable" >&2; exit 1; }

echo "→ an index of images is served: each image is judged on its own pull"
status="$(pulled index)"
[[ "${status}" == 200 ]] \
  || { cat "${WORK}/pulled" >&2; echo "an index answered ${status}" >&2; exit 1; }

echo "→ with policy's inputs unreadable, the same pull is refused as unavailable and counted"
psql_as "${VAUBAN_MIGRATION_DATABASE_URL}" -c "REVOKE SELECT ON verdict FROM vauban_app"
status="$(curl -s -o /dev/null -w '%{http_code}' \
  -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
  "${BASE}/v2/${REPOSITORY}/manifests/${digest}")"
[[ "${status}" == 503 ]] \
  || { echo "a pull policy cannot be asked about answered ${status}" >&2; exit 1; }
if crane manifest "${IMAGE}" > "${WORK}/crane.out" 2>&1; then
  echo "crane read a manifest policy could not be asked about" >&2; exit 1
fi
grep -q "policy cannot be asked" "${WORK}/crane.out" \
  || { cat "${WORK}/crane.out" >&2; echo "crane did not report the outage" >&2; exit 1; }
counted="$(curl -sf "${BASE}/metrics" | sed -n 's/^vauban_pulls_refused_unavailable_total //p')"
[[ "${counted%.*}" -ge 2 ]] \
  || { echo "pulls refused as unavailable counted: ${counted:-none}" >&2; exit 1; }

echo "enforcement: pass in $(( $(date +%s) - started )) s"
