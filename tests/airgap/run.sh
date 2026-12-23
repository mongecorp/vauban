#!/usr/bin/env bash
# Serves with egress blocked: a network namespace with loopback and nothing else.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_AIRGAP_PORT:-18080}"

# Built outside the namespace, where cargo can still reach a registry.
echo "→ building the binary"
cargo build --quiet --bin vauban
# What the suite signs with: a trusted root of its own, given to Vauban by VAUBAN_TRUSTED_ROOT alone.
cargo test --quiet -p vauban-provenance --test airgap-fixtures --no-run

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

# Every destination a process reaches is one the operator configured: the database and the store
# here, the resolver only to the nameservers in /etc/resolv.conf.
echo "→ every destination configured: migrate, serve, work and maintain, traced"
if ! command -v strace >/dev/null; then
  echo "FAIL: strace is not installed, so no connect() can be observed" >&2
  exit 1
fi
if ! strace -f -qq -yy -e trace=connect -o /dev/null true 2>/dev/null; then
  echo "FAIL: ptrace is refused here, so no connect() can be observed" >&2
  exit 1
fi
traces=$(mktemp -d)
SERVE_PORT=$((PORT + 1))
WORK_PORT=$((PORT + 2))
ISSUER_TEST_PORT=$((PORT + 3))
failures=0

# host port, from a URL: the scheme names the default port.
endpoint_of() {
  local url=$1 scheme authority host port
  scheme=${url%%://*}
  authority=${url#*://}; authority=${authority%%/*}; authority=${authority##*@}
  host=${authority%:*}; port=${authority##*:}
  [[ $authority == *:* ]] || { host=$authority; port=""; }
  case $scheme in postgres|postgresql) port=${port:-5432} ;; https) port=${port:-443} ;; *) port=${port:-80} ;; esac
  echo "$host $port"
}

# address:port, IPv4-mapped IPv6 written as IPv4.
normalised() { sed -E 's/^::ffff:([0-9.]+):/\1:/'; }

configured() {
  local url host port
  for url in "$@"; do
    read -r host port < <(endpoint_of "$url")
    getent ahosts "$host" | awk -v port="$port" '{ print $1 ":" port }'
  done | normalised | sort -u
}

nameservers() { awk '/^nameserver/ { print $2 ":53" }' /etc/resolv.conf | normalised | sort -u; }

# Every inet destination a trace connect()ed to, as `protocol address:port`.
connections() {
  sed -nE \
    -e 's/.*<(TCP|UDP)(v6)?:.*sin_port=htons\(([0-9]+)\), sin_addr=inet_addr\("([^"]+)"\).*/\1 \4:\3/p' \
    -e 's/.*<(TCP|UDP)(v6)?:.*sin6_port=htons\(([0-9]+)\).*inet_pton\(AF_INET6, "([^"]+)".*/\1 \4:\3/p' \
    "$1" | sed -E 's/ ::ffff:([0-9.]+):/ \1:/' | sort -u
}

destinations() { connections "$1" | cut -d' ' -f2 | sort -u; }

# glibc sorts the addresses a name resolves to by connect()ing a UDP socket to each, on port 0:
# nothing is sent.
is_an_address_probe() {
  local protocol=$1 destination=$2
  [[ $protocol == UDP && $destination == *:0 ]] && grep -q "^${destination%:0}:" "$traces/configured"
}

# The destinations of one trace that are neither configured nor a resolver; prints the resolvers.
unconfigured() {
  local name=$1 protocol destination
  while read -r protocol destination; do
    if grep -qxF "$destination" "$traces/configured"; then continue; fi
    if is_an_address_probe "$protocol" "$destination"; then continue; fi
    if grep -qxF "$destination" "$traces/nameservers"; then echo "  $name resolved through $destination" >&2; continue; fi
    echo "$name reached $destination"
  done < <(connections "$traces/$name")
}

check() {
  local name=$1 found
  found=$(unconfigured "$name")
  if [[ -n $found ]]; then
    sed 's/^/FAIL: /; s/$/, which nothing configured/' <<<"$found" >&2; failures=$((failures + 1)); return
  fi
  echo "  $name: only configured destinations — $(destinations "$traces/$name" | paste -sd' ')"
}

traced() {
  local name=$1
  shift
  strace -f -qq -yy -e trace=connect -o "$traces/$name" "$@"
}

configured "$DATABASE_URL" "$VAUBAN_MIGRATION_DATABASE_URL" "$VAUBAN_AUDIT_DATABASE_URL" \
  "$VAUBAN_S3_ENDPOINT" ${VAUBAN_ADVISORY_SOURCE:+"$VAUBAN_ADVISORY_SOURCE"} \
  ${OTEL_EXPORTER_OTLP_ENDPOINT:+"$OTEL_EXPORTER_OTLP_ENDPOINT"} >"$traces/configured"
nameservers >"$traces/nameservers"

traced migrate ./target/debug/vauban migrate >/dev/null
check migrate

PRINCIPAL="airgap-$(date +%s)"
PASSWORD="$(openssl rand -base64 24)"
serve_traced() {
  local name=$1 port=$2
  shift 2
  env "$@" VAUBAN_OCI_ENABLED=true VAUBAN_BOOTSTRAP_PRINCIPAL="$PRINCIPAL" VAUBAN_BOOTSTRAP_PASSWORD="$PASSWORD" \
    VAUBAN_TOKEN_SIGNING_KEYS="airgap=$(openssl rand -base64 32 | tr -d '\n')" \
    VAUBAN_REPOSITORIES="airgap/local;read=${PRINCIPAL};write=${PRINCIPAL};promote=${PRINCIPAL};set-policy=${PRINCIPAL},airgap/released;read=${PRINCIPAL};promote=${PRINCIPAL};set-policy=${PRINCIPAL};enforce" \
    strace -f -qq -yy -e trace=connect -o "$traces/$name" \
    ./target/debug/vauban serve --listen "127.0.0.1:${port}" >"$traces/$name.log" 2>&1 &
  serving=$!
  for _ in $(seq 100); do
    kill -0 "$serving" 2>/dev/null || break
    grep -qs "listening on 127.0.0.1:${port}" "$traces/$name.log" &&
      curl -sf -m 2 -o /dev/null "http://127.0.0.1:${port}/health" && return
    sleep 0.2
  done
  echo "FAIL: $name did not start" >&2; cat "$traces/$name.log" >&2; exit 1
}
stop_serving() { pkill -TERM -P "$serving" 2>/dev/null || true; wait "$serving" 2>/dev/null || true; }

serve_traced serve "$SERVE_PORT"
base="http://127.0.0.1:${SERVE_PORT}"
same_origin=(-H "content-type: application/json" -H "sec-fetch-site: same-origin")
cookie="$(curl -sf -i "${same_origin[@]}" -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" \
  "$base/api/session" | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
token="$(curl -sf "${same_origin[@]}" -H "cookie: ${cookie}" -d '{"name":"airgap","expiresInDays":1}' \
  "$base/api/tokens" | jq -r .secret)"
bearer="$(curl -sf -u "${PRINCIPAL}:${token}" "$base/v2/token" | jq -r .token)"
blob="$traces/blob"
head -c 4096 /dev/urandom >"$blob"
digest="sha256:$(sha256sum "$blob" | cut -d' ' -f1)"
curl -sf -o /dev/null -H "authorization: Bearer $bearer" -H "content-type: application/octet-stream" \
  --data-binary "@$blob" "$base/v2/airgap/local/blobs/uploads/?digest=$digest"
curl -sf -o "$traces/pulled" -H "authorization: Bearer $bearer" "$base/v2/airgap/local/blobs/$digest"
cmp -s "$blob" "$traces/pulled" || { echo "FAIL: the blob did not come back as pushed" >&2; exit 1; }

# An image, pushed and pulled back by tag: a layer holding a package database, so work has a
# composition to record.
push_blob() {
  local file=$1 digest
  digest="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
  curl -sf -o /dev/null -H "authorization: Bearer $bearer" -H "content-type: application/octet-stream" \
    --data-binary "@$file" "$base/v2/airgap/local/blobs/uploads/?digest=$digest"
  echo "$digest"
}
mkdir -p "$traces/rootfs/var/lib/dpkg" "$traces/rootfs/etc"
printf 'Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\nArchitecture: amd64\n' \
  >"$traces/rootfs/var/lib/dpkg/status"
printf 'ID=debian\nVERSION_ID="12"\n' >"$traces/rootfs/etc/os-release"
tar -C "$traces/rootfs" -cf "$traces/layer" var etc
printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' \
  "$(sha256sum "$traces/layer" | cut -d' ' -f1)" >"$traces/config"
layer_digest=$(push_blob "$traces/layer")
config_digest=$(push_blob "$traces/config")
jq -cn --arg config "$config_digest" --argjson config_size "$(stat -c %s "$traces/config")" \
  --arg layer "$layer_digest" --argjson layer_size "$(stat -c %s "$traces/layer")" '{
    schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json",
    config: {mediaType: "application/vnd.oci.image.config.v1+json", digest: $config, size: $config_size},
    layers: [{mediaType: "application/vnd.oci.image.layer.v1.tar", digest: $layer, size: $layer_size}]
  }' >"$traces/manifest"
image="sha256:$(sha256sum "$traces/manifest" | cut -d' ' -f1)"
curl -sf -o /dev/null -X PUT -H "authorization: Bearer $bearer" \
  -H "content-type: application/vnd.oci.image.manifest.v1+json" \
  --data-binary "@$traces/manifest" "$base/v2/airgap/local/manifests/airgap"
pulled_image=$(curl -sf -D - -o /dev/null -H "authorization: Bearer $bearer" \
  -H "accept: application/vnd.oci.image.manifest.v1+json" "$base/v2/airgap/local/manifests/airgap" |
  sed -n 's/^docker-content-digest: \(.*\)\r$/\1/Ip')
[[ $pulled_image == "$image" ]] || { echo "FAIL: the image came back as '$pulled_image', not $image" >&2; exit 1; }

# The same image signed by a signer the trusted root knows, and by one it does not: each told apart
# by an annotation, its signature pushed beside it as cosign attaches a Sigstore bundle. The first
# also carries a SLSA provenance its signer attests, attached the same way.
push_manifest() {
  local file=$1 reference=$2
  curl -sf -o /dev/null -X PUT -H "authorization: Bearer $bearer" \
    -H "content-type: application/vnd.oci.image.manifest.v1+json" \
    --data-binary "@$file" "$base/v2/airgap/local/manifests/$reference"
}
annotated() {
  jq -c --arg signed "$1" '. + {annotations: {"org.vauban.airgap.signed": $signed}}' "$traces/manifest" >"$traces/$1.manifest"
  push_manifest "$traces/$1.manifest" "$1" || return 1
  echo "sha256:$(sha256sum "$traces/$1.manifest" | cut -d' ' -f1)"
}
signed_image=$(annotated by-the-suite)
stranger_image=$(annotated by-a-stranger)
fixtures="$traces/fixtures"
mkdir -p "$fixtures"
BUILDER=https://ci.airgap.example/builder
SOURCE=git+https://git.airgap.example/app@refs/heads/main
ELSEWHERE=https://ci.elsewhere.example/builder
signer=$(cargo test --quiet -p vauban-provenance --test airgap-fixtures -- \
  "$fixtures" "$traces/by-the-suite.manifest" "$traces/by-a-stranger.manifest" "$BUILDER" "$SOURCE")
export VAUBAN_TRUSTED_ROOT="$fixtures/trusted_root.json"
printf '{}' >"$traces/empty"
empty_digest=$(push_blob "$traces/empty")
# Attaches the Sigstore `bundle` to the image `subject`, pushed from `$traces/<name>.manifest`.
attach_bundle() {
  local subject=$1 bundle=$2 name=$3 bundle_digest referrer
  bundle_digest=$(push_blob "$bundle")
  referrer="$traces/$(basename "$bundle").referrer"
  jq -cn --arg empty "$empty_digest" --arg bundle "$bundle_digest" --argjson size "$(stat -c %s "$bundle")" \
    --arg subject "$subject" --argjson subject_size "$(stat -c %s "$traces/$name.manifest")" '{
      schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json",
      artifactType: "application/vnd.dev.sigstore.bundle.v0.3+json",
      config: {mediaType: "application/vnd.oci.empty.v1+json", digest: $empty, size: 2},
      layers: [{mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", digest: $bundle, size: $size}],
      subject: {mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $subject, size: $subject_size}
    }' >"$referrer"
  push_manifest "$referrer" "sha256:$(sha256sum "$referrer" | cut -d' ' -f1)"
}
attach_bundle "$signed_image" "$fixtures/signed.bundle.json" by-the-suite
attach_bundle "$signed_image" "$fixtures/provenance.bundle.json" by-the-suite
provenance_attestation="sha256:$(sha256sum "$traces/provenance.bundle.json.referrer" | cut -d' ' -f1)"
attach_bundle "$stranger_image" "$fixtures/signed-by-a-stranger.bundle.json" by-a-stranger
stop_serving
check serve

# Work drains the deliveries the suites before left, oldest first, then records the image.
matchings_owed() { psql "$DATABASE_URL" -Atc "SELECT count(*) FROM outbox WHERE topic = 'components.extracted' AND payload->>'digest' = '$1'"; }
composition_of() { psql "$DATABASE_URL" -Atc "SELECT quality FROM artefact_composition WHERE artefact_digest = '$1'"; }
signature_of() { psql "$DATABASE_URL" -Atc "SELECT coalesce(identity, refusal) FROM signature_fact WHERE artefact_digest = '$1'"; }
provenance_of() { psql "$DATABASE_URL" -Atc "SELECT coalesce(identity, refusal) FROM provenance_claim WHERE artefact_digest = '$1'"; }
strace -f -qq -yy -e trace=connect -o "$traces/work" \
  ./target/debug/vauban work --listen "127.0.0.1:${WORK_PORT}" >/dev/null &
working=$!
started=$SECONDS
is_reached() { [[ -n $(composition_of "$1") && $(matchings_owed "$1") == 0 ]]; }
until { is_reached "$image" && is_reached "$signed_image" && is_reached "$stranger_image" &&
  [[ -n $(signature_of "$signed_image") && -n $(signature_of "$stranger_image") &&
    -n $(provenance_of "$signed_image") ]]; } ||
  ((SECONDS - started > 300)); do sleep 1; done
echo "  work reached the image after $((SECONDS - started)) s"
pkill -TERM -P "$working" 2>/dev/null || true
wait "$working" 2>/dev/null || true
check work
recorded=$(composition_of "$image")
if [[ -n $recorded ]]; then
  echo "  work recorded the pushed image's composition ($recorded) with egress traced"
else
  echo "FAIL: work recorded no composition for the pushed image $image" >&2; failures=$((failures + 1))
fi
kept_signature=$(signature_of "$signed_image")
if [[ $kept_signature == "${signer% *}" ]]; then
  echo "  work verified the signed image's signature offline, signed by $kept_signature"
else
  echo "FAIL: the signed image's signature was kept as '$kept_signature', not verified as signed by ${signer% *}" >&2
  failures=$((failures + 1))
fi
kept_provenance=$(provenance_of "$signed_image")
if [[ $kept_provenance == "${signer% *}" ]]; then
  echo "  work verified the signed image's provenance offline, attested by $kept_provenance"
else
  echo "FAIL: the signed image's provenance was kept as '$kept_provenance', not verified as attested by ${signer% *}" >&2
  failures=$((failures + 1))
fi
kept_stranger=$(signature_of "$stranger_image")
if [[ $kept_stranger == unknown-log ]]; then
  echo "  a signature whose log the trusted root does not name was refused: $kept_stranger"
else
  echo "FAIL: a stranger's signature was kept as '$kept_stranger', not refused for its unknown log" >&2
  failures=$((failures + 1))
fi

# The advisories, as an operator carries a feed's bundle across the gap: one affects the image.
mirror="$traces/mirror"
mkdir -p "$mirror/airgap"
jq -n '{id: "AIRGAP-1", modified: "2026-12-16T00:00:00Z", affected: [{
    package: {ecosystem: "Debian:12", name: "zlib1g"},
    ranges: [{type: "ECOSYSTEM", events: [{introduced: "0"}, {fixed: "1.3.1"}]}]}]}' >"$traces/AIRGAP-1.json"
zip -qj "$mirror/airgap/all.zip" "$traces/AIRGAP-1.json"
traced maintain env VAUBAN_ADVISORY_FEEDS=airgap VAUBAN_ADVISORY_MIRROR="$mirror" \
  ./target/debug/vauban maintain >/dev/null
check maintain

# What a person reads of the pushed image: its findings, and the verdict a pull would meet.
serve_traced serve-reading-a-verdict "$SERVE_PORT"
cookie="$(curl -sf -i "${same_origin[@]}" -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" \
  "$base/api/session" | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
read_as_signed_in() { curl -sf -H "cookie: ${cookie}" "$base/api/artefacts/$image/$1"; }
found=$(read_as_signed_in findings | jq -r '[.findings[].advisory] | join(" ")')
verdict=$(read_as_signed_in verdicts | jq -r '.verdicts[] | select(.repository == "airgap/local") | .verdict')

# Under a policy requiring a signature and a provenance from the suite's builder and source, from
# repositories trusting the suite's signer: the policy in force before is put back once the verdicts
# are read and the promotions asked.
signed_in=(-H "cookie: ${cookie}" -H "sec-fetch-site: same-origin")
version_of() { curl -sf -o /dev/null -D - "${signed_in[@]}" "$base/$1" | sed -n 's/^etag: \(.*\)\r$/\1/Ip'; }
put_policy() {
  curl -sf -o /dev/null -X PUT "${signed_in[@]}" -H "content-type: text/plain" -H "if-match: $(version_of api/policy)" \
    --data-binary "$1" "$base/api/policy"
}
policy_before=$(curl -sf "${signed_in[@]}" "$base/api/policy" | jq -r .text)
trusting_the_suite() {
  curl -sf -o /dev/null -X PUT "${signed_in[@]}" -H "content-type: application/json" \
    -H "if-match: $(version_of "api/repository-trust/$1")" \
    -d "$(jq -cn --arg identity "${signer% *}" --arg issuer "${signer#* }" '{signers: [{identity: $identity, issuer: $issuer}]}')" \
    "$base/api/repository-trust/$1"
}
trusting_the_suite airgap/local
trusting_the_suite airgap/released
requiring_provenance_from() {
  put_policy '[[rules]]
id = "airgap-signed"
author = "airgap"
modified_at = "2026-12-23T00:00:00Z"

[rules.rule]
kind = "signature_required"

[[rules]]
id = "airgap-built"
author = "airgap"
modified_at = "2026-12-23T00:00:00Z"

[rules.rule]
kind = "provenance_required"
builder = "'"$1"'"
source = "'"$SOURCE"'"
'
}
requiring_provenance_from "$BUILDER"
judged() {
  curl -sf -H "cookie: ${cookie}" "$base/api/artefacts/$1/verdicts" |
    jq -r '.verdicts[] | select(.repository == "airgap/local") | "\(.verdict) \(.signature.standing // "none") \(.refusal.rule // "-")"'
}
judged_signed=$(judged "$signed_image" || true)
judged_stranger=$(judged "$stranger_image" || true)
judged_unsigned=$(judged "$image" || true)
# How an image's provenance reads: whether it is read, and who signed each attestation that verifies.
provenance_read() {
  curl -sf -H "cookie: ${cookie}" "$base/api/artefacts/$1/provenance" |
    jq -r '"\(.reading) \([.attestations[] | select(.verifies) | .signedBy.identity] | join(",") | if . == "" then "none" else . end)"'
}
provenance_signed=$(provenance_read "$signed_image" || true)
provenance_unsigned=$(provenance_read "$image" || true)
promoted() {
  curl -s -o "$traces/promotion-$2" -w '%{http_code}' "${signed_in[@]}" -H "content-type: application/json" \
    -d "$(jq -cn --arg digest "$1" --arg tag "$2" '{source: "airgap/local", target: "airgap/released", digest: $digest, tag: $tag}')" \
    "$base/api/promotions" || true
}
refused_by() { jq -r '.rule // "-"' "$traces/promotion-$1" 2>/dev/null || echo -; }
promotion_signed=$(promoted "$signed_image" signed)
promotion_unsigned="$(promoted "$image" unsigned) $(refused_by unsigned)"
# The same policy requiring another builder: the signed image's provenance no longer counts.
requiring_provenance_from "$ELSEWHERE"
judged_elsewhere=$(judged "$signed_image" || true)
promotion_elsewhere="$(promoted "$signed_image" built-elsewhere) $(refused_by built-elsewhere)"
denial_elsewhere=$(curl -sf -H "cookie: ${cookie}" "$base/api/denials/$(jq -r .reference "$traces/promotion-built-elsewhere")" |
  jq -r '"\(.kind) \(.provenance.shortfall) \(.provenance.attestation // "none")"' || true)
put_policy "$policy_before"
stop_serving
check serve-reading-a-verdict
if [[ " $found " == *" AIRGAP-1 "* ]]; then
  echo "  the advisory imported from the mirror is found in the pushed image"
else
  echo "FAIL: the pushed image's findings are '$found', without AIRGAP-1 from the mirror" >&2; failures=$((failures + 1))
fi
if [[ $verdict == compliant || $verdict == non-compliant ]]; then
  echo "  a pull of the pushed image meets a verdict: $verdict"
else
  echo "FAIL: the pushed image has no verdict in airgap/local, '${verdict}'" >&2; failures=$((failures + 1))
fi

if [[ $judged_signed == "compliant trusted -" ]]; then
  echo "  the image its repository's trusted signer signed is compliant: $judged_signed"
else
  echo "FAIL: the signed image was judged '$judged_signed', not compliant with a trusted signature" >&2; failures=$((failures + 1))
fi
for judged_refused in "stranger:$judged_stranger" "unsigned:$judged_unsigned"; do
  if [[ ${judged_refused#*:} == "non-compliant unsigned airgap-signed" ]]; then
    echo "  the image ${judged_refused%%:*} is refused for want of a signature: ${judged_refused#*:}"
  else
    echo "FAIL: the image ${judged_refused%%:*} was judged '${judged_refused#*:}', not refused by the signature rule" >&2
    failures=$((failures + 1))
  fi
done

if [[ $provenance_signed == "read ${signer% *}" ]]; then
  echo "  the signed image's provenance is read and verifies, attested by ${signer% *}"
else
  echo "FAIL: the signed image's provenance reads '$provenance_signed', not verified as attested by ${signer% *}" >&2
  failures=$((failures + 1))
fi
if [[ $provenance_unsigned == "read none" ]]; then
  echo "  the unsigned image's provenance is read and none is attached"
else
  echo "FAIL: the unsigned image's provenance reads '$provenance_unsigned', not read with none attached" >&2
  failures=$((failures + 1))
fi
if [[ $promotion_signed == 201 ]]; then
  echo "  the signed image with its provenance is promoted into airgap/released"
else
  echo "FAIL: promoting the signed image answered $promotion_signed: $(cat "$traces/promotion-signed" 2>/dev/null)" >&2
  failures=$((failures + 1))
fi
if [[ $promotion_unsigned == "403 airgap-signed" ]]; then
  echo "  the unsigned image is refused promotion by the signature rule"
else
  echo "FAIL: promoting the unsigned image answered '$promotion_unsigned', not refused by the signature rule" >&2
  failures=$((failures + 1))
fi
if [[ $judged_elsewhere == "non-compliant trusted airgap-built" ]]; then
  echo "  the signed image is refused by the provenance rule once it requires another builder"
else
  echo "FAIL: requiring another builder, the signed image was judged '$judged_elsewhere', not refused by the provenance rule" >&2
  failures=$((failures + 1))
fi
if [[ $promotion_elsewhere == "403 airgap-built" ]]; then
  echo "  its promotion is then refused by the provenance rule"
else
  echo "FAIL: requiring another builder, promoting the signed image answered '$promotion_elsewhere'" >&2
  failures=$((failures + 1))
fi
if [[ $denial_elsewhere == "provenance built-elsewhere $provenance_attestation" ]]; then
  echo "  the denial says the provenance names another builder, and names the attestation"
else
  echo "FAIL: the denial reads '$denial_elsewhere', not built elsewhere by the attestation $provenance_attestation" >&2
  failures=$((failures + 1))
fi

# The check itself: an issuer nobody configured, on a port nothing listens on, is caught.
serve_traced serve-with-an-unconfigured-issuer "$ISSUER_TEST_PORT" VAUBAN_OIDC_ISSUER=http://127.0.0.1:1 \
  VAUBAN_PUBLIC_URL="http://localhost:${ISSUER_TEST_PORT}" VAUBAN_OIDC_CLIENT_ID=airgap VAUBAN_OIDC_CLIENT_SECRET=airgap
departure=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "http://127.0.0.1:${ISSUER_TEST_PORT}/api/session/provider" || true)
stop_serving
if unconfigured serve-with-an-unconfigured-issuer 2>/dev/null | grep -qxF "serve-with-an-unconfigured-issuer reached 127.0.0.1:1"; then
  echo "  an unconfigured destination is caught, naming the process and the address"
else
  echo "FAIL: an unconfigured issuer at 127.0.0.1:1 went unnoticed — provider sign-in answered '$departure'," \
    "destinations: $(destinations "$traces/serve-with-an-unconfigured-issuer" | paste -sd' ')" >&2
  tail -5 "$traces/serve-with-an-unconfigured-issuer.log" >&2
  failures=$((failures + 1))
fi

rm -rf "$traces"
((failures == 0)) || exit 1

echo "airgap: pass"
