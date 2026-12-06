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

# Every destination a process reaches is one the operator configured: the database and the store
# here, the resolver only to the nameservers in /etc/resolv.conf (VFR-28, QS-7).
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
    VAUBAN_REPOSITORIES="airgap/local;read=${PRINCIPAL};write=${PRINCIPAL}" \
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
stop_serving
check serve

traced work timeout --signal=TERM 5 ./target/debug/vauban work --listen "127.0.0.1:${WORK_PORT}" >/dev/null || true
check work

traced maintain ./target/debug/vauban maintain >/dev/null
check maintain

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
