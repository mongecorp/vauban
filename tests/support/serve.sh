# shellcheck shell=bash
# Serves this checkout's binary the way a registry client meets it, for the suites that drive it
# from outside. Source it, then call `serve_vauban`; `stop_vauban` belongs in the caller's trap.

# A principal of this run's own: a database kept between runs keeps every earlier one.
PRINCIPAL="${PRINCIPAL:-run-$(date +%s)}"
PASSWORD="$(openssl rand -base64 24)"

# Serves on 127.0.0.1:$1, declaring the repositories in $2, with $PRINCIPAL as a bootstrap
# principal; sets BASE and waits until it answers.
serve_vauban() {
  local port="$1" repositories="$2"
  BASE="http://127.0.0.1:${port}"
  CACHE_DIRECTORY="$(mktemp -d)"
  cargo build --quiet --bin vauban
  VAUBAN_OCI_ENABLED=true \
  VAUBAN_BOOTSTRAP_PRINCIPAL="${PRINCIPAL}" \
  VAUBAN_BOOTSTRAP_PASSWORD="${PASSWORD}" \
  VAUBAN_TOKEN_SIGNING_KEYS="run=$(openssl rand -base64 32 | tr -d '\n')" \
  VAUBAN_CACHE_MEMORY_SIZE=$((8 * 1024 * 1024)) \
  VAUBAN_CACHE_DISK_SIZE=$((64 * 1024 * 1024)) \
  VAUBAN_CACHE_DIRECTORY="${CACHE_DIRECTORY}" \
  VAUBAN_REPOSITORIES="${repositories}" \
    ./target/debug/vauban serve --listen "127.0.0.1:${port}" &
  SERVE_PID=$!
  for _ in $(seq 50); do
    curl -sf -m 2 "${BASE}/health" >/dev/null && return
    sleep 0.2
  done
  echo "vauban did not answer on ${BASE}" >&2
  return 1
}

stop_vauban() {
  kill "${SERVE_PID:-}" 2>/dev/null || true
  rm -rf "${CACHE_DIRECTORY:-}"
}

# A registry token for $PRINCIPAL, minted through a session as a person would.
mint_token() {
  local same_origin=(-H "content-type: application/json" -H "sec-fetch-site: same-origin")
  local cookie
  cookie="$(curl -sf -i "${same_origin[@]}" \
    -d "{\"name\":\"${PRINCIPAL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/api/session" \
    | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' | tr -d '\r')"
  curl -sf "${same_origin[@]}" -H "cookie: ${cookie}" \
    -d "{\"name\":\"suite\",\"expiresInDays\":1}" "${BASE}/api/tokens" | jq -r .secret
}
