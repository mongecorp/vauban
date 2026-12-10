#!/usr/bin/env bash
# The SPA's web server caches what never changes, never caches the shell, and
# answers an unknown asset with a 404 rather than with index.html. The shell is
# served with the browser's defences, and starts under them. Script sinks take only
# Trusted Types.
# Usage: run.sh <base-url>   — against a running vauban-web
set -euo pipefail

base=${1:?base URL of a running vauban-web}
failures=0

expect() {
  local description=$1 path=$2 status=$3 header=${4:-} value=${5:-}
  local response actual
  response=$(curl -s -o /dev/null -D - "$base$path")
  actual=$(head -1 <<<"$response" | awk '{print $2}')
  if [[ $actual != "$status" ]]; then
    echo "FAIL $description: $path answered $actual, expected $status"; failures=$((failures + 1)); return
  fi
  if [[ -n $header ]] && ! grep -qi "^$header: .*$value" <<<"$response"; then
    echo "FAIL $description: $path lacks '$header: $value'"; failures=$((failures + 1)); return
  fi
  echo "ok   $description"
}

hashed=$(curl -s "$base/" | grep -o 'main-[A-Za-z0-9_]\{8\}\.js' | head -1)

expect "the shell is served at the root"                  /                     200 cache-control no-cache
expect "an application route falls back to the shell"     /login                200 cache-control no-cache
expect "the shell is never cached"                        /index.html           200 cache-control no-cache
expect "a hashed bundle is cached as immutable"           "/$hashed"            200 cache-control immutable
expect "an unhashed asset is revalidated"                 /favicon.ico          200 cache-control no-cache
expect "an unknown asset is a 404, never the shell"       /chunk-AAAAAAAA.js    404
expect "the shell may not be framed"                      /login                200 content-security-policy "frame-ancestors 'none'"
expect "the shell loads nothing it does not name"        /login                200 content-security-policy "default-src 'none'"
expect "the shell talks only to its own origin"           /login                200 content-security-policy "connect-src 'self'"
expect "the shell's script sinks take only Trusted Types" /login                200 content-security-policy "require-trusted-types-for 'script'"
expect "the shell sends no referrer to another origin"    /login                200 referrer-policy same-origin
expect "the shell shares no window with another origin"   /login                200 cross-origin-opener-policy same-origin

if curl -s -o /dev/null -D - "$base/" | grep -qi '^server: .*/[0-9]'; then
  echo "FAIL the server announces its version"; failures=$((failures + 1))
else
  echo "ok   the server does not announce its version"
fi

(cd "$(dirname "$0")/../../web" &&
  VAUBAN_URL=$base pnpm exec playwright test --config playwright.served.config.ts) ||
  failures=$((failures + 1))

exit $((failures > 0))
