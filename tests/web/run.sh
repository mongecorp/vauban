#!/usr/bin/env bash
# The SPA's web server caches what never changes, never caches the shell, and
# answers an unknown asset with a 404 rather than with index.html. Nothing it ships
# reaches another origin. The shell is served with the browser's defences, and
# starts under them. Script sinks take only Trusted Types.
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
expect "a scrape is answered, and not with the shell"     /metrics              200 content-type text/plain
expect "the shell may not be framed"                      /login                200 content-security-policy "frame-ancestors 'none'"
expect "the shell loads nothing it does not name"        /login                200 content-security-policy "default-src 'none'"
expect "the shell talks only to its own origin"           /login                200 content-security-policy "connect-src 'self'"
expect "the shell's script sinks take only Trusted Types" /login                200 content-security-policy "require-trusted-types-for 'script'"
expect "the shell sends no referrer to another origin"    /login                200 referrer-policy same-origin
expect "the shell shares no window with another origin"   /login                200 cross-origin-opener-policy same-origin

# Styles are held to a nonce nginx draws for each shell it serves, never to 'unsafe-inline'.
check() {
  local description=$1; shift
  if "$@"; then echo "ok   $description"; else echo "FAIL $description"; failures=$((failures + 1)); fi
}
header_nonce() { grep -i '^content-security-policy:' <<<"$1" | grep -o "'nonce-[A-Za-z0-9]*'" | head -1 | tr -d "'" | cut -d- -f2; }
shell_nonce() { grep -io 'ngCspNonce="[^"]*"' <<<"$1" | head -1 | cut -d'"' -f2; }
first=$(curl -s -D - "$base/login")
second=$(curl -s -D - "$base/login")

holds_styles_to_a_nonce() {
  local styles
  styles=$(grep -i '^content-security-policy:' <<<"$first" | grep -oi "style-src[^;\"]*" | head -1)
  [[ $styles == *"'nonce-"* && $styles != *unsafe-inline* ]]
}
names_its_own_shell_nonce() {
  [[ $(header_nonce "$first") == "$(shell_nonce "$first")" && $(header_nonce "$second") == "$(shell_nonce "$second")" ]]
}
draws_a_nonce_per_shell() { [[ $(header_nonce "$first") != "$(header_nonce "$second")" ]]; }
hides_the_placeholder() { ! curl -s "$base$1" | grep -q VAUBAN_CSP_NONCE; }
hashed_bundles() {
  local queue seen=() next
  mapfile -t queue < <(curl -s "$base/" | grep -oE '(main|polyfills|styles|chunk)-[A-Za-z0-9_-]{8}\.(js|css)' | sort -u)
  while ((${#queue[@]})); do
    next=${queue[0]}; queue=("${queue[@]:1}")
    [[ " ${seen[*]} " == *" $next "* ]] && continue
    seen+=("$next")
    mapfile -t -O "${#queue[@]}" queue < <(curl -s "$base/$next" | grep -oE 'chunk-[A-Za-z0-9_-]{8}\.js' | sort -u)
  done
  printf '%s\n' "${seen[@]}"
}
leaves_every_bundle_as_built() {
  local bundle bundles
  bundles=$(hashed_bundles)
  [[ -n $bundles ]] || return 1
  for bundle in $bundles; do
    ! curl -s "$base/$bundle" | grep -qE 'VAUBAN_CSP_NONCE|nonce-[A-Za-z0-9]' || return 1
  done
}
serves_a_revalidation_afresh() {
  local validators=() etag modified
  etag=$(grep -i '^etag:' <<<"$first" | cut -d' ' -f2- | tr -d '\r')
  modified=$(grep -i '^last-modified:' <<<"$first" | cut -d' ' -f2- | tr -d '\r')
  [[ -n $etag ]] && validators+=(-H "If-None-Match: $etag")
  validators+=(-H "If-Modified-Since: ${modified:-$(date -u -R)}")
  [[ $(curl -s -o /dev/null -w '%{http_code}' "${validators[@]}" "$base/login") == 200 ]]
}

# XML namespaces and the framework's error links are names, never fetched.
never_fetched='^https?://(www\.w3\.org|angular\.dev)/'
other_origins() { grep -oE "(https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\"'\` )]*" | grep -vE "$never_fetched"; }
references_only_its_own_origin() {
  ! curl -s "$base/login" | grep -oE "(src|href)=\"[^\"]*\"" | grep -qE '"(https?:)?//'
}
names_no_other_origin_in_any_bundle() {
  local bundle bundles
  bundles=$(hashed_bundles)
  [[ -n $bundles ]] || return 1
  for bundle in $bundles; do
    ! curl -s "$base/$bundle" | other_origins | grep -q . || return 1
  done
}

check "the shell's styles are held to a nonce, never to 'unsafe-inline'" holds_styles_to_a_nonce
check "each shell's nonce is the one its header names" names_its_own_shell_nonce
check "every shell gets a nonce of its own" draws_a_nonce_per_shell
for path in / /index.html /login; do
  check "the nonce placeholder never reaches the browser at $path" hides_the_placeholder "$path"
done
check "a revalidated shell is served afresh, never as 304" serves_a_revalidation_afresh
check "no hashed bundle carries the placeholder or a nonce" leaves_every_bundle_as_built
check "the shell references nothing on another origin" references_only_its_own_origin
check "no shipped bundle names another origin" names_no_other_origin_in_any_bundle

if curl -s -o /dev/null -D - "$base/" | grep -qi '^server: .*/[0-9]'; then
  echo "FAIL the server announces its version"; failures=$((failures + 1))
else
  echo "ok   the server does not announce its version"
fi

(cd "$(dirname "$0")/../../web" &&
  VAUBAN_URL=$base pnpm exec playwright test --config playwright.served.config.ts) ||
  failures=$((failures + 1))

exit $((failures > 0))
