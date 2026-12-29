#!/usr/bin/env bash
# Every image the build and the gates pull is named by tag and digest, where Dependabot can bump it.
set -euo pipefail

cd "$(dirname "$0")/../.."

failures=0
expect() {
  local description=$1 actual=$2 expected=$3
  if [[ $actual == "$expected" ]]; then echo "ok   $description"; return; fi
  echo "FAIL $description: got '$actual', expected '$expected'"; failures=$((failures + 1))
}

host='(mirror\.gcr|gcr|ghcr|quay|docker)\.io'
pinned="^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$"

listed() { sed -n 's/^    image: //p' deploy/ci/compose.yaml deploy/local/compose.yaml; }
# Whatever a Dockerfile builds from, but nothing at all and the stages it names itself.
bases() {
  awk 'FNR == 1 { split("", stages) } $1 == "FROM" { image = $2 ~ /^--/ ? $3 : $2
    if (image != "scratch" && !(image in stages)) print image; if ($(NF - 1) == "AS") stages[$NF] }' Dockerfile web/Dockerfile
}
# As Dependabot names an image: without its registry, tag and digest.
image_names() { sed -E 's/^[^/]+\///; s/[:@].*//' | sort -u; }
left_out() {
  awk '/package-ecosystem:/ { images = /"docker(-compose)?"/ } images && /dependency-name:/ { print $NF }' \
    .github/dependabot.yml | tr -d '"' | sort -u
}
# An image named outside the files Dependabot reads: by tag, by digest, or with its tag computed.
named_elsewhere() {
  git grep -hoE "\b$host/[a-z0-9./_-]+(:|@sha256)" -- justfile tests .github ':!tests/images' ':!tests/s3-compat' |
    grep -v '^ghcr\.io/mongecorp/'
}

expect "every image a compose file or a Dockerfile names carries its tag and digest" \
  "$({ listed; bases; } | grep -vE "$pinned" || true)" ""
expect "no recipe, test or workflow names an image itself" "$(named_elsewhere || true)" ""
expect "every image whose versions Dependabot leaves out is named as the files name it" \
  "$(comm -23 <(left_out) <({ listed; bases; } | image_names))" ""
expect "pg-floor is the major of the PostgreSQL the gates run on" \
  "$(just image postgres-floor | grep -oE 'postgres:[0-9]+')" "postgres:$(just pg-floor)"
expect "an image nobody lists is refused" "$(just image nobody-lists-this 2>/dev/null || echo refused)" refused

pinned_rust=$(sed -nE 's/^channel *= *"(.*)"$/\1/p' rust-toolchain.toml)
expect "the build image carries the toolchain rust-toolchain.toml pins, so a build downloads no other" \
  "$(sed -nE 's|^FROM .*/library/rust:([0-9.]+)-.*|\1|p' Dockerfile)" "$pinned_rust"
expect "a cloud session installs that toolchain" \
  "$(sed -nE 's/^RUST_TOOLCHAIN=([0-9.]+).*/\1/p' .claude/cloud-setup.sh)" "$pinned_rust"

exit $((failures > 0))
