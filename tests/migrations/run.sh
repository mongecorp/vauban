#!/usr/bin/env bash
# A migration version is applied once and in order, and a migration on main is never changed: a branch that
# repeats a version, adds one no newer than the newest on main, or deletes, edits or renames one main holds,
# fails the check; a branch that adds a newer one passes, even after merging main in.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

commit() {
  local dir="$1" file="$2"
  mkdir -p "${dir}/migrations"
  printf 'SELECT 1;\n' > "${dir}/migrations/${file}"
  git -C "${dir}" add "migrations/${file}"
  git -C "${dir}" -c user.name=test -c user.email=test@example.org commit -q -m "${file}"
}
repository() {
  local dir="${WORK}/$1"
  git init -q -b main "${dir}"
  commit "${dir}" 20261201100000_first.sql
  commit "${dir}" 20261210100000_newest_on_main.sql
  git -C "${dir}" checkout -q -b branch
  echo "${dir}"
}
check() { just --justfile "${ROOT}/justfile" --working-directory "$1" migration-check main 2>&1; }
passed() { check "$1" >/dev/null; }
refused() { ! check "$1" > "${WORK}/out" && grep -q "$2" "${WORK}/out"; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}

repeated="$(repository repeated)"
commit "${repeated}" 20261210100000_same_version.sql
expect "a version already taken fails the check" refused "${repeated}" "20261210100000"

older="$(repository older)"
commit "${older}" 20261205100000_older_than_main.sql
expect "a version no newer than main's newest fails the check" refused "${older}" "20261205100000_older_than_main.sql"

newer="$(repository newer)"
commit "${newer}" 20261211100000_newer.sql
expect "a version newer than main's newest passes" passed "${newer}"

merged="$(repository merged)"
commit "${merged}" 20261211100000_on_the_branch.sql
git -C "${merged}" checkout -q main
commit "${merged}" 20261212100000_newer_on_main.sql
git -C "${merged}" checkout -q branch
git -C "${merged}" -c user.name=test -c user.email=test@example.org merge -q --no-edit main
expect "a version main overtook after the branch merges main in fails the check" \
  refused "${merged}" "20261211100000_on_the_branch.sql"

deleted="$(repository deleted)"
git -C "${deleted}" rm -q migrations/20261201100000_first.sql
git -C "${deleted}" -c user.name=test -c user.email=test@example.org commit -q -m "delete"
expect "a migration on main deleted fails the check" refused "${deleted}" "20261201100000_first.sql"

edited="$(repository edited)"
printf 'SELECT 2;\n' > "${edited}/migrations/20261201100000_first.sql"
git -C "${edited}" -c user.name=test -c user.email=test@example.org commit -qam "edit"
expect "a migration on main edited fails the check" refused "${edited}" "20261201100000_first.sql"

renamed="$(repository renamed)"
git -C "${renamed}" mv migrations/20261201100000_first.sql migrations/20261220100000_first.sql
git -C "${renamed}" -c user.name=test -c user.email=test@example.org commit -q -m "rename"
expect "a migration on main renamed to a newer version fails the check" \
  refused "${renamed}" "20261201100000_first.sql"

(( failures == 0 ))
