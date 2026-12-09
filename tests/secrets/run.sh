#!/usr/bin/env bash
# A branch's commits are scanned for a secret before it merges: one committed on the branch fails the check,
# even when a later commit removes it, and a clean branch passes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

repository() {
  local dir="${WORK}/$1"
  git init -q -b main "${dir}"
  git -C "${dir}" -c user.name=test -c user.email=test@example.org commit -q --allow-empty -m "main"
  git -C "${dir}" checkout -q -b branch
  echo "${dir}"
}
commit() {
  local dir="$1" file="$2" content="$3"
  printf '%s\n' "${content}" > "${dir}/${file}"
  git -C "${dir}" add "${file}"
  git -C "${dir}" -c user.name=test -c user.email=test@example.org commit -q -m "${file}"
}
scan() { just --justfile "${ROOT}/justfile" --working-directory "$1" secret-check main..HEAD 2>&1; }
scanned() { scan "$1" >/dev/null; }
refused() { ! scan "$1" > "${WORK}/out" && grep -q "leaks found" "${WORK}/out"; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}

token="ghp_$(printf 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8')"

leaked="$(repository leaked)"
commit "${leaked}" config.txt "token = ${token}"
expect "a secret committed on the branch fails the check" refused "${leaked}"

removed="$(repository removed)"
commit "${removed}" config.txt "token = ${token}"
commit "${removed}" config.txt "token = none"
expect "a secret removed by a later commit still fails the check" refused "${removed}"

clean="$(repository clean)"
commit "${clean}" notes.txt "nothing secret here"
expect "a branch with no secret passes" scanned "${clean}"

(( failures == 0 ))
