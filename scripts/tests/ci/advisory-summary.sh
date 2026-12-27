#!/usr/bin/env bash
# `advisory-summary.sh` tells a new advisory from one a branch brings in: what cargo deny flags in a
# crate version already on main is the advisory database's news, not the diff's.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
REPORT="${ROOT}/scripts/tests/ci/yanked-and-vulnerable.json"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

printf '[[package]]\nname = "ecdsa"\nversion = "0.17.0"\n\n[[package]]\nname = "p521"\nversion = "0.14.0"\n' \
  > "${WORK}/main-holds-them.lock"
printf '[[package]]\nname = "ecdsa"\nversion = "0.16.9"\n' > "${WORK}/main-holds-none.lock"
grep -v '"type":"diagnostic"' "${REPORT}" > "${WORK}/clean.json"

summary() { (cd "${ROOT}" && ./scripts/ci/advisory-summary.sh "$1" "$2") > "${WORK}/out" 2>&1; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
names_the_advisory() {
  summary "${REPORT}" "${WORK}/main-holds-them.lock" \
    && grep -qF "RUSTSEC-2026-0662" "${WORK}/out" && grep -qF "p521 0.14.0" "${WORK}/out"
}
names_the_yanked_release() {
  summary "${REPORT}" "${WORK}/main-holds-them.lock" && grep -qF "yanked: ecdsa 0.17.0" "${WORK}/out"
}
says_main_already_holds_it() {
  summary "${REPORT}" "${WORK}/main-holds-them.lock" && grep -qF "already on main" "${WORK}/out" \
    && ! grep -qF "added by this branch" "${WORK}/out"
}
says_the_branch_brings_it() {
  summary "${REPORT}" "${WORK}/main-holds-none.lock" && grep -qF "added by this branch" "${WORK}/out" \
    && ! grep -qF "already on main" "${WORK}/out"
}
reads_main_from_a_pipe() {
  (cd "${ROOT}" && ./scripts/ci/advisory-summary.sh "${REPORT}" <(cat "${WORK}/main-holds-them.lock")) > "${WORK}/out" 2>&1 \
    && ! grep -qF "added by this branch" "${WORK}/out"
}
says_nothing_without_an_advisory() {
  summary "${WORK}/clean.json" "${WORK}/main-holds-them.lock" && [[ ! -s "${WORK}/out" ]]
}

expect "an advisory is named with the crate version it flags" names_the_advisory
expect "a yanked release is named" names_the_yanked_release
expect "a crate version already on main is the advisory database's news" says_main_already_holds_it
expect "a crate version main does not hold is the branch's" says_the_branch_brings_it
expect "main's lock read from a pipe answers for every flagged version" reads_main_from_a_pipe
expect "a report without an advisory says nothing" says_nothing_without_an_advisory

exit "${failures}"
