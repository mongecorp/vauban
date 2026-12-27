#!/usr/bin/env bash
# Once a version is tagged, main goes on above it: until the chart's version is raised and the released
# contract is the one compared with, every commit after the tag fails. The tagged commit itself passes. After a
# candidate, main stays on its version until the final one is out.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

in_tree() { git -C "$1" -c user.name=test -c user.email=test@example.org "${@:2}"; }
# A commit whose chart is at $2, whose contract is $3 and is compared with $4.
commit() {
  local dir="$1"
  mkdir -p "${dir}/deploy/chart/vauban" "${dir}/contract"
  printf 'name: vauban\nversion: %s\n' "$2" > "${dir}/deploy/chart/vauban/Chart.yaml"
  echo "{\"contract\": \"$3\"}" > "${dir}/contract/openapi.json"
  echo "{\"contract\": \"$4\"}" > "${dir}/contract/openapi.base.json"
  in_tree "${dir}" add -A
  in_tree "${dir}" commit -q --allow-empty -m "$2"
}
repository() {
  local dir="${WORK}/$1"
  git init -q -b main "${dir}"
  commit "${dir}" 0.1.0 first none
  echo "${dir}"
}
check() { (cd "$1" && "${ROOT}/scripts/release/newer-than-released.sh") 2>&1; }
passed() { check "$1" >/dev/null; }
refused() { ! check "$1" > "${WORK}/out" && grep -q "$2" "${WORK}/out"; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}

unreleased="$(repository unreleased)"
expect "a tree with no release yet passes" passed "${unreleased}"

tagged="$(repository tagged)"
in_tree "${tagged}" tag v1.0.0-rc.1
expect "the commit a release is tagged on passes" passed "${tagged}"

forgotten="$(repository forgotten)"
in_tree "${forgotten}" tag v1.0.0
commit "${forgotten}" 1.0.0 second first
expect "a chart whose builds would sort below the release is refused" refused "${forgotten}" "Chart.yaml"

candidate="$(repository candidate)"
in_tree "${candidate}" tag v1.0.0-rc.1
commit "${candidate}" 1.0.0 second first
expect "a chart still at the version of the last candidate passes" passed "${candidate}"
commit "${candidate}" 0.9.0 second first
expect "one below it is refused" refused "${candidate}" "Chart.yaml"

unmoved="$(repository unmoved)"
in_tree "${unmoved}" tag v1.0.0-rc.1
commit "${unmoved}" 1.1.0 second none
expect "a contract still compared with an older one is refused" refused "${unmoved}" "openapi.base.json"

raised="$(repository raised)"
in_tree "${raised}" tag v1.0.0-rc.1
commit "${raised}" 1.1.0 second first
expect "a raised chart compared with the released contract passes" passed "${raised}"
in_tree "${raised}" tag v1.0.0
expect "a later release of the same line, tagged since, passes on its commit" passed "${raised}"

followed="$(repository followed)"
in_tree "${followed}" tag v1.0.0-rc.1
commit "${followed}" 1.0.0 second first
in_tree "${followed}" tag v1.0.0
commit "${followed}" 1.1.0 third first
expect "a contract still compared with the candidate's, once its final version is out, is refused" refused "${followed}" "v1.0.0 is released"
commit "${followed}" 1.1.0 third second
expect "a contract compared with the final version's passes" passed "${followed}"

candidates="$(repository candidates)"
in_tree "${candidates}" tag v1.0.0-rc.2
commit "${candidates}" 1.0.0 second first
in_tree "${candidates}" tag v1.0.0-rc.10
commit "${candidates}" 1.1.0 third second
expect "the tenth candidate is above the second" passed "${candidates}"

tenth="$(repository tenth)"
in_tree "${tenth}" tag v1.9.0
commit "${tenth}" 1.10.0 second first
in_tree "${tenth}" tag v1.10.0
commit "${tenth}" 1.9.1 third second
expect "1.10 is above 1.9" refused "${tenth}" "v1.10.0"

elsewhere="$(repository elsewhere)"
in_tree "${elsewhere}" checkout -q -b other
commit "${elsewhere}" 2.0.0 other first
in_tree "${elsewhere}" tag v2.0.0
in_tree "${elsewhere}" checkout -q main
commit "${elsewhere}" 0.1.0 second none
expect "a release this commit does not follow is none of its concern" passed "${elsewhere}"

(( failures == 0 ))
