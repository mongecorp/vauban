#!/usr/bin/env bash
# `web-licences` holds web/'s dependencies to the licences cargo deny allows, with named exceptions.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

report() { printf '%s' "$1" > "${WORK}/report.json"; }
package() { printf '{"name":"%s","versions":["%s"]}' "$1" "$2"; }
printf '{"tslib":"0BSD"}' > "${WORK}/exceptions.json"

judge() { (cd "${ROOT}" && just web-licences "${WORK}/report.json" "${WORK}/exceptions.json") > "${WORK}/out" 2>&1; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
passes_allowed_licences() {
  report "{\"MIT\":[$(package left-pad 1.3.0)],\"Apache-2.0\":[$(package rxjs 7.8.2)]}" && judge
}
refuses_a_licence_outside_the_allowlist() {
  report "{\"MIT\":[$(package left-pad 1.3.0)],\"GPL-3.0-only\":[$(package copyleft 2.0.0)]}" \
    && ! judge && grep -qF "GPL-3.0-only: copyleft@2.0.0" "${WORK}/out" && ! grep -qF left-pad "${WORK}/out"
}
passes_a_choice_with_one_allowed_licence() {
  report "{\"(WTFPL OR MIT)\":[$(package either 1.0.0)]}" && judge
}
refuses_a_conjunction_with_one_licence_outside() {
  report "{\"(MIT AND CC-BY-4.0)\":[$(package both 1.0.0)]}" && ! judge && grep -qF "both@1.0.0" "${WORK}/out"
}
passes_an_exception_under_its_licence() {
  report "{\"0BSD\":[$(package tslib 2.8.1)]}" && judge
}
refuses_another_package_under_an_excepted_licence() {
  report "{\"0BSD\":[$(package other 1.0.0)]}" && ! judge && grep -qF "0BSD: other@1.0.0" "${WORK}/out"
}
refuses_an_exception_under_another_licence() {
  report "{\"GPL-3.0-only\":[$(package tslib 3.0.0)]}" && ! judge && grep -qF "GPL-3.0-only: tslib@3.0.0" "${WORK}/out"
}

expect "dependencies under licences cargo deny allows pass" passes_allowed_licences
expect "a licence outside the allowlist is refused, naming the package" refuses_a_licence_outside_the_allowlist
expect "a choice of licences passes when one is allowed" passes_a_choice_with_one_allowed_licence
expect "a conjunction is refused when one of its licences is not allowed" refuses_a_conjunction_with_one_licence_outside
expect "an excepted package passes under the licence it is excepted for" passes_an_exception_under_its_licence
expect "an exception covers its package only" refuses_another_package_under_an_excepted_licence
expect "an excepted package under another licence is refused" refuses_an_exception_under_another_licence

exit "${failures}"
