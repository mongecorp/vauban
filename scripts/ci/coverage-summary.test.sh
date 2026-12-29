#!/usr/bin/env bash
# The share of lines the tests reach, told for each context and part, never hidden in one total.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
record() { printf 'SF:%s\nDA:1,1\nLF:%s\nLH:%s\nend_of_record\n' "$@"; }
{
  record crates/contexts/registry/vauban-registry/src/domain/tag.rs 100 90
  record crates/contexts/registry/vauban-registry/src/application/push.rs 100 80
  record crates/shared/vauban-outbox/src/lib.rs 10 10
  record crates/vauban/src/main.rs 30 10
} > "${WORK}/rust.lcov"
record web/src/app/shell/rail.ts 40 30 > "${WORK}/web.lcov"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
told="$(./scripts/ci/coverage-summary.sh "${WORK}/rust.lcov" "${WORK}/web.lcov")"
says() { grep -qxF -- "$1" <<<"${told}"; }

expect "a context is told once, its files together" says "| registry | 85.0% | 170 of 200 |"
expect "a shared crate goes by its name" says "| vauban-outbox | 100.0% | 10 of 10 |"
expect "so does the binary" says "| vauban | 33.3% | 10 of 30 |"
expect "the SPA is one part" says "| web | 75.0% | 30 of 40 |"
expect "and the whole is told last" test "$(tail -1 <<<"${told}")" = "| **all** | 78.6% | 220 of 280 |"
: > "${WORK}/empty.lcov"
expect "a report that measured nothing is refused" \
  bash -c '! ./scripts/ci/coverage-summary.sh "$0" 2>/dev/null' "${WORK}/empty.lcov"

(( failures == 0 ))
