#!/usr/bin/env bash
# The pre-commit hook refuses a commit it cannot scan for secrets: without gitleaks it blocks, with it a clean
# commit passes, and the visible VAUBAN_SKIP_HOOKS stays the only way around it.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GITLEAKS_DIR="$(dirname "$(command -v gitleaks)")"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

git init -q "${WORK}/repo"
cp -r "${ROOT}/.githooks" "${WORK}/repo/.githooks"
echo "nothing secret" > "${WORK}/repo/notes.txt"
git -C "${WORK}/repo" add notes.txt

without_gitleaks="$(printf '%s' "${PATH}" | tr ':' '\n' | grep -vxF "${GITLEAKS_DIR}" | paste -sd:)"
hook() { (cd "${WORK}/repo" && env "$@" bash .githooks/pre-commit) > "${WORK}/out" 2>&1; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
blocked_without_gitleaks() { ! hook PATH="${without_gitleaks}" && grep -q "gitleaks" "${WORK}/out"; }
passes_with_gitleaks() { hook PATH="${PATH}"; }
skipped_on_request() { hook PATH="${without_gitleaks}" VAUBAN_SKIP_HOOKS=1; }

expect "a commit is refused when gitleaks is not installed" blocked_without_gitleaks
expect "a clean commit passes when gitleaks scans it" passes_with_gitleaks
expect "VAUBAN_SKIP_HOOKS still bypasses the hook" skipped_on_request

(( failures == 0 ))
