#!/usr/bin/env bash
# A release is published with notes someone can act on: a tag whose notes are missing, or leave out what to do
# before and after the upgrade, the limits or how to verify it, is refused.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/tree/releases"

sections=("What it brings" "Before you upgrade" "After you upgrade" "Known limits" "Verify it")
notes_of() {
  local tag="$1" left_out="${2:-}" section
  for section in "${sections[@]}"; do
    [[ "${section}" == "${left_out}" ]] || printf '## %s\n\nSomething.\n\n' "${section}"
  done > "${WORK}/tree/releases/${tag}.md"
}
check_notes() { (cd "${WORK}/tree" && "${ROOT}/scripts/release/check-notes.sh" "$1"); }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
accepted() { check_notes "$1" >/dev/null 2>&1; }
refused_naming() { ! check_notes "$1" >"${WORK}/out" 2>&1 && grep -q -- "$2" "${WORK}/out"; }
refused_without_each_section() {
  local section
  for section in "${sections[@]}"; do
    notes_of v2.0.0 "${section}"
    refused_naming v2.0.0 "${section}" || return 1
  done
}

notes_of v1.0.0
expect "a tag with its notes is accepted" accepted v1.0.0
expect "a tag without notes is refused, naming the file to write" refused_naming v1.2.0 "releases/v1.2.0.md"
expect "notes that leave out a section are refused, naming it" refused_without_each_section

(( failures == 0 ))
