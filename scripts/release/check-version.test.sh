#!/usr/bin/env bash
# A version is released from the code that carries it: the chart, the binary and the interface say the same one,
# and a candidate is of the version they say.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/tree/deploy/chart/vauban" "${WORK}/tree/web"
code_says() {
  printf 'version: %s\nappVersion: "%s"\n' "$1" "$2" > "${WORK}/tree/deploy/chart/vauban/Chart.yaml"
  printf '[workspace.package]\nversion      = "%s"\n\n[workspace.dependencies]\nserde = { version = "9.9.9" }\n' "$3" \
    > "${WORK}/tree/Cargo.toml"
  printf '{\n  "name": "vauban-web",\n  "version": "%s",\n  "dependencies": {\n    "version": "9.9.9"\n  }\n}\n' "$4" \
    > "${WORK}/tree/web/package.json"
}

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
accepted() { (cd "${WORK}/tree" && "${ROOT}/scripts/release/check-version.sh" "$1") > "${WORK}/said" 2>&1; }
refused_naming() { ! accepted "$1" && grep -qF -- "$2" "${WORK}/said"; }

code_says 1.2.0 1.2.0 1.2.0 1.2.0
expect "the version the code carries is accepted" accepted 1.2.0
expect "a candidate of that version is accepted" accepted 1.2.0-rc.1
expect "another version is refused, naming both" refused_naming 1.3.0 "deploy/chart/vauban/Chart.yaml says 1.2.0, not 1.3.0"
expect "a candidate of another version is refused" refused_naming 1.3.0-rc.1 "not 1.3.0"
code_says 1.2.0 1.1.0 1.2.0 1.2.0
expect "a chart that installs another version is refused" refused_naming 1.2.0 "Chart.yaml says 1.1.0"
code_says 1.2.0 1.2.0 1.1.0 1.2.0
expect "a binary of another version is refused" refused_naming 1.2.0 "Cargo.toml says 1.1.0"
code_says 1.2.0 1.2.0 1.2.0 1.1.0
expect "an interface of another version is refused" refused_naming 1.2.0 "web/package.json says 1.1.0"

(( failures == 0 ))
