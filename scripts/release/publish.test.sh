#!/usr/bin/env bash
# Main's chart is above every release main has made, so an install that follows main gets it: once a candidate is
# out, it is above that candidate and below the next. The build itself is stubbed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/release"
cp "${ROOT}/scripts/release/"{publish,common}.sh "${WORK}/release"
printf '#!/usr/bin/env bash\necho "$2"\n' > "${WORK}/release/promote.sh"
chmod +x "${WORK}/release/promote.sh"

git init -q "${WORK}/tree"
in_tree() { git -C "${WORK}/tree" -c user.name=test -c user.email=test@example.org "$@"; }
main_carries() {
  mkdir -p "${WORK}/tree/deploy/chart/vauban"
  printf 'version: %s\n' "$1" > "${WORK}/tree/deploy/chart/vauban/Chart.yaml"
  in_tree add -A
  in_tree commit -q --allow-empty -m "$1"
}

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
published_as() { [[ "$(cd "${WORK}/tree" && "${WORK}/release/publish.sh" 57)" == "$1" ]]; }

main_carries 1.0.0
expect "a build before any release is main's" published_as 1.0.0-main.57
in_tree tag v1.0.0-rc.1
main_carries 1.0.0
expect "one after a candidate is above that candidate" published_as 1.0.0-rc.1.main.57
in_tree tag v1.0.0-rc.2
main_carries 1.0.0
expect "one after the next candidate is above that one" published_as 1.0.0-rc.2.main.57
in_tree tag v1.0.0
main_carries 1.1.0
expect "one after the final version is main's again" published_as 1.1.0-main.57

(( failures == 0 ))
