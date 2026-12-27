#!/usr/bin/env bash
# A version is published once: where either image or the chart already carries it, the release is refused, and so
# is one the registry gives no answer about. Docker is stubbed.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
artefact="${!#}"
[[ "${artefact}" != "${PUBLISHED:-}" ]] || { echo sha256:published; exit 0; }
echo "ERROR: ${FAILURE:-${artefact}: not found}" >&2
exit 1
STUB
chmod +x "${WORK}/bin/docker"
export PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
accepted() { ./scripts/release/check-unpublished.sh 1.2.0 > "${WORK}/said" 2>&1; }
refused_where_published() {
  ! PUBLISHED="registry.test/$1:1.2.0" accepted && grep -q "registry.test/$1:1.2.0 is already published.*raise the version" "${WORK}/said"
}
refused_without_an_answer() { ! FAILURE="$1" accepted && grep -qF "$1" "${WORK}/said"; }

expect "a version nothing carries is accepted" accepted
expect "one the backend image carries is refused, asking for another" refused_where_published vauban
expect "one the web image carries is refused" refused_where_published vauban-web
expect "one the chart carries is refused" refused_where_published charts/vauban
expect "a registry that denies the question is no yes" refused_without_an_answer "denied: permission_denied"
expect "nor is one that can't be reached" refused_without_an_answer "dial tcp: i/o timeout"

(( failures == 0 ))
