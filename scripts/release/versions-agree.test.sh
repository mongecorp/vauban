#!/usr/bin/env bash
# One build names one version: its binary, its two images and its chart, each with the commit it was built from.
# Docker is stubbed: it answers for images that say what a test has them say, and inspects only those it pulled.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
image="${*: -1}"
case "$*" in
  "pull "*) echo "${image}" >> "${PULLED:?}" ;;
  "run "*"--version") echo "vauban ${BINARY}" ;;
  "inspect "*)
    grep -qxF "${image}" "${PULLED}" 2>/dev/null || { echo "No such object: ${image}" >&2; exit 1; }
    case "${image}" in */vauban-web:*) echo "${WEB_IMAGE}" ;; *) echo "${BACKEND_IMAGE}" ;; esac ;;
esac
STUB
chmod +x "${WORK}/bin/docker"
export PATH="${WORK}/bin:${PATH}" PULLED="${WORK}/pulled" VAUBAN_REGISTRY=registry.test

commit="$(git rev-parse HEAD)"
source=https://github.com/mongecorp/vauban
export BINARY="1.2.3-rc.1 (commit ${commit})" BACKEND_IMAGE="1.2.3-rc.1 ${commit} ${source}" \
  WEB_IMAGE="1.2.3-rc.1 ${commit} ${source}"
helm package deploy/chart/vauban --version 1.2.3-rc.1 --app-version 1.2.3-rc.1 --destination "${WORK}" >/dev/null

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
agree() { ./scripts/release/versions-agree.sh 1.2.3-rc.1 "${WORK}/vauban-1.2.3-rc.1.tgz" >/dev/null 2>&1; }
refused_when() { ! env "$1" ./scripts/release/versions-agree.sh 1.2.3-rc.1 "${WORK}/vauban-1.2.3-rc.1.tgz" >/dev/null 2>&1; }
refused_for_a_chart_of_other_images() {
  ! ./scripts/release/versions-agree.sh 1.2.3-rc.2 "${WORK}/vauban-1.2.3-rc.1.tgz" >/dev/null 2>&1
}

expect "a build whose parts name one version and one commit passes" agree
expect "a binary of another version is refused" refused_when "BINARY=0.1.0"
expect "a binary of another commit is refused" refused_when "BINARY=1.2.3-rc.1 (commit 0123)"
expect "a backend image without its version is refused" refused_when "BACKEND_IMAGE= ${commit} ${source}"
expect "a web image of another commit is refused" refused_when "WEB_IMAGE=1.2.3-rc.1 0123 ${source}"
expect "an image that names no source is refused" refused_when "WEB_IMAGE=1.2.3-rc.1 ${commit} "
expect "a chart that installs other images is refused" refused_for_a_chart_of_other_images

(( failures == 0 ))
