#!/usr/bin/env bash
# A release takes a version tag and nothing else: any other name is refused before an image is touched, and
# what it holds is never run. Docker is stubbed: a call to it means the release went ahead.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${DOCKER_CALLS:?}"
STUB
chmod +x "${WORK}/bin/docker"
export DOCKER_CALLS="${WORK}/calls" PATH="${WORK}/bin:${PATH}"
touch "${DOCKER_CALLS}"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
refused() { ! just release "$1" >/dev/null 2>&1; }
untouched() { [[ ! -s "${DOCKER_CALLS}" ]]; }
never_ran() { [[ ! -e "${WORK}/ran" ]]; }

injected="v1.0.0\$(touch ${WORK}/ran)"
expect "a tag holding a command is refused" refused "${injected}"
expect "the command it holds never runs" never_ran
expect "a name that is not a version is refused" refused "latest"
expect "no image is touched for a refused tag" untouched
expect "a version tag is a release's" just version-tag v1.2.3
expect "a pre-release version tag is a release's" just version-tag v1.2.3-rc.1
promoted_as() { just --dry-run release "$1" 2>&1 | grep -qE "promote \"$2\" \"$2\"$"; }
expect "its images and its chart carry one version, without the tag's v" promoted_as v1.2.3-rc.1 1.2.3-rc.1

(( failures == 0 ))
