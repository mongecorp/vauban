#!/usr/bin/env bash
# A release takes a version tag and nothing else: any other name is refused before an image is touched, and
# what it holds is never run. Docker is stubbed: a call to it means the release went ahead.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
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
refused() { ! "${ROOT}/scripts/release/release.sh" "$1" >/dev/null 2>&1; }
untouched() { [[ ! -s "${DOCKER_CALLS}" ]]; }
never_ran() { [[ ! -e "${WORK}/ran" ]]; }

injected="v1.0.0\$(touch ${WORK}/ran)"
expect "a tag holding a command is refused" refused "${injected}"
expect "the command it holds never runs" never_ran
expect "a name that is not a version is refused" refused "latest"
expect "no image is touched for a refused tag" untouched

mkdir "${WORK}/release"
cp "${ROOT}/scripts/release/"{release,common}.sh "${WORK}/release"
for step in check-notes promote move-tags publish-notes; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "%s/steps"\n' "${step}" "${WORK}" > "${WORK}/release/${step}.sh"
  chmod +x "${WORK}/release/${step}.sh"
done
released_as() {
  rm -f "${WORK}/steps"
  "${WORK}/release/release.sh" "$1" \
    && diff <(printf '%s\n' "check-notes $1" "promote $2 $2" "move-tags $2" "publish-notes $1") "${WORK}/steps"
}
expect "a version tag is released under its version, its notes checked first" released_as v1.2.3 1.2.3
expect "a pre-release version tag too" released_as v1.2.3-rc.1 1.2.3-rc.1

(( failures == 0 ))
