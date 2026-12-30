#!/usr/bin/env bash
# A release takes a version tag and nothing else: any other name is refused before an image is touched, and
# what it holds is never run. Docker is stubbed: a call to it means the release went ahead.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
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
stub() {
  printf '#!/usr/bin/env bash\necho "%s $*" >> "%s/steps"\nexit %s\n' "$1" "${WORK}" "$2" > "${WORK}/release/$1.sh"
  chmod +x "${WORK}/release/$1.sh"
}
for step in check-version check-notes check-unpublished promote move-tags sign-file publish-notes; do stub "${step}" 0; done
refused_by() {
  local status=0
  rm -f "${WORK}/steps"
  stub "$1" 1
  "${WORK}/release/release.sh" v1.2.3 || status=$?
  stub "$1" 0
  (( status != 0 )) && ! grep -q '^promote' "${WORK}/steps"
}
released_as() {
  rm -f "${WORK}/steps"
  "${WORK}/release/release.sh" "$1" \
    && diff <(printf '%s\n' "check-version $2" "check-notes $1" "check-unpublished $2" "promote $2 $2" "sign-file dist/vauban-$2.tgz" "move-tags $2" \
      "publish-notes $1 dist/vauban-$2.tgz dist/vauban-$2.tgz.sigstore.json dist/vauban-$2.tgz.intoto.jsonl") "${WORK}/steps"
}
expect "a version tag is released under its version, checked first" released_as v1.2.3 1.2.3
expect "a pre-release version tag too" released_as v1.2.3-rc.1 1.2.3-rc.1
expect "nothing is built for a version already published" refused_by check-unpublished
expect "nor for one the code does not carry" refused_by check-version

(( failures == 0 ))
