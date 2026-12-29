#!/usr/bin/env bash
# Which image is scanned, and that a scan that failed never reads as one that found nothing.
# Docker, git and just are stubbed: the registry holds the names in PUBLISHED, the scanner exits as SCANNED says.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
export CALLS="${WORK}/calls" VAUBAN_REGISTRY=registry.test

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${CALLS}"
case "$1" in
  buildx)
    [[ " ${PUBLISHED} " == *" ${!#} "* ]] || { echo "manifest unknown" >&2; exit 1; }
    echo "sha256:of-${!###*:}" ;;
  save) while [[ $1 != --output ]]; do shift; done; echo tar > "$2" ;;
  run)
    while [[ $1 != --volume ]]; do shift; done
    ((SCANNED > 1)) || echo '{"runs": [{"results": [{"ruleId": "CVE-1"}, {"ruleId": "CVE-1"}, {"ruleId": "CVE-2"}]}]}' > "${2%%:*}/found.sarif"
    exit "${SCANNED}" ;;
esac
STUB
cat > "${WORK}/bin/git" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  rev-list) printf '%s\n' cccccccccccc3333 bbbbbbbbbbbb2222 aaaaaaaaaaaa1111 ;;
  tag) printf '%s\n' v1.0.0 v1.0.0-rc.2 v1.1.0-rc.1 v0.9.0 ;;
esac
STUB
printf '#!/usr/bin/env bash\necho scanner.test/osv\n' > "${WORK}/bin/just"
chmod +x "${WORK}"/bin/*
export PATH="${WORK}/bin:${PATH}"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
scan() {
  export PUBLISHED="$1" SCANNED="$2"
  : > "${CALLS}"; rm -f "${WORK}/found.sarif"
  ./scripts/ci/scan-image.sh vauban "$3" "${WORK}/found.sarif" > "${WORK}/said" 2>&1 && [[ -s "${WORK}/found.sarif" ]]
}
refused() { ! scan "$@"; }
said() { grep -q -- "$1" "${WORK}/said"; }
pulled() { grep -q -- "^docker pull .*registry\.test/vauban@$1$" "${CALLS}"; }

MAIN="registry.test/vauban:sha-bbbbbbbbbbbb registry.test/vauban:sha-aaaaaaaaaaaa"
expect "main's newest published image is scanned, past a commit that published none" scan "${MAIN}" 0 main
expect "by its digest" pulled "sha256:of-sha-bbbbbbbbbbbb"
expect "the newest release's image is scanned, a candidate of a later version included" \
  scan "registry.test/vauban:1.1.0-rc.1 registry.test/vauban:1.0.0" 0 release
expect "by its digest too" pulled "sha256:of-1.1.0-rc.1"

expect "a vulnerability found is reported, not a failure" scan "${MAIN}" 1 main
expect "and counted once, whatever the packages it touches" said "2 found"
expect "a scan that failed is refused" refused "${MAIN}" 127 main
expect "a scan that read no package is refused" refused "${MAIN}" 128 main
expect "no published image is refused" refused "" 0 main
expect "the refusal names the image" said "vauban"
expect "neither main nor release is refused" refused "${MAIN}" 0 latest

(( failures == 0 ))
