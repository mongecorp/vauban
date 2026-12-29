#!/usr/bin/env bash
# A final version moves the tags of its line, `1`, `1.0` and `latest`, onto its images, and only forward: a
# candidate moves none, and a fix to an older line leaves the newer one where it is.
# Docker is stubbed: what is asserted is the tags it is asked to move, and onto what.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${DOCKER_CALLS:?}"
case "$*" in *"imagetools inspect"*) echo sha256:released ;; esac
STUB
chmod +x "${WORK}/bin/docker"
export DOCKER_CALLS="${WORK}/calls" PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test

git init -q "${WORK}/tree"
git -C "${WORK}/tree" -c user.name=test -c user.email=test@example.org commit -q --allow-empty -m released
released() { for tag in "$@"; do git -C "${WORK}/tree" tag "${tag}"; done; }
debug_or_not() { if [[ -n "$1" ]]; then sed -n "s/$1\$//p"; else grep -v -- '-debug$' || true; fi; }
# The tags the release of `$1` moves on the image `$2`, in order; on its debug image when `$3` is -debug.
moved() {
  : > "${DOCKER_CALLS}"
  (cd "${WORK}/tree" && "${ROOT}/scripts/release/move-tags.sh" "$1") >/dev/null
  { grep -E "^docker buildx imagetools create .*registry\.test/$2@sha256:released$" "${DOCKER_CALLS}" || true; } |
    grep -oE -- "--tag=registry\.test/$2:[^ ]+" | sed 's/.*://' | debug_or_not "${3:-}" | sort | paste -sd' ' || true
}

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
moves() {
  local name variant
  for name in vauban vauban-web; do
    for variant in "" -debug; do [[ "$(moved "$1" "$name" "$variant")" == "$2" ]] || return 1; done
  done
}

released v1.0.0-rc.1
expect "a candidate moves no tag" moves 1.0.0-rc.1 ""
released v1.0.0
expect "the first final version is its minor, its major and the latest" moves 1.0.0 "1 1.0 latest"
released v1.1.0-rc.1
expect "a candidate of the next minor holds nothing back" moves 1.0.0 "1 1.0 latest"
released v1.9.0 v1.10.0
expect "1.10 is above 1.9" moves 1.10.0 "1 1.10 latest"
released v1.9.1
expect "a fix to an older minor moves that minor alone" moves 1.9.1 "1.9"
released v2.0.0
expect "a new major is the latest" moves 2.0.0 "2 2.0 latest"
released v1.10.1
expect "a fix to an older major moves its minor and its major, not the latest" moves 1.10.1 "1 1.10"
expect "a version released again after a later one moves nothing back" moves 1.9.0 ""

(( failures == 0 ))
