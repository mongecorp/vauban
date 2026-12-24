#!/usr/bin/env bash
# A release is published with notes someone can act on: a tag whose notes are missing, or leave out what to do
# before and after the upgrade, the limits or how to verify it, is refused before an image is touched. The
# release's page is created with them, as a pre-release where the version is one. gh is stubbed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/bin" "${WORK}/tree/releases"
cat > "${WORK}/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "${GH_CALLS:?}"
[[ "$1 $2" != "release view" ]] || [[ -n "${PUBLISHED:-}" ]]
STUB
chmod +x "${WORK}/bin/gh"
export PATH="${WORK}/bin:${PATH}" GH_CALLS="${WORK}/calls"

sections=("What it brings" "Before you upgrade" "After you upgrade" "Known limits" "Verify it")
notes_of() {
  local tag="$1" left_out="${2:-}" section
  for section in "${sections[@]}"; do
    [[ "${section}" == "${left_out}" ]] || printf '## %s\n\nSomething.\n\n' "${section}"
  done > "${WORK}/tree/releases/${tag}.md"
}
in_the_tree() { just --justfile "${ROOT}/justfile" --working-directory "${WORK}/tree" "$@"; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
accepted() { in_the_tree release-notes "$1" >/dev/null 2>&1; }
refused_naming() { ! in_the_tree release-notes "$1" >"${WORK}/out" 2>&1 && grep -q -- "$2" "${WORK}/out"; }
refused_without_each_section() {
  local section
  for section in "${sections[@]}"; do
    notes_of v2.0.0 "${section}"
    refused_naming v2.0.0 "${section}" || return 1
  done
}
published_as() {
  : > "${GH_CALLS}"
  in_the_tree publish-notes "$1" >/dev/null 2>&1 && grep -qE -- "$2" "${GH_CALLS}"
}

notes_of v1.0.0
notes_of v1.1.0-rc.1
expect "a tag with its notes is accepted" accepted v1.0.0
expect "a tag without notes is refused, naming the file to write" refused_naming v1.2.0 "releases/v1.2.0.md"
expect "notes that leave out a section are refused, naming it" refused_without_each_section
expect "a release takes its notes first" grep -qE '^release tag: \(version-tag tag\) \(release-notes tag\)' "${ROOT}/justfile"
expect "a version is published with its notes" \
  published_as v1.0.0 '^gh release create v1\.0\.0 --verify-tag --title .* --notes-file releases/v1\.0\.0\.md$'
expect "a pre-release version is published as one" \
  published_as v1.1.0-rc.1 '^gh release create v1\.1\.0-rc\.1 .* --prerelease$'
export PUBLISHED=1
expect "a release run again corrects the notes it published" \
  published_as v1.0.0 '^gh release edit v1\.0\.0 .*--notes-file releases/v1\.0\.0\.md$'

(( failures == 0 ))
