#!/usr/bin/env bash
# A release's page is created with its notes, as a pre-release where the version is one, and corrected by a
# release run again. gh is stubbed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin" "${WORK}/tree"
cat > "${WORK}/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "${GH_CALLS:?}"
[[ "$1 $2" != "release view" ]] || [[ -n "${PUBLISHED:-}" ]]
STUB
chmod +x "${WORK}/bin/gh"
export PATH="${WORK}/bin:${PATH}" GH_CALLS="${WORK}/calls"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
published_as() {
  : > "${GH_CALLS}"
  (cd "${WORK}/tree" && "${ROOT}/scripts/release/publish-notes.sh" "$1" vauban.tgz vauban.tgz.sigstore.json) >/dev/null 2>&1 && grep -qE -- "$2" "${GH_CALLS}"
}

expect "a version is published with its notes and its files" \
  published_as v1.0.0 '^gh release create v1\.0\.0 --verify-tag --title .* --notes-file releases/v1\.0\.0\.md vauban\.tgz vauban\.tgz\.sigstore\.json$'
expect "a pre-release version is published as one" \
  published_as v1.1.0-rc.1 '^gh release create v1\.1\.0-rc\.1 .* --prerelease vauban\.tgz vauban\.tgz\.sigstore\.json$'
export PUBLISHED=1
expect "a release run again corrects the notes it published, and leaves its files" \
  published_as v1.0.0 '^gh release edit v1\.0\.0 .*--notes-file releases/v1\.0\.0\.md$'

(( failures == 0 ))
