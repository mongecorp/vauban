#!/usr/bin/env bash
# What main publishes is temporary: a build goes once it is two days old and ten newer ones exist, with its
# signatures. A release, a tag that follows one, a name nobody here gives, and all that hangs from them stay.
# The registry is stubbed: `gh` lists and deletes its versions, `docker` reads its manifests, `helm` its charts.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir "${WORK}/bin" "${WORK}/manifests" "${WORK}/packages"

cat > "${WORK}/bin/gh" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == *DELETE* ]]; then
  [[ -z "${REFUSED:-}" || "${*: -1}" != */sha256:${REFUSED} ]] || { echo "gh: Internal server error. (HTTP 500)" >&2; exit 1; }
  echo "${*: -1}" >> "${DELETED:?}"; exit 0
fi
path="${*: -1}"; package="${path#*/container/}"; package="${package%%/versions*}"
[[ "${path}" == *page=1 ]] && jq -s . "${PACKAGES:?}/${package}" || echo '[]'
STUB
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ -z "${UNREADABLE:-}" ]] || exit 1
cat "${MANIFESTS:?}/${*: -1}" 2>/dev/null || echo '{}'
STUB
cat > "${WORK}/bin/helm" <<'STUB'
#!/usr/bin/env bash
echo "appVersion: sha-${*: -1}" | sed 's/sha-.*main\./sha-/'
STUB
printf '#!/usr/bin/env bash\n' > "${WORK}/bin/sleep"
chmod +x "${WORK}"/bin/*
export PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test/acme MANIFESTS="${WORK}/manifests" \
  PACKAGES="${WORK}/packages" DELETED="${WORK}/deleted"
mkdir -p "${MANIFESTS}/registry.test/acme/charts"

# A version named `$2`, tagged `$4`, of the package `$1`, pushed `$3` days ago. Its id is its name.
version() {
  jq -nc --arg name "sha256:$2" --arg at "$(date -u -d "$3 ago" +%FT%TZ)" --arg tag "${4:-}" \
    '{id: $name, name: $name, updated_at: $at, metadata: {container: {tags: ($tag | if . == "" then [] else [.] end)}}}' \
    >> "${PACKAGES}/${1//\//%2F}"
}
index() {
  local of="$1"; shift
  printf '%s\n' "$@" | jq -R '{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: "sha256:\(.)"}' |
    jq -s '{manifests: .}' > "${MANIFESTS}/registry.test/acme/${of/:/@sha256:}"
}
# An artefact `$2` tagged `$4`: an index over its platform's image, and the index of its signatures.
artefact() {
  version "$1" "$2" "$3" "$4"
  version "$1" "$2-platform" "$3"
  version "$1" "$2-signatures" "$3" "sha256-$2"
  version "$1" "$2-signature" "$3"
  index "$1:$2" "$2-platform"
  index "$1:$2-signatures" "$2-signature"
}

for build in $(seq 1 14); do
  name=1.1.0-main; (( build % 2 )) || name=1.1.0-rc.1.main
  artefact charts/vauban "chart${build}" "$((40 - build)) days" "${name}.${build}"
  artefact vauban "image${build}" "$((40 - build)) days" "sha-${build}"
  artefact vauban "debug${build}" "$((40 - build)) days" "sha-${build}-debug"
done
artefact charts/vauban recent "1 day" 1.1.0-main.0
artefact vauban recent "1 day" sha-0
artefact vauban next-day "60 hours" sha-00
artefact vauban past "4 days" sha-000
artefact charts/vauban release "90 days" 1.0.0
artefact vauban release "90 days" 1.0.0
artefact vauban candidate "95 days" 1.0.0-rc.1
artefact vauban unknown "95 days" buildcache
version vauban superseded "30 days"
version vauban-web only "90 days" 1.0.0

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
prune() { : > "${DELETED}"; ./scripts/release/prune-builds.sh "$@" > "${WORK}/said" 2>&1; }
# Every version of `$2` in the package `$1` is deleted, or none is.
gone() {
  local part
  for part in "" -platform -signatures -signature; do grep -q "/$1/versions/sha256:$2${part}$" "${DELETED}" || return 1; done
}
kept() { ! grep -qE "/$1/versions/sha256:$2(-|$)" "${DELETED}"; }
nothing_deleted() { [[ ! -s "${DELETED}" ]]; }
charts=charts%2Fvauban

prune
expect "nothing is deleted unless asked" nothing_deleted
expect "what would be is counted" grep -q "vauban: 37 of 137 versions" "${WORK}/said"

prune true
expect "an old chart of main goes, signatures included" gone "${charts}" chart4
expect "and the image it installs" gone vauban image4
expect "with its debug image" gone vauban debug4
expect "the ten newest charts stay, however old" kept "${charts}" chart5
expect "and the images they install" kept vauban image5
expect "with the debug image of each" kept vauban debug5
expect "a build of the last two days stays" kept "${charts}" recent
expect "and its image" kept vauban recent
expect "an image outlives its chart by a day" kept vauban next-day
expect "and no longer" gone vauban past
expect "a release stays" kept "${charts}" release
expect "and its images" kept vauban release
expect "a candidate stays" kept vauban candidate
expect "a tag nobody here gives stays" kept vauban unknown
expect "a version nothing names any more goes" grep -q "sha256:superseded$" "${DELETED}"
expect "a build loses its name before its parts" test "$(grep -n 'sha256:image1$' "${DELETED}" | cut -d: -f1)" -lt \
  "$(grep -n 'sha256:image1-platform$' "${DELETED}" | cut -d: -f1)"

prune true 5
expect "a run deletes no more than it is told to" test "$(wc -l < "${DELETED}")" = 5

REFUSED=chart1 prune true || true
expect "a version the registry fails to delete is left to the next run" eval '! grep -q "sha256:chart1$" "${DELETED}"'
expect "and the others still go" gone vauban image4
expect "it is counted" grep -q "1 could not be deleted" "${WORK}/said"

export REFUSED='*'
expect "a registry that deletes nothing stops the run" eval '! prune true'
expect "after ten tries" test "$(grep -c 'HTTP 500' "${WORK}/said")" = 10
unset REFUSED

export UNREADABLE=true
expect "a manifest that can't be read stops the run" eval '! prune true'
expect "before anything is deleted" nothing_deleted

(( failures == 0 ))
