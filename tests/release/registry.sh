#!/usr/bin/env bash
# A registry may take a push and not serve it for a moment: what follows a push waits for it, for a while only.
# Docker and helm are stubbed: each answers as the registry would, after as many refusals as a test asks for.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PUSHED="sha256:$(printf 'a%.0s' {1..64})"
ANOTHER="sha256:$(printf 'b%.0s' {1..64})"
export PUSHED REFUSALS="${WORK}/refusals" CALLS="${WORK}/calls"

mkdir "${WORK}/bin"
cat > "${WORK}/bin/refused" <<'STUB'
#!/usr/bin/env bash
left=$(cat "${REFUSALS}")
(( left > 0 )) && echo $((left - 1)) > "${REFUSALS}"
STUB
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${CALLS}"
case "$*" in
  *imagetools*) if refused; then echo "manifest unknown" >&2; exit 1; fi; echo "${PUSHED}" ;;
  *" attach "*) echo "${PUSHED}" ;;
  *--metadata-file*)
    while [[ $1 != --metadata-file ]]; do shift; done
    echo "{\"containerimage.digest\": \"${PUSHED}\"}" > "$2" ;;
esac
STUB
cat > "${WORK}/bin/helm" <<'STUB'
#!/usr/bin/env bash
echo "helm $*" >> "${CALLS}"
if refused; then echo "Error: ${HELM_FAILURE}" >&2; exit 1; fi
echo "Digest: ${PUSHED}"
STUB
printf '#!/usr/bin/env bash\n' > "${WORK}/bin/sleep"
printf '#!/usr/bin/env bash\n' > "${WORK}/bin/curl"
chmod +x "${WORK}"/bin/*
export PATH="${WORK}/bin:${PATH}"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
after() { echo "$1" > "${REFUSALS}"; : > "${CALLS}"; shift; "$@" > "${WORK}/said" 2>&1; }
refused_after() { ! after "$@"; }
said() { grep -q -- "$1" "${WORK}/said"; }
# A call matching `$1` comes right before the one matching `$2`.
called_before() { grep -B1 -E -- "$2" "${CALLS}" | head -1 | grep -qE -- "$1"; }
called() { [[ $(grep -cE -- "$2" "${CALLS}") == "$1" ]]; }

served() { just served registry.test/vauban:v1 "$1" 5; }
expect "an image is waited for until the registry serves it" after 3 served "${PUSHED}"
expect "an image the registry never serves is refused" refused_after 1000 served "${PUSHED}"
expect "the refusal names the image and its digest" said "registry.test/vauban:v1.*${PUSHED}"
expect "another image under the name pushed is refused" refused_after 0 served "${ANOTHER}"

chart() { just push-chart dist/vauban-1.tgz registry.test/charts/vauban:1; }
export HELM_FAILURE="failed to perform \"Tag\" on destination: ${PUSHED}: not found"
expect "a chart the registry does not find yet is pushed again" after 2 chart
expect "it is pushed until it is taken, and no more" called 3 '^helm push '
expect "the chart is waited for as an image is" called 1 'imagetools inspect .*registry\.test/charts/vauban:1'
expect "a chart the registry never finds is refused" refused_after 1000 chart
export HELM_FAILURE="denied: permission_denied"
expect "a chart refused for another reason is not pushed" refused_after 1 chart
expect "nor tried again" called 1 '^helm push '

echo '{}' > "${WORK}/sbom.json"
sign_chart() { just sign registry.test/charts/vauban:1 "sbom:${WORK}/sbom.json"; }
after 3 sign_chart || true
expect "an attached SBOM is waited for before it is signed" \
  called_before "imagetools inspect .*registry\.test/charts/vauban@${PUSHED}" " sign .*registry\.test/charts/vauban@${PUSHED}"
expect "one the registry never serves is refused" refused_after 1000 sign_chart

release_images() { VAUBAN_REGISTRY=registry.test just release-images v1 1.0.0; }
expect "both released images are waited for" after 1 release_images
expect "each under its tag" called 1 'imagetools inspect .*registry\.test/vauban-web:v1$'

candidates() { VAUBAN_REGISTRY=registry.test just candidates; }
after 1 candidates || true
expect "a candidate is run by the digest pushed" called 1 "^docker run .*registry\.test/vauban-web-ci@${PUSHED}$"

(( failures == 0 ))
