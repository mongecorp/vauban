#!/usr/bin/env bash
# An image the gates or the release run is pulled before it is run, again when the registry cuts the connection,
# and not at all when it is held already. Docker is stubbed: it refuses as many pulls as a test asks for.
set -euo pipefail

cd "$(dirname "$0")/../.."

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
image="${*: -1}"
case "$*" in
  "image inspect "*) grep -qxF "${image}" "${HELD:?}" ;;
  "pull "*)
    echo "${image}" >> "${PULLS:?}"
    left=$(cat "${REFUSALS:?}")
    if (( left > 0 )); then
      echo $((left - 1)) > "${REFUSALS}"
      echo "Error response from daemon: Get \"https://registry.test/v2/\": EOF" >&2
      exit 1
    fi
    echo "${image}" >> "${HELD}"
    echo "${image}" ;;
esac
STUB
printf '#!/usr/bin/env bash\n' > "${WORK}/bin/sleep"
chmod +x "${WORK}"/bin/*
export PATH="${WORK}/bin:${PATH}" HELD="${WORK}/held" PULLS="${WORK}/pulls" REFUSALS="${WORK}/refusals"

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
# Asks for an image from a machine that holds none, whose registry refuses `$1` pulls first.
asked_after() {
  echo "$1" > "${REFUSALS}"
  : > "${HELD}"
  : > "${PULLS}"
  just pulled "$2" 2>"${WORK}/said"
}
pulls_are() { [[ $(wc -l < "${PULLS}") -eq "$1" ]]; }
named_once_pulled() { [[ "$(asked_after 0 crane)" == "$(just image crane)" ]] && pulls_are 1; }
pulled_again() { [[ "$(asked_after 3 crane)" == "$(just image crane)" ]] && pulls_are 4; }
refused_in_the_end() { ! asked_after 99 crane >/dev/null && pulls_are 5 && grep -q "EOF" "${WORK}/said"; }
left_alone_when_held() {
  asked_after 0 crane >/dev/null
  : > "${PULLS}"
  [[ "$(just pulled crane)" == "$(just image crane)" ]] && pulls_are 0
}
of_the_local_services() { [[ "$(asked_after 0 dex)" == "$(just image dex)" ]] && pulls_are 1; }
unknown_is_refused() { ! asked_after 0 nobody-lists-this >/dev/null && pulls_are 0; }
only_pulled_images_are_run() {
  ! git grep -nE '\$\(just image |\}\} image ' -- justfile tests .github ':!tests/images' ':!tests/pulled' |
    grep -vE 'image postgres-floor \| sed|image "\{\{ name \}\}"'
}
no_failed_pull_goes_unseen() { ! git grep -nE 'echo .*\$\((just|\{\{ just_executable\(\) \}\}) pulled ' -- justfile tests .github ':!tests/pulled'; }
# The services a file starts by compose, less those it pulls first.
services_started_unpulled() {
  local file service
  git grep -lE ' up -d' -- justfile tests .github ':!tests/pulled' | while read -r file; do
    for service in $(sed -nE 's/.* up -d --wait ([a-z ]+)$/\1/p' "${file}"); do
      grep -qE "pulled ${service}( |$)|^for service in .*\b${service}\b.* pulled " "${file}" || echo "${file}: ${service}"
    done
  done
}
no_service_is_started_unpulled() { ! services_started_unpulled | grep .; }

expect "an image is named once it is pulled" named_once_pulled
expect "a pull the registry cuts short is tried again" pulled_again
expect "an image no try could pull is refused, with what the registry said" refused_in_the_end
expect "an image held already is not pulled" left_alone_when_held
expect "the images of the local services are pulled the same way" of_the_local_services
expect "an image nobody lists is refused" unknown_is_refused
expect "no recipe, suite or workflow runs an image it did not make sure of" only_pulled_images_are_run
expect "a pull given up on fails the step that asked for it" no_failed_pull_goes_unseen
expect "no recipe, suite or workflow starts a local service it did not pull" no_service_is_started_unpulled

(( failures == 0 ))
