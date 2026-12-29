#!/usr/bin/env bash
# Main publishes the images it built from its own tree: never a pull request's candidate, never a cache a pull
# request can write. A candidate is built and run on one machine, and leaves nothing behind.
# Docker is stubbed: what is asserted is what `images.sh` and `candidates` ask it to do.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${DOCKER_CALLS:?}"
case "$*" in
  *"build"*"${UNBUILDABLE:-nothing}"*) exit 1 ;;
  *"imagetools inspect"*) echo sha256:pushed ;;
  *--metadata-file*)
    while [[ $1 != --metadata-file ]]; do shift; done
    echo '{"containerimage.digest": "sha256:pushed"}' > "$2" ;;
esac
STUB
printf '#!/usr/bin/env bash\n' | tee "${WORK}/bin/curl" > "${WORK}/bin/sleep"
chmod +x "${WORK}"/bin/*

export DOCKER_CALLS="${WORK}/calls"
touch "${DOCKER_CALLS}"
PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test ./scripts/release/images.sh sha-test 1.2.3-main.4 >/dev/null

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
called() { grep -qE -- "$1" "${DOCKER_CALLS}"; }
never_called() { ! called "$1"; }

expect "vauban is built and pushed under the release tag" \
  called '^docker buildx build --push --target production --tag registry\.test/vauban:sha-test .* \.$'
expect "vauban-web is built and pushed under the release tag" \
  called '^docker buildx build --push --target production --tag registry\.test/vauban-web:sha-test .* web$'
expect "each has its debug image beside it, under the same tag" \
  test "$(grep -cE -- '--push --target debug --tag registry\.test/vauban(-web)?:sha-test-debug ' "${DOCKER_CALLS}")" = 2
commit="$(git rev-parse HEAD)"
expect "each image is told its version and its commit" test "$(grep -cE -- \
  "--build-arg VERSION=1\.2\.3-main\.4 --build-arg COMMIT=${commit} " "${DOCKER_CALLS}")" = 4
expect "no candidate is copied" never_called '(:candidate|imagetools create)'
expect "no registry cache is read or written" never_called 'type=registry'
expect "the cache is the Actions cache, scoped per image" \
  called '--cache-from type=gha,scope=vauban .*--cache-to type=gha,scope=vauban,mode=max'

candidates() {
  : > "${DOCKER_CALLS}"
  PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test just candidates >/dev/null 2>&1 || true
}
line_of() { grep -nE -- "$1" "${DOCKER_CALLS}" | head -1 | cut -d: -f1; }
runs_what_it_built() {
  local built run
  built="$(line_of '^docker buildx build --load --target production --tag vauban-web:candidate-production .* web$')"
  run="$(line_of '^docker run .*vauban-web:candidate-production$')"
  [[ -n "${built}" && -n "${run}" ]] && (( built < run ))
}

candidates
expect "a candidate is run once it is built from this tree" runs_what_it_built
expect "the backend's candidate is built from this tree" \
  called '^docker buildx build --load --target production --tag vauban:candidate-production .* \.$'
expect "no candidate reaches a registry" never_called '(--push|registry\.test|^docker push)'
expect "a candidate is built from main's cache" called '--cache-from type=gha,scope=vauban-web '
expect "and writes to none" never_called '--cache-to'

export UNBUILDABLE=vauban-web:candidate-production
candidates
expect "one that does not build is never run from an earlier build" never_called '^docker run '

(( failures == 0 ))
