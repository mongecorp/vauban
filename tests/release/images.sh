#!/usr/bin/env bash
# Main publishes the images it built from its own tree: never a pull request's candidate, never a cache a pull
# request can write. Docker is stubbed: what is asserted is what `release-images` asks it to do.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
cat > "${WORK}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >> "${DOCKER_CALLS:?}"
case "$*" in
  *"imagetools inspect"*) echo sha256:pushed ;;
  *--metadata-file*)
    while [[ $1 != --metadata-file ]]; do shift; done
    echo '{"containerimage.digest": "sha256:pushed"}' > "$2" ;;
esac
STUB
chmod +x "${WORK}/bin/docker"

export DOCKER_CALLS="${WORK}/calls"
touch "${DOCKER_CALLS}"
PATH="${WORK}/bin:${PATH}" VAUBAN_REGISTRY=registry.test just release-images sha-test 1.2.3-main.4 >/dev/null

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
called() { grep -qE -- "$1" "${DOCKER_CALLS}"; }
never_called() { ! called "$1"; }

expect "vauban is built and pushed under the release tag" \
  called '^docker buildx build --push --tag registry\.test/vauban:sha-test .* \.$'
expect "vauban-web is built and pushed under the release tag" \
  called '^docker buildx build --push --tag registry\.test/vauban-web:sha-test .* web$'
commit="$(git rev-parse HEAD)"
expect "each image is told its version and its commit" test "$(grep -cE -- \
  "--build-arg VERSION=1\.2\.3-main\.4 --build-arg COMMIT=${commit} " "${DOCKER_CALLS}")" = 2
expect "no candidate is copied" never_called '(-ci:|imagetools create)'
expect "no registry cache is read or written" never_called 'type=registry'
expect "the cache is the Actions cache, scoped per image" \
  called '--cache-from type=gha,scope=vauban .*--cache-to type=gha,scope=vauban,mode=max'

(( failures == 0 ))
