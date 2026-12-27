# What the scripts of a release share. Each runs from the root of the tree it releases.
# shellcheck shell=bash disable=SC2034
release="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
registry=${VAUBAN_REGISTRY:-ghcr.io/mongecorp}

# The digest the registry serves under a name.
digest_of() { docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$1"; }

# The newest release this commit comes after.
last_released() {
  git tag --list 'v[0-9]*' --merged HEAD --no-contains HEAD | sed 's/-/~/' | sort -V | tail -1 | tr '~' '-'
}
