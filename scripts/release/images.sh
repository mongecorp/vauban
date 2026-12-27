#!/usr/bin/env bash
# Main's and a version's images, built from this tree with a cache only main and tags write.
# Usage: images.sh <tag> <version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1 version=$2

commit=$(git rev-parse HEAD)
pushed=$(mktemp)
trap 'rm -f "$pushed"' EXIT
for image in vauban:. vauban-web:web; do
  name="${image%%:*}"
  cache="type=gha,scope=$name"
  docker buildx build --push --tag "$registry/$name:$tag" --build-context contract=contract/ts \
    --build-arg VERSION="$version" --build-arg COMMIT="$commit" \
    --metadata-file "$pushed" --cache-from "$cache" --cache-to "$cache,mode=max" "${image#*:}"
  "$release/served.sh" "$registry/$name:$tag" "$(jq -r '."containerimage.digest"' "$pushed")"
done
