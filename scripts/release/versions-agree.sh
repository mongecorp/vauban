#!/usr/bin/env bash
# Refuses a build whose binary, images and packaged chart don't all name its version and this commit.
# Usage: versions-agree.sh <image tag> <packaged chart>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1 package=$2

commit=$(git rev-parse HEAD)
chart=$(helm show chart "$package")
version=$(sed -n 's/^version: //p' <<<"$chart")
agree() { [[ "$2" == "$3" ]] || { echo "$1 says '$2', not '$3'" >&2; exit 1; }; }
agree "the chart's appVersion" "$(sed -n 's/^appVersion: //p' <<<"$chart")" "$tag"
agree "the binary" "$(docker run --rm "$registry/vauban:$tag" --version)" "vauban $version (commit $commit)"
labels='version revision source'
format=$(for label in $labels; do printf '{{index .Config.Labels "org.opencontainers.image.%s"}} ' "$label"; done)
for name in vauban vauban-web; do
  docker pull -q "$registry/$name:$tag" >/dev/null
  agree "$name's labels" "$(docker inspect --format "${format% }" "$registry/$name:$tag")" \
    "$version $commit https://github.com/mongecorp/vauban"
done
