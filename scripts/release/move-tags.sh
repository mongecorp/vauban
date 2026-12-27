#!/usr/bin/env bash
# Moves `1.0`, `1` and `latest` onto a final version's images, each where no later version of its line is tagged.
# Usage: move-tags.sh <version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
version=$1

[[ "$version" != *-* ]] || exit 0
moved=()
for line in "${version%.*}" "${version%%.*}" latest; do
  tags="v$line.*"
  [[ "$line" != latest ]] || tags="v*"
  newest=$(git tag --list "$tags" | grep -v -- - | sort -V | tail -1) || true
  [[ "$newest" != "v$version" ]] || moved+=("$line")
done
((${#moved[@]})) || exit 0
for name in vauban vauban-web; do
  image="$registry/$name"
  digest=$(digest_of "$image:$version")
  docker buildx imagetools create "${moved[@]/#/--tag=$image:}" "$image@$digest"
  for line in "${moved[@]}"; do "$release/served.sh" "$image:$line" "$digest"; done
done
