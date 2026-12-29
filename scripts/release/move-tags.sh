#!/usr/bin/env bash
# Moves `1.0`, `1` and `latest` onto a final version's images, and their `-debug` onto its debug ones, each where no later version of its line is tagged.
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
  for variant in "" -debug; do
    digest=$(digest_of "$image:$version$variant")
    lines=("${moved[@]/%/$variant}")
    docker buildx imagetools create "${lines[@]/#/--tag=$image:}" "$image@$digest"
    for line in "${lines[@]}"; do "$release/served.sh" "$image:$line" "$digest"; done
  done
done
