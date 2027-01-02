#!/usr/bin/env bash
# Main's builds past their time, with their signatures: counted, or deleted when asked.
# Usage: prune-builds.sh [true to delete] [versions deleted at most] [newest builds kept] [days a build is kept]
set -euo pipefail
shopt -s inherit_errexit
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

delete=${1:-false} most=${2:-600} newest=${3:-10} days=${4:-2}
listed=$(mktemp)
trap 'rm -f "$listed"' EXIT

list() {
  local page versions
  : > "$listed"
  for ((page = 1; ; page++)); do
    versions=$(gh api "$1?per_page=100&page=$page")
    [[ $(jq length <<<"$versions") != 0 ]] || break
    jq -c '.[] | {id, digest: .name, at: .updated_at, tags: .metadata.container.tags}' <<<"$versions" >> "$listed"
  done
}

# What the versions tagged for good, or as one of the names given, are made of and signed with.
held() {
  local names queue digest signatures parts found
  declare -A seen=()
  names=$(printf '%s\n' "${@:2}" | jq -R . | jq -s .)
  mapfile -t queue < <(jq -r --argjson names "$names" 'select(any(.tags[];
    (test("^sha(-|256-)|[-.]main\\.[0-9]+$") | not) or IN($names[]))) | .digest' "$listed")
  while ((${#queue[@]})); do
    digest=${queue[0]}
    queue=("${queue[@]:1}")
    [[ -z "${seen[$digest]:-}" ]] || continue
    seen[$digest]=1
    echo "$digest"
    signatures=$(jq -r --arg tag "${digest/:/-}" 'select(any(.tags[]; . == $tag)) | .digest' "$listed")
    parts=$(docker buildx imagetools inspect --raw "$registry/$1@$digest" | jq -r '.manifests[]?.digest')
    mapfile -t found < <(printf '%s\n' "$signatures" "$parts" | grep .)
    queue+=("${found[@]}")
  done
}

doomed=()
# An image outlives the chart that names it by a day.
for package in charts/vauban:0 vauban:1 vauban-web:1; do
  name=${package%:*}
  versions="orgs/$(basename "$registry")/packages/container/${name//\//%2F}/versions"
  list "$versions"
  if [[ "$name" == charts/* ]]; then
    mapfile -t charts < <(jq -rs --argjson newest "$newest" '[.[].tags[] | select(test("[-.]main\\.[0-9]+$"))]
      | sort_by(split(".") | last | tonumber)[-$newest:][]' "$listed")
    kept=("${charts[@]}")
    images=()
    for chart in "${charts[@]}"; do
      image=$(helm show chart "oci://$registry/$name" --version "$chart" | sed -n 's/^appVersion: //p')
      images+=("$image" "$image-debug")
    done
  else
    kept=("${images[@]}")
  fi
  held=$(held "$name" "${kept[@]}")
  mapfile -t expired < <(jq -rs --arg held "$held" --argjson days "$((days + ${package#*:}))" '
    ($held | split("\n")) as $held | (now - $days * 86400) as $cutoff
    | map(select((.at | fromdateiso8601) < $cutoff and (.digest | IN($held[]) | not)))
    | sort_by((.tags | length) == 0, .at)[].id' "$listed")
  echo "→ $name: ${#expired[@]} of $(wc -l < "$listed") versions are of builds past their time"
  doomed+=("${expired[@]/#/$versions/}")
done
[[ "$delete" == true ]] || exit 0
refused=0
for version in "${doomed[@]:0:most}"; do
  gh api -X DELETE "$version" || refused=$((refused + 1))
  ((refused < 10)) || exit 1
  sleep 0.5
done
echo "→ $refused could not be deleted, and are left to the next run"
