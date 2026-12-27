#!/usr/bin/env bash
# Each advisory or yanked release a cargo deny report flags, and whether main's lock already holds that version.
# Usage: advisory-summary.sh <report> <main's Cargo.lock>
set -euo pipefail
report=$1 main_lock=$2

flagged=$(jq -r 'select(.type == "diagnostic") | .fields
  | select(.code | IN("vulnerability", "unsound", "unmaintained", "notice", "yanked"))
  | [.code, (.advisory.id // "-"), .graphs[0].Krate.name, .graphs[0].Krate.version] | @tsv' "$report" | sort -u)
[[ -n "$flagged" ]] || exit 0
held=$(cat "$main_lock")
echo "### cargo deny flags these crate versions"
while IFS=$'\t' read -r code advisory name version; do
  if awk -v name="$name" -v version="$version" \
      '$0 == "name = \"" name "\"" { getline; if ($0 == "version = \"" version "\"") found = 1 } END { exit !found }' \
      <<<"$held"; then
    whose="already on main: the advisory database's news, not this diff; bump it in its own pull request"
  else
    whose="added by this branch"
  fi
  [[ "$advisory" == - ]] && advisory=""
  echo "- ${code}${advisory:+ ${advisory}}: ${name} ${version}, ${whose}"
done <<<"$flagged"
