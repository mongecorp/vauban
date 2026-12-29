#!/usr/bin/env bash
# The share of lines the tests reach, for each context and part, as a Markdown table.
# Usage: coverage-summary.sh <LCOV report>...
set -euo pipefail

for report in "$@"; do
  grep -q '^SF:' "$report" || { echo "$report measured nothing" >&2; exit 1; }
done
row='{ printf "| %s | %.1f%% | %d of %d |\n", $1, 100 * $2 / $3, $2, $3 }'
parts=$(awk -F: '
  $1 == "SF" { split($2, path, "/"); part = path[1] == "web" ? "web" : path[2] ~ /^vauban/ ? path[2] : path[3] }
  $1 == "LF" { found[part] += $2 }
  $1 == "LH" { hit[part] += $2 }
  END { for (part in found) if (found[part]) print part, hit[part], found[part] }' "$@" | sort)
printf '### Lines the tests reach\n\n| Part | Covered | Lines |\n| --- | --- | --- |\n'
awk "$row" <<<"$parts"
awk '{ hit += $2; found += $3 } END { print "**all**", hit, found }' <<<"$parts" | awk "$row"
