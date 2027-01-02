#!/usr/bin/env bash
# An LCOV report where each file is told once, under its own path: a test that includes a source
# file measures it under another, and the analysis keeps only the last record of a file.
# Usage: merged-coverage.sh <LCOV report>
set -euo pipefail

awk -F: '
  $1 == "SF" { file = $2; while (sub(/[^\/]+\/\.\.\//, "", file)) {}; if (file ~ /(^|\/)tests\//) file = "" }
  $1 == "DA" && file { split($2, told, ","); hits[file "," told[1]] += told[2] }
  END { for (line in hits) print line "," hits[line] }' "$1" |
  sort -t, -k1,1 -k2,2n |
  awk -F, '
    function ended() { if (file) printf "LF:%d\nLH:%d\nend_of_record\n", found, hit }
    $1 != file { ended(); file = $1; found = hit = 0; print "SF:" file }
    { print "DA:" $2 "," $3; found++; if ($3 > 0) hit++ }
    END { ended() }'
