#!/usr/bin/env bash
# The colour lint, against fixtures: each kind of literal colour fails it, tokens pass.
set -uo pipefail
here=$(dirname "$0")
failures=0

for fixture in "$here"/colours/violating/*; do
  if output=$("$here/colours.sh" "$fixture"); then
    echo "FAIL a literal colour passes: $(basename "$fixture")"; failures=$((failures + 1))
  elif ! grep -q "$(basename "$fixture")" <<<"$output"; then
    echo "FAIL the violation is not named: $(basename "$fixture")"; failures=$((failures + 1))
  else
    echo "ok   refuses $(basename "$fixture")"
  fi
done

if output=$("$here/colours.sh" "$here/colours/clean"); then
  echo "ok   passes token classes and colour keywords"
else
  echo "FAIL tokens are refused:"; echo "$output"; failures=$((failures + 1))
fi

exit $((failures > 0))
