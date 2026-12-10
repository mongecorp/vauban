#!/usr/bin/env bash
# The contrast check, against fixtures: legible tokens pass, a faint pair fails and is named.
set -uo pipefail
here=$(dirname "$0")
failures=0
pairs="foreground:background:4.5"

if output=$(node "$here/contrast.mjs" "$here/fixtures/legible.css" "$pairs"); then
  echo "ok   passes tokens legible in both modes"
else
  echo "FAIL legible tokens are refused:"; echo "$output"; failures=$((failures + 1))
fi

if output=$(node "$here/contrast.mjs" "$here/fixtures/faint-dark-text.css" "$pairs"); then
  echo "FAIL a faint pair passes"; failures=$((failures + 1))
elif ! grep -q "dark.*foreground.*background" <<<"$output"; then
  echo "FAIL the faint pair is not named:"; echo "$output"; failures=$((failures + 1))
else
  echo "ok   refuses a faint pair, naming its mode and tokens"
fi

exit $((failures > 0))
