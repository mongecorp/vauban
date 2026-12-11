#!/usr/bin/env bash
# The contrast check, against fixtures: legible tokens pass; a faint pair fails and is named,
# unless it is a recorded deviation; a pair fainter than its recorded deviation fails.
set -uo pipefail
here=$(dirname "$0")
fixtures="$here/fixtures"
failures=0

check() {
  node "$here/contrast.mjs" "$fixtures/$1.css" "$fixtures/pairs" "$2"
}

if output=$(check legible /dev/null); then
  echo "ok   passes tokens legible in both modes"
else
  echo "FAIL legible tokens are refused:"; echo "$output"; failures=$((failures + 1))
fi

if output=$(check faint-dark-text /dev/null); then
  echo "FAIL a faint pair passes"; failures=$((failures + 1))
elif ! grep -q "dark.*foreground.*background" <<<"$output"; then
  echo "FAIL the faint pair is not named:"; echo "$output"; failures=$((failures + 1))
else
  echo "ok   refuses a faint pair, naming its mode and tokens"
fi

if output=$(check faint-dark-text "$fixtures/faint-dark-text.deviations"); then
  echo "ok   passes a faint pair recorded as a deviation at its ratio"
else
  echo "FAIL a recorded deviation is refused:"; echo "$output"; failures=$((failures + 1))
fi

if output=$(check faint-dark-text "$fixtures/fainter-dark-text.deviations"); then
  echo "FAIL a pair fainter than its recorded deviation passes"; failures=$((failures + 1))
else
  echo "ok   refuses a pair fainter than its recorded deviation"
fi

if output=$(check light-only-in-dark /dev/null); then
  echo "FAIL a pair dark mode leaves to its light value passes"; failures=$((failures + 1))
elif ! grep -q "dark.*foreground" <<<"$output"; then
  echo "FAIL the token dark mode lacks is not named:"; echo "$output"; failures=$((failures + 1))
else
  echo "ok   refuses a pair whose token dark mode leaves to its light value, naming it"
fi

exit $((failures > 0))
