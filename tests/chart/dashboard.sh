#!/usr/bin/env bash
# The dashboard the chart ships asks only for metrics Vauban exports, and asks for each of them.
set -euo pipefail

cd "$(dirname "$0")/../.."

# A histogram's series carry its name and a suffix.
metrics() { grep -oE 'vauban_[a-z_]+' | sed -E 's/^(vauban_[a-z_]+_duration_seconds)_(bucket|sum|count)$/\1/' | sort -u; }
asked() {
  jq -r '.. | .expr? // empty' deploy/chart/vauban/dashboards/vauban.json | metrics
}
exported() {
  grep -rhoE --include='*.rs' --exclude-dir=tests '"vauban_[a-z]+_[a-z_]+"' crates/contexts crates/adapters crates/shared/vauban-outbox \
    crates/vauban/src/dependency_checks.rs |
    metrics | grep -vE '^vauban_(example_total|storage)'
}

failures=0
expect_none() {
  if [[ -z $2 ]]; then echo "ok   $1"; else echo "FAIL $1: "$2; failures=$((failures + 1)); fi
}

expect_none "every metric the dashboard asks for is exported" "$(comm -23 <(asked) <(exported))"
expect_none "every metric exported is on the dashboard" "$(comm -13 <(asked) <(exported))"
expect_none "every panel says what it shows" \
  "$(jq -r '.. | select(.gridPos? and .type != "row" and (.description // "") == "") | .title' deploy/chart/vauban/dashboards/vauban.json)"

exit $((failures > 0))
