#!/usr/bin/env bash
# The Grafana dashboard asks only for metrics Vauban exports, and asks for each of them; its failures
# read 0 when nothing fails, and are missing only when the metrics are; a read cache nothing uses is
# not said to be in use.
set -euo pipefail

cd "$(dirname "$0")/../.."

# A histogram's series carry its name and a suffix.
metrics() { grep -oE 'vauban_[a-z_]+' | sed -E 's/^(vauban_[a-z_]+_duration_seconds)_(bucket|sum|count)$/\1/' | sort -u; }
asked() {
  jq -r '.. | .expr? // empty' observability/grafana-dashboard.json | metrics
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
  "$(jq -r '.. | select(.gridPos? and .type != "row" and (.description // "") == "") | .title' observability/grafana-dashboard.json)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
jq '{ groups: [{ name: "panels", rules: [
    .. | select(.title? | IN("Failures", "Share of requests failing", "Requests failing", "Requests failed",
        "Read cache", "Cache bypassed"))
    | { record: ("panel:" + (.title | ascii_downcase | gsub(" "; "_"))),
        expr: (.targets[0].expr | gsub("\\$job"; "registry/vauban") | gsub("\\$__rate_interval"; "4m")) }
  ] }] }' observability/grafana-dashboard.json > "$work/panels.yaml"
cp tests/chart/dashboard.yaml "$work/dashboard.yaml"
chmod -R a+rX "$work"
docker run --rm --network none -v "$work:/work:ro" --entrypoint promtool "$(just pulled prometheus)" \
  test rules /work/dashboard.yaml || failures=$((failures + 1))

exit $((failures > 0))
