#!/usr/bin/env bash
# When the chart's alerts fire and when they stop, on recorded series, by Prometheus's own tester.
set -euo pipefail

cd "$(dirname "$0")/../.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
helm template vauban deploy/chart/vauban --namespace registry --values deploy/chart/lint-values.yaml \
  | yq 'select(.kind == "PrometheusRule") | .spec' > "$work/rules.yaml"
cp tests/chart/alerts.yaml "$work/alerts.yaml"
chmod -R a+rX "$work"

docker run --rm --network none -v "$work:/work:ro" --entrypoint promtool "$(just pulled prometheus)" \
  test rules /work/alerts.yaml
