#!/usr/bin/env bash
# Builds this tree's images, then pushes the chart, each signed and verified offline before the next.
# Usage: promote.sh <image tag> <chart version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1 chart_version=$2

"$release/images.sh" "$tag" "$chart_version"
just web-check "$registry/vauban-web:$tag"
helm package deploy/chart/vauban --version "$chart_version" --app-version "$tag" --destination dist
"$release/versions-agree.sh" "$tag" "dist/vauban-$chart_version.tgz"
for name in vauban vauban-web; do just bare-check "$registry/$name:$tag"; done
for image in "$registry"/vauban{,-web}:"$tag"{,-debug}; do
  "$release/sign.sh" "$image"
  "$release/attest-provenance.sh" "$image"
  "$release/verify.sh" "$image"
done
chart="$registry/charts/vauban:$chart_version"
"$release/push-chart.sh" "dist/vauban-$chart_version.tgz" "$chart"
sbom="dist/vauban-$chart_version.cdx.json"
"$release/chart-sbom.sh" "$tag" "$chart_version" > "$sbom"
"$release/sign.sh" "$chart" "sbom:$sbom"
"$release/attest-provenance.sh" "$chart"
"$release/verify.sh" "$chart"
