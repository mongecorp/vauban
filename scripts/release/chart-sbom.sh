#!/usr/bin/env bash
# The SBOM of the chart that installs the images pushed under `tag`: the two, by digest.
# Usage: chart-sbom.sh <image tag> <chart version>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tag=$1 chart_version=$2

for name in vauban vauban-web; do
  image="$registry/$name"
  digest=$(digest_of "$image:$tag")
  jq -n --arg name "$image" --arg digest "$digest" --arg tag "$tag" '{
    type: "container", name: $name, version: $digest,
    purl: "pkg:oci/\($name | split("/") | last)@\($digest | @uri)?repository_url=\($name)&tag=\($tag)" }'
done | jq -s --arg version "$chart_version" '{
  bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
  metadata: { component: { type: "application", name: "vauban", version: $version } },
  components: . }'
