#!/usr/bin/env bash
# Main's build, under its commit.
# Usage: publish.sh <build number>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
build_number=$1

version="$(sed -n 's/^version: //p' deploy/chart/vauban/Chart.yaml)"
last=$(last_released)
if [[ "$last" == "v$version-"* ]]; then build="${last#v}.main.$build_number"; else build="$version-main.$build_number"; fi
"$release/promote.sh" "sha-$(git rev-parse --short=12 HEAD)" "$build"
