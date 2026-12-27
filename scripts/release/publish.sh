#!/usr/bin/env bash
# Main's build, under its commit.
# Usage: publish.sh <build number>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
build_number=$1

version="$(helm show chart deploy/chart/vauban | sed -n 's/^version: //p')"
"$release/promote.sh" "sha-$(git rev-parse --short=12 HEAD)" "$version-main.$build_number"
