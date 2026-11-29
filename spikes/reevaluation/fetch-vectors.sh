#!/usr/bin/env bash
# Fetches the published version-ordering vectors (osv-scanner v1.9.2, Apache-2.0), checksum-pinned.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/vectors"
source=https://raw.githubusercontent.com/google/osv-scanner/v1.9.2/internal/semantic/fixtures
while read -r _ file; do
  [[ -f $here/vectors/$file ]] || curl -fsSL "$source/$file" -o "$here/vectors/$file"
done < "$here/vectors.sha256"
(cd "$here/vectors" && sha256sum --check --quiet ../vectors.sha256)
