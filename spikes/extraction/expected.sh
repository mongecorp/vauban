#!/usr/bin/env bash
# Establishes each image's expected component set without the extractor and without running
# anything the image ships: dpkg-query and rpm from the host read the package database files,
# and apk images are taken from their signed SPDX attestation.
# Usage: expected.sh <corpus-dir>   — writes expected/<name>.tsv
set -euo pipefail

corpus=${1:?corpus directory}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/expected"

databases=(var/lib/dpkg/status 'var/lib/dpkg/status.d/*' 'usr/lib/sysimage/rpm/*' 'var/lib/rpm/*' lib/apk/db/installed usr/lib/apk/db/installed)

unpack_databases() {
  local image=$1 root=$2 patterns=()
  for path in "${databases[@]}"; do patterns+=("$path" "./$path"); done
  for layer in $(jq -r '.layers[].digest' "$image/manifest.json"); do
    tar -xf "$image/blobs/${layer#sha256:}" -C "$root" --no-same-owner --wildcards "${patterns[@]}" 2>/dev/null || true
  done
}

dpkg_installed() {
  dpkg-query --admindir="$1" -W -f '${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n' \
    | awk -F'\t' '$1 == "installed" { print "deb\t" $2 "\t" $3 "\t" $4 }'
}

# docker-scout also lists each origin (source) package, as containing its binaries' files.
# An origin is dropped only when the database names it as an origin (o:) and never as installed (P:).
origins_only() {
  local installed=$1
  [[ -f $installed ]] || return 0
  LC_ALL=C comm -23 <(sed -n 's/^o://p' "$installed" | LC_ALL=C sort -u) <(sed -n 's/^P://p' "$installed" | LC_ALL=C sort -u)
}

apk_from_sbom() {
  local excluded; excluded=$(origins_only "$2" | paste -sd'|')
  jq -r '.packages[].externalRefs[]? | select(.referenceType == "purl") | .referenceLocator
         | select(startswith("pkg:apk/"))' "$1" \
    | sed -E -e 's|^pkg:apk/[^/]+/([^@]+)@([^?]+)\?(.*&)?arch=([^&]+).*$|apk\t\1\t\2\t\4|' \
             -e 's|^pkg:apk/[^/]+/([^@]+)@([^?]+)(\?.*)?$|apk\t\1\t\2\t-|' \
    | python3 -c 'import sys, urllib.parse; [print(urllib.parse.unquote(l), end="") for l in sys.stdin]' \
    | awk -F'\t' -v excluded="^($excluded)$" 'excluded == "^()$" || $2 !~ excluded'
}

for image in "$corpus"/*/; do
  name=$(basename "$image")
  root=$(mktemp -d)
  unpack_databases "$image" "$root"
  rpm_db=$(ls -d "$root"/usr/lib/sysimage/rpm "$root"/var/lib/rpm 2>/dev/null | head -1 || true)
  {
    if [[ -f $root/var/lib/dpkg/status ]]; then
      dpkg_installed "$root/var/lib/dpkg"
    elif [[ -d $root/var/lib/dpkg/status.d ]]; then
      admin=$(mktemp -d)
      for control in "$root"/var/lib/dpkg/status.d/*; do
        [[ $control == *.md5sums ]] && continue
        sed '/^$/d' "$control"
        grep -q '^Status:' "$control" || echo "Status: install ok installed"
        echo
      done > "$admin/status"
      dpkg_installed "$admin"
    elif [[ -f $image/sbom.spdx.json ]] && grep -q 'pkg:apk/' "$image/sbom.spdx.json"; then
      apk_from_sbom "$image/sbom.spdx.json" "$(ls "$root"/lib/apk/db/installed "$root"/usr/lib/apk/db/installed 2>/dev/null | head -1)"
    elif [[ -n $rpm_db && ( -f $rpm_db/rpmdb.sqlite || -f $rpm_db/Packages.db ) ]]; then
      rpm --dbpath "$rpm_db" -qa --qf 'rpm\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'
    fi
  } | LC_ALL=C sort -u > "$here/expected/$name.tsv"
  echo "$name: $(wc -l < "$here/expected/$name.tsv") components"
  rm -rf "$root"
done
