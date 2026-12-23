#!/usr/bin/env bash
# Writes the signed images the scenarios push, with no network: three Debian 12 images, a
# multi-platform index over two of them, and Sigstore bundles from an authority made for this run
# alone and forgotten after it, so no private key is kept. Run it again only to change what is signed.
set -euo pipefail

cd "$(dirname "$0")/../../.."
into="$(pwd)/tests/scenarios/signatures"
rm -rf "$into/blobs" "$into"/*.json "$into/signer"
mkdir -p "$into/blobs"

# Stores `content` from stdin as a blob, named by its digest; answers that digest.
blob() {
  local file digest
  file=$(mktemp)
  cat >"$file"
  digest="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
  mv "$file" "$into/blobs/${digest#sha256:}"
  echo "$digest"
}
size() { stat -c %s "$into/blobs/${1#sha256:}"; }

# A Debian 12 image for `architecture`, its layer told apart by `name`: answers its manifest's file.
image() {
  local name=$1 architecture=$2 root layer config
  root=$(mktemp -d)
  mkdir -p "$root/etc" "$root/var/lib/dpkg"
  printf 'ID=debian\nVERSION_ID="12"\n' >"$root/etc/os-release"
  printf 'Package: scenarios-clean-lib\nStatus: install ok installed\nVersion: 1.0\n' >"$root/var/lib/dpkg/status"
  echo "$name" >"$root/etc/scenario"
  layer=$(tar -C "$root" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - etc var | blob)
  rm -rf "$root"
  config=$(jq -cn --arg architecture "$architecture" --arg layer "$layer" \
    '{architecture: $architecture, os: "linux", rootfs: {type: "layers", diff_ids: [$layer]}}' | blob)
  jq -cn --arg config "$config" --argjson config_size "$(size "$config")" \
    --arg layer "$layer" --argjson layer_size "$(size "$layer")" '{
      schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: {mediaType: "application/vnd.oci.image.config.v1+json", digest: $config, size: $config_size},
      layers: [{mediaType: "application/vnd.oci.image.layer.v1.tar", digest: $layer, size: $layer_size}]
    }' >"$into/$name.manifest.json"
  echo "$into/$name.manifest.json"
}
digest_of() { echo "sha256:$(sha256sum "$1" | cut -d' ' -f1)"; }

signed=$(image signed amd64)
stranger=$(image signed-by-a-stranger amd64)
amd64=$(image index-amd64 amd64)
arm64=$(image index-arm64 arm64)
jq -cn --arg amd64 "$(digest_of "$amd64")" --argjson amd64_size "$(stat -c %s "$amd64")" \
  --arg arm64 "$(digest_of "$arm64")" --argjson arm64_size "$(stat -c %s "$arm64")" '{
    schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: [
      {mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $amd64, size: $amd64_size,
       platform: {os: "linux", architecture: "amd64"}},
      {mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $arm64, size: $arm64_size,
       platform: {os: "linux", architecture: "arm64"}}
    ]
  }' >"$into/index.manifest.json"

cargo test --quiet -p vauban-provenance --test airgap-fixtures -- \
  "$into" "$signed" "$stranger" "$into/index.manifest.json" >"$into/signer"
