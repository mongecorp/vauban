#!/usr/bin/env bash
# Writes the signed images the scenarios push, with no network: two Debian 12 images, Sigstore
# bundles from an authority made for this run alone and forgotten after it, so no private key is
# kept, and a SLSA provenance of the first image its signer attests. Run it again only to change
# what is signed, and keep the builder and source in step with SCENARIO_BUILD.
set -euo pipefail

cd "$(dirname "$0")/../../.."
into="$(pwd)/tests/scenarios/signatures"
# Everything here is written again together, the trusted root included.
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

signed=$(image signed amd64)
stranger=$(image signed-by-a-stranger amd64)
cargo test --quiet -p vauban-provenance --test airgap-fixtures -- \
  "$into" "$signed" "$stranger" \
  https://ci.specs.example/builder 'git+https://git.specs.example/app@refs/heads/main' >"$into/signer"

# The same provenance with its builder changed after it was signed, so its signature no longer
# verifies.
altered=$(jq -r .dsseEnvelope.payload "$into/provenance.bundle.json" | base64 -d |
  jq -c '.predicate.runDetails.builder.id = "https://ci.elsewhere.example/builder"' | base64 -w0)
jq --arg payload "$altered" '.dsseEnvelope.payload = $payload' "$into/provenance.bundle.json" \
  >"$into/altered-provenance.bundle.json"
