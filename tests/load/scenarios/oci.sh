# shellcheck shell=bash disable=SC2154 # run.sh sets what every scenario reads
# A CI job pulls its base image through a remote repository, then pushes the image it built.

# What Docker downloads and uploads at once.
OCI_DOWNLOADS_AT_ONCE=3
OCI_UPLOADS_AT_ONCE=5
# What a build adds over its base image.
OCI_BUILT_LAYER_SIZES=(20000000 10000000 5000000 1000000 1000000)
OCI_MANIFEST="application/vnd.oci.image.manifest.v1+json"

oci_repositories() {
  echo "load/images-$1=$UPSTREAM;read=$PRINCIPAL"
  echo "load/built;read=$PRINCIPAL;write=$PRINCIPAL"
}

oci_job() {
  local base=$1 step=$2 job=$3 image=base files digest
  if is_own "${job##*-}"; then image+=-of-$job; fi
  files=$(mktemp -d -p "$work")
  local bearer base_image="$base/v2/load/images-$step/$image" built="$base/v2/load/built"
  bearer="authorization: Bearer $(curl -sf -u "$PRINCIPAL:$token" "$base/v2/token" | jq -r .token)"
  requests -H "$bearer" -H "accept: $OCI_MANIFEST" -o "$files/manifest" "$base_image/manifests/latest"
  jq -r '.config.digest, .layers[].digest' "$files/manifest" |
    while read -r digest; do printf 'url = "%s/blobs/%s"\noutput = "/dev/null"\n' "$base_image" "$digest"; done |
    requests --parallel --parallel-immediate --parallel-max "$OCI_DOWNLOADS_AT_ONCE" -H "$bearer" --config -

  local layer blobs=()
  echo '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}' >"$files/config"
  blobs+=("$(blob_of "$files/config" application/vnd.oci.image.config.v1+json)")
  for layer in "${!OCI_BUILT_LAYER_SIZES[@]}"; do
    head -c "${OCI_BUILT_LAYER_SIZES[layer]}" /dev/urandom >"$files/layer-$layer"
    blobs+=("$(blob_of "$files/layer-$layer" application/vnd.oci.image.layer.v1.tar)")
  done
  export -f requests
  export SLOWEST_REQUEST_SECONDS
  printf '%s\n' "${blobs[@]}" | jq -r '"\(.file) \(.digest)"' |
    xargs -P "$OCI_UPLOADS_AT_ONCE" -L 1 bash -c 'requests -H "$1" -H "content-type: application/octet-stream" \
      --data-binary "@$3" -o /dev/null "$2/blobs/uploads/?digest=$4"' push "$bearer" "$built"
  printf '%s\n' "${blobs[@]}" | jq -s --arg type "$OCI_MANIFEST" \
    'map(del(.file)) | {schemaVersion: 2, mediaType: $type, config: .[0], layers: .[1:]}' >"$files/built"
  requests -H "$bearer" -H "content-type: $OCI_MANIFEST" -X PUT --data-binary "@$files/built" -o /dev/null \
    "$built/manifests/job-$(sha256sum "$files/built" | cut -c1-12)"
  rm -rf "$files"
}

# A file as a manifest lists it, and where it is.
blob_of() {
  jq -nc --arg file "$1" --arg type "$2" --arg digest "sha256:$(sha256sum "$1" | cut -d' ' -f1)" \
    --argjson size "$(stat -c %s "$1")" '{$file, mediaType: $type, $digest, $size}'
}
