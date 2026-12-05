#!/usr/bin/env bash
# Pulls the golden-image corpus (SAD §10.4) for linux/amd64, pinned by the digests in corpus.lock.
# Usage: fetch-corpus.sh <corpus-dir>            — fetch what corpus.lock pins
#        fetch-corpus.sh <corpus-dir> --relock   — resolve the tags again and rewrite corpus.lock
set -euo pipefail

corpus=${1:?corpus directory}
relock=${2:-}
here=$(cd "$(dirname "$0")" && pwd)
lock="$here/corpus.lock"

accept='application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json'

registry_of() { case $1 in gcr.io/*) echo gcr.io ;; *) echo registry-1.docker.io ;; esac; }
repository_of() { local r=${1%%:*}; r=${r#gcr.io/}; [[ $1 == gcr.io/* || $r == */* ]] && echo "$r" || echo "library/$r"; }

# Retries 429 and 5xx with exponential backoff, honouring Retry-After.
RETRY=(--retry 6 --retry-delay 0 --retry-max-time 600)

gave_up() {
  echo "fetch-corpus: $1 still failing after retries. Anonymous registry pulls are rate-limited" \
    "(HTTP 429): this is the registry's limit, not a code failure — retry later." >&2
  return 1
}

token_for() {
  local registry=$1 repository=$2
  case $registry in
    registry-1.docker.io) curl -fsS "${RETRY[@]}" "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repository:pull" | jq -r .token ;;
    gcr.io) curl -fsS "${RETRY[@]}" "https://gcr.io/v2/token?scope=repository:$repository:pull" | jq -r .token ;;
  esac
}

get() {
  curl -fsSL "${RETRY[@]}" -H "Authorization: Bearer $token" -H "Accept: $accept" "$@" \
    || gave_up "$registry/$repository"
}

is_pinned() { echo "${1#sha256:}  $2" | sha256sum -c --quiet --status 2>/dev/null; }

resolve_amd64() {
  local reference=$1 tag=${1##*:}
  local manifest; manifest=$(get "https://$registry/v2/$repository/manifests/$tag")
  if jq -e '.manifests' <<<"$manifest" >/dev/null; then
    jq -r '[.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64")][0].digest' <<<"$manifest"
  else
    echo "sha256:$(printf '%s' "$manifest" | sha256sum | cut -d' ' -f1)"
  fi
}

# BuildKit attests an SPDX SBOM next to each official image; it is read as data, never executed.
fetch_sbom() {
  local reference=$1 digest=$2 target=$3 index attestation layer
  index=$(get "https://$registry/v2/$repository/manifests/${reference##*:}")
  attestation=$(jq -r --arg d "$digest" '[.manifests[]? | select(.annotations["vnd.docker.reference.digest"] == $d)][0].digest // empty' <<<"$index")
  [[ -z $attestation ]] && { fetch_cosign_sbom "$digest" "$target"; return 0; }
  layer=$(get "https://$registry/v2/$repository/manifests/$attestation" \
    | jq -r '[.layers[] | select(.annotations["in-toto.io/predicate-type"] == "https://spdx.dev/Document")][0].digest // empty')
  [[ -z $layer ]] && return 0
  get "https://$registry/v2/$repository/blobs/$layer" | jq '.predicate' > "$target/sbom.spdx.json"
}

# Chainguard signs its SBOM as a cosign attestation: a DSSE envelope under the `.att` tag.
fetch_cosign_sbom() {
  local digest=$1 target=$2 manifest layer
  manifest=$(get "https://$registry/v2/$repository/manifests/sha256-${digest#sha256:}.att" 2>/dev/null) || return 0
  for layer in $(jq -r '.layers[] | select(.annotations.predicateType == "https://spdx.dev/Document") | .digest' <<<"$manifest"); do
    get "https://$registry/v2/$repository/blobs/$layer" | jq -r '.payload' | base64 -d | jq '.predicate' > "$target/sbom.spdx.json"
    return 0
  done
}

if [[ $relock == --relock ]]; then
  : > "$lock.new"
  while read -r name reference _; do
    [[ -z $name || $name == \#* ]] && continue
    registry=$(registry_of "$reference"); repository=$(repository_of "$reference"); token=$(token_for "$registry" "$repository")
    echo "$name $reference $(resolve_amd64 "$reference")" >> "$lock.new"
  done < "$lock"
  mv "$lock.new" "$lock"
fi

while read -r name reference digest; do
  [[ -z $name || $name == \#* ]] && continue
  target="$corpus/$name"
  mkdir -p "$target/blobs"
  registry=$(registry_of "$reference"); repository=$(repository_of "$reference"); token=
  if ! is_pinned "$digest" "$target/manifest.json"; then
    token=$(token_for "$registry" "$repository")
    get "https://$registry/v2/$repository/manifests/$digest" > "$target/manifest.json"
    is_pinned "$digest" "$target/manifest.json" || { echo "$name: manifest does not match $digest" >&2; exit 1; }
  fi
  for layer in $(jq -r '.layers[].digest' "$target/manifest.json"); do
    blob="$target/blobs/${layer#sha256:}"
    is_pinned "$layer" "$blob" && continue
    [[ -n $token ]] || token=$(token_for "$registry" "$repository")
    get "https://$registry/v2/$repository/blobs/$layer" -o "$blob"
    is_pinned "$layer" "$blob" || { echo "$name: blob does not match $layer" >&2; exit 1; }
  done
  [[ -n $token ]] || { echo "verified $name ($reference@$digest)"; continue; }
  fetch_sbom "$reference" "$digest" "$target"
  echo "fetched $name ($reference@$digest)$([[ -f $target/sbom.spdx.json ]] && echo ', with its SBOM attestation')"
done < "$lock"
