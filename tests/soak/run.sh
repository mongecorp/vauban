#!/usr/bin/env bash
# The read cache never pages anyone: push and pull without pause for a while,
# check every byte pulled, then — given a namespace — that no serve pod ended or restarted.
# Usage: run.sh <registry-url> <seconds> [namespace]
#   VAUBAN_SOAK_PRINCIPAL, VAUBAN_SOAK_TOKEN   a principal allowed to push, and a token of theirs
#   VAUBAN_SOAK_REPOSITORY                     soak by default
#   VAUBAN_SOAK_BLOB_SIZE                      bytes per layer, 4 MiB by default
set -euo pipefail

base=${1:?the registry URL, e.g. https://vauban.example}
seconds=${2:?how many seconds to soak for}
namespace=${3:-}
principal=${VAUBAN_SOAK_PRINCIPAL:?a principal allowed to push to the repository}
secret=${VAUBAN_SOAK_TOKEN:?a token of that principal}
repository=${VAUBAN_SOAK_REPOSITORY:-soak}
blob_size=${VAUBAN_SOAK_BLOB_SIZE:-$((4 * 1024 * 1024))}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pushed=()
rounds=0
failures=0

bearer() {
  curl -sSf -u "$principal:$secret" "$base/v2/token" | jq -r .token
}

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

push_blob() {
  local file=$1 digest
  digest="sha256:$(sha256_of "$file")"
  curl -sSf -o /dev/null -H "authorization: Bearer $token" -H "content-type: application/octet-stream" \
    --data-binary "@$file" "$base/v2/$repository/blobs/uploads/?digest=$digest"
  echo "$digest"
}

push_round() {
  local layer=$work/layer config=$work/config manifest=$work/manifest layer_digest config_digest
  head -c "$blob_size" /dev/urandom >"$layer"
  printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"round":%d}' \
    "$rounds" >"$config"
  layer_digest=$(push_blob "$layer")
  config_digest=$(push_blob "$config")
  jq -n --arg config "$config_digest" --argjson config_size "$(stat -c %s "$config")" \
    --arg layer "$layer_digest" --argjson layer_size "$blob_size" '{
      schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: {mediaType: "application/vnd.oci.image.config.v1+json", digest: $config, size: $config_size},
      layers: [{mediaType: "application/vnd.oci.image.layer.v1.tar", digest: $layer, size: $layer_size}]
    }' >"$manifest"
  curl -sSf -o /dev/null -X PUT -H "authorization: Bearer $token" \
    -H "content-type: application/vnd.oci.image.manifest.v1+json" --data-binary "@$manifest" \
    "$base/v2/$repository/manifests/round-$rounds"
  pushed+=("$layer_digest")
}

pull_checked() {
  local digest=$1 pulled=$work/pulled
  if ! curl -sSf -o "$pulled" -H "authorization: Bearer $token" "$base/v2/$repository/blobs/$digest" ||
    [[ "sha256:$(sha256_of "$pulled")" != "$digest" ]]; then
    echo "FAIL $digest did not come back as pushed"; failures=$((failures + 1))
  fi
}

serve_pods() {
  kubectl -n "$namespace" get pods -l app.kubernetes.io/component=serve -o json
}

# An evicted pod stays listed until it is deleted, where its event expires within the hour. One that
# stopped cleanly when evicted is listed as succeeded, with no reason.
stopped_pods() {
  serve_pods | jq -c '[.items[] | select(.metadata.deletionTimestamp == null)
    | select(.status.phase == ("Failed", "Succeeded")) | .metadata.name]'
}

restarts_by_pod() {
  serve_pods | jq -c '[.items[] | {(.metadata.uid): (.status.containerStatuses[0].restartCount // 0)}] | add // {}'
}

if [[ -n $namespace ]]; then
  restarts_before=$(restarts_by_pod)
  stopped_before=$(stopped_pods)
fi

token=$(bearer)
minted=$SECONDS
end=$((SECONDS + seconds))
while ((SECONDS < end)); do
  if ((SECONDS - minted > 120)); then token=$(bearer); minted=$SECONDS; fi
  push_round
  pull_checked "${pushed[-1]}"
  pull_checked "${pushed[RANDOM % ${#pushed[@]}]}"
  rounds=$((rounds + 1))
done
echo "     $rounds rounds of $blob_size-byte layers, every pull checked by digest"

if [[ -n $namespace ]]; then
  stopped=$(stopped_pods | jq --argjson before "$stopped_before" '. - $before | length')
  restarts=$(restarts_by_pod | jq --argjson before "$restarts_before" \
    '[to_entries[] | .value - ($before[.key] // 0) | select(. > 0)] | add // 0')
  if ((stopped > 0)); then echo "FAIL $stopped serve pods stopped for good"; failures=$((failures + 1)); fi
  if ((restarts > 0)); then echo "FAIL serve restarted $restarts times"; failures=$((failures + 1)); fi
fi

((failures == 0)) && echo "soak: pass"
exit $((failures > 0))
