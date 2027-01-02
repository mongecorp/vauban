# shellcheck shell=bash disable=SC2154 # run.sh sets what every scenario reads
# A CI job fetches every crate of a large workspace from a remote Cargo repository: it reads the index
# file of each, then downloads them.

# What Cargo asks for at once over HTTP/2: two connections, of a hundred requests each.
CARGO_DOWNLOADS_AT_ONCE=200

cargo_repositories() { echo "load/cargo-$1=$UPSTREAM;ecosystem=cargo;read=$PRINCIPAL"; }

cargo_job() {
  local base=$1/cargo/load/cargo-$2 job=$3 path crate
  for path in cr/at/%s api/v1/crates/%s/1.0.0/download; do
    for crate in "$work"/upstream/crate-*.crate; do
      crate=${crate##*/} crate=${crate%-1.0.0.crate}
      if is_own "${crate##*-}"; then crate+=-of-$job; fi
      printf 'url = "%s/%s"\noutput = "/dev/null"\n' "$base" "${path/\%s/$crate}"
    done | requests --parallel --parallel-immediate --parallel-max "$CARGO_DOWNLOADS_AT_ONCE" \
      -H "authorization: $token" --config -
  done
}
