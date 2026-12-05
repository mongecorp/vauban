#!/usr/bin/env bash
# The durable store's specification against one S3 implementation (VFR-5, V7).
# Usage: run.sh rustfs      — starts RustFS in a container, runs the suite, removes it
#        run.sh external    — against the endpoint and bucket VAUBAN_TEST_S3_* name, e.g. a cloud provider
# Garage runs on every commit, under `just test`.
set -euo pipefail

implementation=${1:?rustfs or external}
root="$(dirname "$0")/../.."

suite() {
  cargo test --manifest-path "$root/Cargo.toml" -p vauban-storage --test s3_store
}

case $implementation in
  rustfs)
    image=rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c
    export VAUBAN_TEST_S3_REGION=us-east-1 VAUBAN_TEST_S3_BUCKET=vauban \
      VAUBAN_TEST_S3_ACCESS_KEY_ID=vaubantest VAUBAN_TEST_S3_SECRET_ACCESS_KEY=vaubantestsecret
    container=$(docker run -d --rm -p 127.0.0.1::9000 \
      -e RUSTFS_ACCESS_KEY="$VAUBAN_TEST_S3_ACCESS_KEY_ID" \
      -e RUSTFS_SECRET_KEY="$VAUBAN_TEST_S3_SECRET_ACCESS_KEY" "$image")
    trap 'docker stop "$container" >/dev/null' EXIT
    export VAUBAN_TEST_S3_ENDPOINT="http://$(docker port "$container" 9000/tcp | head -1)"
    create_bucket() {
      curl -sSf -o /dev/null --aws-sigv4 "aws:amz:$VAUBAN_TEST_S3_REGION:s3" \
        --user "$VAUBAN_TEST_S3_ACCESS_KEY_ID:$VAUBAN_TEST_S3_SECRET_ACCESS_KEY" \
        -X PUT "$VAUBAN_TEST_S3_ENDPOINT/$VAUBAN_TEST_S3_BUCKET"
    }
    # RustFS answers 503 for a moment after it listens.
    created=false
    for _ in $(seq 30); do create_bucket 2>/dev/null && { created=true; break; }; sleep 1; done
    $created || create_bucket
    ;;
  external)
    for name in ENDPOINT REGION BUCKET ACCESS_KEY_ID SECRET_ACCESS_KEY; do
      variable="VAUBAN_TEST_S3_$name"
      [[ -n ${!variable:-} ]] || { echo "$variable must name the store to test"; exit 2; }
    done
    ;;
  *)
    echo "unknown implementation: $implementation"; exit 2 ;;
esac

suite
