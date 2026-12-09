#!/usr/bin/env bash
# The durable store's specification against one S3 implementation.
# Usage: run.sh rustfs      — starts RustFS in a container, runs the suite, removes it
#        run.sh ceph        — the same with Ceph RGW
#        run.sh external    — against the endpoint and bucket VAUBAN_TEST_S3_* name, e.g. a cloud provider
# Garage runs on every commit, under `just test`.
set -euo pipefail

implementation=${1:?rustfs, ceph or external}
root="$(dirname "$0")/../.."

suite() {
  cargo test --manifest-path "$root/Cargo.toml" -p vauban-storage --test it s3_store::
}

create_bucket() {
  curl -sSf -o /dev/null --aws-sigv4 "aws:amz:$VAUBAN_TEST_S3_REGION:s3" \
    --user "$VAUBAN_TEST_S3_ACCESS_KEY_ID:$VAUBAN_TEST_S3_SECRET_ACCESS_KEY" \
    -X PUT "$VAUBAN_TEST_S3_ENDPOINT/$VAUBAN_TEST_S3_BUCKET"
}

# Retries for up to 30 seconds, then lets the last attempt fail loudly.
until_created() {
  for _ in $(seq 30); do create_bucket 2>/dev/null && return; sleep 1; done
  create_bucket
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
    VAUBAN_TEST_S3_ENDPOINT="http://$(docker port "$container" 9000/tcp | head -1)"
    export VAUBAN_TEST_S3_ENDPOINT
    # RustFS answers 503 for a moment after it listens.
    until_created
    ;;
  ceph)
    # RGW alone on its dbstore backend: the S3 front end Ceph serves, without a RADOS cluster.
    image=quay.io/ceph/ceph:v19.2.7@sha256:3fc0a79f1c671f0e75be24ba77a4ab32227e5ea080e16dfc0840a1dc6c30bf7e
    export VAUBAN_TEST_S3_REGION=us-east-1 VAUBAN_TEST_S3_BUCKET=vauban \
      VAUBAN_TEST_S3_ACCESS_KEY_ID=vaubantest VAUBAN_TEST_S3_SECRET_ACCESS_KEY=vaubantestsecret
    container=$(docker run -d --rm -p 127.0.0.1::7480 --entrypoint bash "$image" -c '
      mkdir -p /var/lib/ceph/radosgw /var/run/ceph
      printf "[client]\nrgw backend store = dbstore\nrgw config store = dbstore\n%s\n%s\n%s\n%s\n" \
        "dbstore db dir = /var/lib/ceph/radosgw" "rgw data = /var/lib/ceph/radosgw" \
        "run dir = /var/run/ceph" "rgw frontends = beast port=7480" >/etc/ceph/ceph.conf
      exec radosgw -d --no-mon-config -n client.rgw')
    trap 'docker stop "$container" >/dev/null' EXIT
    VAUBAN_TEST_S3_ENDPOINT="http://$(docker port "$container" 7480/tcp | head -1)"
    export VAUBAN_TEST_S3_ENDPOINT
    for _ in $(seq 30); do curl -s -o /dev/null "$VAUBAN_TEST_S3_ENDPOINT/" && break; sleep 1; done
    docker exec "$container" radosgw-admin -n client.rgw --no-mon-config user create --uid=vauban \
      --display-name=vauban --access-key="$VAUBAN_TEST_S3_ACCESS_KEY_ID" \
      --secret-key="$VAUBAN_TEST_S3_SECRET_ACCESS_KEY" >/dev/null
    until_created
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
