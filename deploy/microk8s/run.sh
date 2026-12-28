#!/usr/bin/env bash
# This tree on a MicroK8s of this machine, installed and started if it is not, for QA and load by hand.
# Usage: run.sh up [helm arguments] | down | soak <seconds> [clients]
#   VAUBAN_PORT   the port of this machine it answers on, 8280 by default; localhost alone reaches it
set -euo pipefail

cd "$(dirname "$0")/../.."

namespace=vauban-local
port=${VAUBAN_PORT:-8280}
address="http://localhost:$port"

# Without root where this session may read the cluster's credentials, through sudo elsewhere.
in_cluster() {
  if [[ -r /var/snap/microk8s/current/credentials/client.config ]]; then command microk8s "$@"; else sudo microk8s "$@"; fi
}
kubectl() { in_cluster kubectl "$@"; }
k() { kubectl --namespace "$namespace" "$@"; }

require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { echo "$tool is needed, and is not installed" >&2; exit 1; }
  done
}

start_cluster() {
  if ! command -v microk8s >/dev/null; then
    echo "→ installing MicroK8s"
    sudo snap install microk8s --classic
  fi
  if [[ $(in_cluster status || true) != "microk8s is running"* ]]; then
    echo "→ starting MicroK8s"
    sudo microk8s start
  fi
  in_cluster status --wait-ready --timeout 300 >/dev/null
  local addon
  for addon in dns hostpath-storage; do
    [[ $(in_cluster status --addon "$addon") == enabled ]] || sudo microk8s enable "$addon"
  done
}

build_images() {
  local name context
  for name in vauban vauban-web; do
    if [[ $name == vauban ]]; then context=.; else context=web; fi
    docker buildx build --load --provenance=false --tag "localhost/$name:built" \
      --build-context contract=contract/ts "$context"
  done
  tag=$(docker image inspect --format '{{.Id}}' localhost/vauban:built localhost/vauban-web:built | sha256sum | cut -c1-12)
}

import_images() {
  local name held
  held=$(in_cluster ctr image ls -q)
  for name in vauban vauban-web; do
    grep -qxF "localhost/$name:$tag" <<<"$held" && continue
    docker tag "localhost/$name:built" "localhost/$name:$tag"
    docker save "localhost/$name:$tag" | in_cluster ctr image import - >/dev/null
    docker rmi "localhost/$name:$tag" >/dev/null
  done
}

secret() {
  local name=$1
  shift
  k get secret "$name" >/dev/null 2>&1 || k create secret generic "$name" "$@"
}

# PostgreSQL and Garage take deploy/local's development values: only the cluster reaches them.
create_secrets() {
  local database='postgres:5432/vauban?sslmode=disable'
  secret vauban-db-migration --from-literal=uri="postgres://vauban_migration:migration_pw@$database"
  secret vauban-db-app --from-literal=uri="postgres://vauban_app:app_pw@$database"
  secret vauban-db-audit --from-literal=uri="postgres://vauban_audit_writer:audit_pw@$database"
  secret vauban-s3 --from-literal=access-key-id="$(just --evaluate VAUBAN_S3_ACCESS_KEY_ID)" \
    --from-literal=secret-access-key="$(just --evaluate VAUBAN_S3_SECRET_ACCESS_KEY)"
  secret vauban-bootstrap --from-literal=name=operator --from-literal=password="$(openssl rand -hex 12)"
  secret vauban-totp-keys --from-literal=keys="local=$(openssl rand -base64 32)"
  secret vauban-token-signing --from-literal=keys="local=$(openssl rand -base64 32)"
}

configmap() {
  k create configmap "$1" --from-file="$2" --dry-run=client --output yaml | k apply --filename -
}

# A manifest of this directory, with the images and the port it leaves out.
apply() {
  sed -e "s|POSTGRES_IMAGE|$(just image postgres)|" -e "s|GARAGE_IMAGE|$(just image garage)|" \
    -e "s|WEB_IMAGE|localhost/vauban-web:$tag|" -e "s|EDGE_PORT|$port|" "deploy/microk8s/$1" | k apply --filename -
}

password() { k get secret vauban-bootstrap --output jsonpath='{.data.password}' | base64 -d; }

up() {
  require snap docker just openssl curl
  start_cluster
  echo "→ building the images; the first time takes about ten minutes"
  build_images
  import_images

  echo "→ PostgreSQL and Garage"
  kubectl get namespace "$namespace" >/dev/null 2>&1 || kubectl create namespace "$namespace"
  create_secrets
  configmap postgres-roles deploy/local/initdb/01-roles.sql
  configmap garage deploy/local/garage.toml
  apply services.yaml
  k rollout status deployment/postgres --timeout=5m
  k rollout status deployment/garage --timeout=5m

  echo "→ Vauban"
  in_cluster helm3 upgrade --install vauban deploy/chart/vauban --namespace "$namespace" \
    --values deploy/chart/vauban/examples/first-install.yaml --values deploy/microk8s/values.yaml \
    --set image.tag="$tag" "$@" --wait --timeout 10m >/dev/null ||
    { k get pods; k logs job/vauban-migrate --tail=30 || true; exit 1; }
  apply edge.yaml
  k rollout status deployment/edge --timeout=2m
  curl -fsS -o /dev/null --retry 30 --retry-all-errors --retry-delay 1 "$address/api"
  k get job first-advisories >/dev/null 2>&1 || k create job first-advisories --from=cronjob/vauban-maintain

  echo "Sign in at $address as operator, with the password $(password)"
  echo "The first advisories take a few minutes: until job/first-advisories ends, nothing is found."
}

down() { kubectl delete namespace "$namespace" --ignore-not-found; }

soak() {
  local seconds=${1:?how many seconds to soak for} clients=${2:-1} session failures=0 soaking=() client
  require curl jq
  session=$(mktemp)
  local asked=(curl -fsS -b "$session" -c "$session" -H "Origin: $address" -H 'Content-Type: application/json' --data @-)
  jq -n --arg password "$(password)" '{name: "operator", $password}' | "${asked[@]}" -o /dev/null "$address/api/session"
  VAUBAN_SOAK_TOKEN=$(jq -n '{name: "soak", expiresInDays: 1}' | "${asked[@]}" "$address/api/tokens" | jq -r .secret)
  rm -f "$session"
  export VAUBAN_SOAK_TOKEN VAUBAN_SOAK_PRINCIPAL=operator
  export -f in_cluster kubectl
  for ((client = 1; client <= clients; client++)); do
    ./tests/soak/run.sh "$address" "$seconds" "$namespace" &
    soaking+=($!)
  done
  for client in "${soaking[@]}"; do wait "$client" || failures=$((failures + 1)); done
  ((failures == 0)) || { echo "$failures of $clients clients failed" >&2; return 1; }
}

command=${1:-}
case $command in
  up | down | soak) shift; "$command" "$@" ;;
  *) sed -n '3,4s/^# //p' "$0" >&2; exit 2 ;;
esac
