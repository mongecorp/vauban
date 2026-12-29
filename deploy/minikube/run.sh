#!/usr/bin/env bash
# This tree on a minikube of its own, started if it is not, for QA and load by hand.
# Usage: run.sh up [helm arguments] | down | soak <seconds> [clients]
#   VAUBAN_TELEMETRY=off   leaves out Grafana, and what feeds it: about 0.7 GB of memory
#   VAUBAN_PORT   the port of this machine it answers on, 8280 by default; it is set when the minikube is made
set -euo pipefail

cd "$(dirname "$0")/../.."

profile=vauban-local
port=${VAUBAN_PORT:-8280}
telemetry=${VAUBAN_TELEMETRY:-on}
address="http://localhost:$port"

in_minikube() { minikube --profile "$profile" "$@"; }
kubectl() { in_minikube kubectl -- --context "$profile" "$@"; }
k() { kubectl --namespace vauban "$@"; }

require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { echo "$tool is needed, and is not installed" >&2; exit 1; }
  done
}

start_minikube() {
  in_minikube status >/dev/null 2>&1 && return
  echo "→ starting minikube"
  in_minikube start --driver=docker --keep-context --ports="127.0.0.1:$port:30080"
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

load_images() {
  local name held
  held=$(in_minikube image ls)
  for name in vauban vauban-web; do
    grep -qxF "localhost/$name:$tag" <<<"$held" && continue
    docker tag "localhost/$name:built" "localhost/$name:$tag"
    in_minikube image load "localhost/$name:$tag"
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

# A manifest of this directory, with the images it leaves out.
filled() {
  sed -e "s|POSTGRES_IMAGE|$(just image postgres)|" -e "s|GARAGE_IMAGE|$(just image garage)|" \
    -e "s|WEB_IMAGE|localhost/vauban-web:$tag|" \
    -e "s|VICTORIA_METRICS_IMAGE|$(just image victoria-metrics)|" -e "s|COLLECTOR_IMAGE|$(just image collector)|" \
    -e "s|LOKI_IMAGE|$(just image loki)|" -e "s|TEMPO_IMAGE|$(just image tempo)|" \
    -e "s|POSTGRES_EXPORTER_IMAGE|$(just image postgres-exporter)|" -e "s|GRAFANA_IMAGE|$(just image grafana)|" \
    -e "s|DASHBOARD_CHECKSUM|sha-$(sha256sum <observability/grafana-dashboard.json | cut -c1-12)|" "deploy/minikube/$1"
}
apply() { filled "$1" | k apply --filename -; }

password() { k get secret vauban-bootstrap --output jsonpath='{.data.password}' | base64 -d; }

# A token of the operator's, listed in their account under a name never given before, as one must be.
token() {
  local name days=$2 session issued
  name="$1-$(date +%s)"
  session=$(mktemp)
  local asked=(curl -fsS -b "$session" -c "$session" -H "Origin: $address" -H 'Content-Type: application/json' --data @-)
  jq -n --arg password "$(password)" '{name: "operator", $password}' | "${asked[@]}" -o /dev/null "$address/api/session"
  issued=$(jq -n --arg name "$name" --argjson days "$days" '{$name, expiresInDays: $days}' |
    "${asked[@]}" "$address/api/tokens" | jq -r .secret) || true
  rm -f "$session"
  [[ -n $issued ]] && echo "$issued"
}

watch_install() {
  if [[ $telemetry == off ]]; then
    filled telemetry.yaml | k delete --ignore-not-found --filename - >/dev/null
    k delete configmap grafana-dashboard --ignore-not-found >/dev/null
    return
  fi
  echo "→ Grafana, and what feeds it"
  # The metrics name the repositories this token may read.
  if ! k get secret vauban-metrics >/dev/null 2>&1; then
    local issued
    issued=$(token metrics 365)
    k create secret generic vauban-metrics --from-literal=token="$issued"
  fi
  k exec deployment/postgres -- psql --username postgres --dbname vauban --quiet \
    --command 'CREATE EXTENSION IF NOT EXISTS pg_stat_statements'
  configmap grafana-dashboard observability/grafana-dashboard.json
  apply telemetry.yaml
  local name
  for name in postgres-exporter victoria-metrics collector loki tempo grafana; do
    k rollout status "deployment/$name" --timeout=5m
  done
}

up() {
  local telemetry_values=()
  require minikube docker helm just openssl curl jq
  [[ $telemetry == off ]] || telemetry_values=(--values deploy/minikube/telemetry-values.yaml)
  start_minikube
  echo "→ building the images; the first time takes about ten minutes"
  build_images
  load_images

  echo "→ PostgreSQL and Garage"
  kubectl get namespace vauban >/dev/null 2>&1 || kubectl create namespace vauban
  create_secrets
  configmap postgres-roles deploy/local/initdb/01-roles.sql
  configmap garage deploy/local/garage.toml
  apply services.yaml
  k rollout status deployment/postgres --timeout=5m
  k rollout status deployment/garage --timeout=5m

  echo "→ Vauban"
  helm --kube-context "$profile" upgrade --install vauban deploy/chart/vauban --namespace vauban \
    --values deploy/chart/vauban/examples/first-install.yaml --values deploy/minikube/values.yaml \
    "${telemetry_values[@]}" \
    --set image.tag="$tag" "$@" --wait --timeout 10m >/dev/null ||
    { k get pods; k logs job/vauban-migrate --tail=30 || true; exit 1; }
  apply edge.yaml
  k rollout status deployment/edge --timeout=2m
  curl -fsS -o /dev/null --retry 30 --retry-all-errors --retry-delay 1 "$address/api"
  k get job first-advisories >/dev/null 2>&1 || k create job first-advisories --from=cronjob/vauban-maintain
  watch_install

  echo "Sign in at $address as operator, with the password $(password)"
  [[ $telemetry == off ]] || echo "Its dashboard is at $address/grafana/, its logs and traces under Explore"
  echo "The first advisories take a few minutes: until job/first-advisories ends, nothing is found."
}

down() { in_minikube delete; }

soak() {
  local seconds=${1:?how many seconds to soak for} clients=${2:-1} failures=0 soaking=() client
  require curl jq
  VAUBAN_SOAK_TOKEN=$(token soak 1)
  export VAUBAN_SOAK_TOKEN VAUBAN_SOAK_PRINCIPAL=operator
  export profile
  export -f in_minikube kubectl
  for ((client = 1; client <= clients; client++)); do
    ./tests/soak/run.sh "$address" "$seconds" vauban &
    soaking+=($!)
  done
  for client in "${soaking[@]}"; do wait "$client" || failures=$((failures + 1)); done
  ((failures == 0)) || { echo "$failures of $clients clients failed" >&2; return 1; }
}

command=${1:-}
case $command in
  up | down | soak) shift; "$command" "$@" ;;
  *) sed -n '3,5s/^# //p' "$0" >&2; exit 2 ;;
esac
