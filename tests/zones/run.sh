#!/usr/bin/env bash
# An upgrade from a release to this tree, its rollback, the upgrade again, a node drained and a setting changed, then
# the loss of a whole zone, each under load, on this machine: a kind cluster whose three workers stand for three zones.
# PostgreSQL and Garage stay in zone-a, which is never lost.
# Usage: run.sh [old]   the commit installed first, the last release by default
#   DELAY_MS=2    added to every packet leaving a zone; 0 by default
#   LOSS=420      seconds the zone stays lost; its pods are replaced elsewhere after 300 s; 0 loses none
#   BUILD=false   the images are already here, as vauban.local/mongecorp/{vauban,vauban-web}:1.0.0-{old,new}
#   KEEP=true     leaves the cluster up at the end
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../.."
source scripts/release/common.sh
old=${1:-$(last_released)}
[[ -n "$old" ]] || { echo "no release to upgrade from: fetch the tags, or name a commit" >&2; exit 1; }
cache=${ZONES_CACHE:-$HOME/.cache/vauban-zones}
work=$cache/run
registry=vauban.local/mongecorp
base=http://127.0.0.1:18080 web=http://127.0.0.1:18081
cluster=zones
delay_ms=${DELAY_MS:-0} loss_seconds=${LOSS:-420}
for tool in docker kind kubectl helm jq python3 curl openssl git just; do
  command -v "$tool" >/dev/null || { echo "$tool is needed, and is not installed" >&2; exit 1; }
done
rm -rf "$work"; mkdir -p "$work/logs" "$cache"
report="$work/report.txt"; : > "$report"

step() { printf '\n── %s  %s\n' "$(date -u +%H:%M:%S)" "$*"; }
result() { printf '%s\n' "$*" | tee -a "$report"; }
fail() { result "FAIL $*"; exit 1; }
moment() { echo "$(date +%s) $(date -u +%H:%M:%S) $*" >> "$work/moments.log"; }
background=()
ended() {
  local status=$?
  for pid in "${background[@]}"; do kill "$pid" 2>/dev/null || true; done
  docker unpause "${lost_node:-none}" >/dev/null 2>&1 || true
  git worktree remove --force "$work/trees/old" 2>/dev/null || true
  ((status == 0)) || result "stopped with status $status"
  printf '\n── report\n'; cat "$report"
}
trap ended EXIT

step "the two builds"
new_tree=$PWD old_tree="$work/trees/old"
git worktree prune
git worktree add --detach --force "$old_tree" "$old" >/dev/null
for which in old new; do
  tree="${which}_tree"; tree=${!tree}
  if [[ "${BUILD:-true}" == true ]]; then
    for name in vauban vauban-web; do
      context="$tree"; [[ $name == vauban-web ]] && context="$tree/web"
      docker buildx build --load --provenance=false --tag "$registry/$name:1.0.0-$which" \
        --build-arg VERSION="1.0.0-$which" --build-arg COMMIT="$(git -C "$tree" rev-parse HEAD)" \
        --build-context contract="$tree/contract/ts" "$context"
    done
  fi
  helm package "$tree/deploy/chart/vauban" --version "1.0.0-$which" --app-version "1.0.0-$which" --destination "$work" >/dev/null
  result "$which build: $(git -C "$tree" log -1 --format='%h %s' | cut -c1-80)"
done

step "three zones, a database and a store"
advisories="$cache/advisories"
mkdir -p "$advisories/Alpine"
[[ -s "$advisories/Alpine/all.zip" ]] ||
  curl -sSf --retry 5 -o "$advisories/Alpine/all.zip" "https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip"
chmod -R a+rX "$advisories"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
cat > "$work/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.cri.v1.runtime"]
      restrict_oom_score_adj = true
    [plugins."io.containerd.grpc.v1.cri"]
      restrict_oom_score_adj = true
nodes:
  - role: control-plane
    extraPortMappings:
      - { containerPort: 30080, hostPort: 18080, listenAddress: 127.0.0.1 }
      - { containerPort: 30081, hostPort: 18081, listenAddress: 127.0.0.1 }
  - role: worker
    labels: { topology.kubernetes.io/zone: zone-a, holds: data }
    extraMounts: [{ hostPath: $advisories, containerPath: /advisories, readOnly: true }]
  - role: worker
    labels: { topology.kubernetes.io/zone: zone-b }
    extraMounts: [{ hostPath: $advisories, containerPath: /advisories, readOnly: true }]
  - role: worker
    labels: { topology.kubernetes.io/zone: zone-c }
    extraMounts: [{ hostPath: $advisories, containerPath: /advisories, readOnly: true }]
YAML
export KUBECONFIG="$work/kubeconfig"
kind create cluster --name "$cluster" --image "$(just pulled kind-node)" --config "$work/kind.yaml" --wait 180s
workers=$(kind get nodes --name "$cluster" | grep worker | sort)
while true; do
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' 2>/dev/null | awk -v at="$(date -u +%H:%M:%S)" '
    $1 ~ /^zones-/ { value = $2; unit = value; gsub(/[0-9.]/, "", unit); gsub(/[^0-9.]/, "", value)
      total += value * (unit == "GiB" ? 1024 : unit == "MiB" ? 1 : unit == "KiB" ? 1 / 1024 : 0) }
    END { printf "%s %d\n", at, total }' >> "$work/memory.log"
  sleep 10
done & background+=($!)

arch=$(docker version --format '{{.Server.Arch}}')
crane_image=$(just pulled crane)
postgres=$registry/postgres:pinned garage=$registry/garage:pinned
docker tag "$(just pulled postgres)" "$postgres"
docker tag "$(just pulled garage)" "$garage"
known=$registry/alpine:pinned
docker tag "$(just pulled alpine)" "$known"
for image in "$postgres" "$garage" "$registry/vauban:1.0.0-old" "$registry/vauban:1.0.0-new" "$registry/vauban-web:1.0.0-old" "$registry/vauban-web:1.0.0-new"; do
  for member in $(kind get nodes --name "$cluster"); do
    { docker save --platform "linux/$arch" "$image" 2>/dev/null || docker save "$image"; } | docker exec -i "$member" ctr -n k8s.io images import - >/dev/null
  done
done

if ((delay_ms > 0)); then
  applied=true
  for member in $workers; do
    docker exec "$member" tc qdisc replace dev eth0 root netem delay "${delay_ms}ms" 2>/dev/null || applied=false
  done
  if [[ $applied == true ]]; then
    first=$(echo "$workers" | sed -n 2p) second=$(echo "$workers" | sed -n 3p)
    address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$second")
    result "delay between zones: ${delay_ms} ms each way asked; round trip measured $(docker exec "$first" ping -c 5 -q "$address" 2>/dev/null | sed -n 's|.*= [0-9.]*/\([0-9.]*\)/.*|\1 ms|p' || true)"
  else
    result "delay between zones: NOT APPLIED, this machine's kernel has no netem"
  fi
fi

k() { kubectl -n vauban "$@"; }
kubectl create namespace vauban >/dev/null
k create configmap initdb --from-file="$new_tree/deploy/local/initdb/01-roles.sql" >/dev/null
k create configmap garage --from-file="$new_tree/deploy/local/garage.toml" >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: { name: postgres }
spec:
  selector: { matchLabels: { app: postgres } }
  template:
    metadata: { labels: { app: postgres } }
    spec:
      nodeSelector: { holds: data }
      containers:
        - name: postgres
          image: $postgres
          imagePullPolicy: Never
          args: [postgres, -c, max_connections=200]
          env: [{ name: POSTGRES_PASSWORD, value: postgres }, { name: POSTGRES_DB, value: vauban }]
          readinessProbe: { exec: { command: [pg_isready, -h, 127.0.0.1, -U, postgres, -d, vauban] }, periodSeconds: 2 }
          volumeMounts: [{ name: initdb, mountPath: /docker-entrypoint-initdb.d }, { name: shm, mountPath: /dev/shm }]
      volumes:
        - { name: initdb, configMap: { name: initdb } }
        - { name: shm, emptyDir: { medium: Memory, sizeLimit: 256Mi } }
---
apiVersion: v1
kind: Service
metadata: { name: postgres }
spec: { selector: { app: postgres }, ports: [{ port: 5432 }] }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: garage }
spec:
  selector: { matchLabels: { app: garage } }
  template:
    metadata: { labels: { app: garage } }
    spec:
      nodeSelector: { holds: data }
      containers:
        - name: garage
          image: $garage
          imagePullPolicy: Never
          readinessProbe: { exec: { command: [/garage, status] }, periodSeconds: 2 }
          volumeMounts: [{ name: config, mountPath: /etc/garage.toml, subPath: garage.toml }, { name: data, mountPath: /var/lib/garage }]
      volumes: [{ name: config, configMap: { name: garage } }, { name: data, emptyDir: {} }]
---
apiVersion: v1
kind: Service
metadata: { name: garage }
spec: { selector: { app: garage }, ports: [{ port: 3900 }] }
---
apiVersion: v1
kind: Service
metadata: { name: reach-serve }
spec:
  type: NodePort
  selector: { app.kubernetes.io/component: serve }
  ports: [{ port: 80, targetPort: http, nodePort: 30080 }]
---
apiVersion: v1
kind: Service
metadata: { name: reach-web }
spec:
  type: NodePort
  selector: { app.kubernetes.io/component: web }
  ports: [{ port: 80, targetPort: http, nodePort: 30081 }]
---
apiVersion: v1
kind: PersistentVolume
metadata: { name: advisories }
spec:
  capacity: { storage: 2Gi }
  accessModes: [ReadOnlyMany]
  storageClassName: carried
  hostPath: { path: /advisories }
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: advisories }
spec: { accessModes: [ReadOnlyMany], storageClassName: carried, resources: { requests: { storage: 2Gi } } }
YAML
k wait --for=condition=available deployment/postgres deployment/garage --timeout=180s >/dev/null
g() { k exec deploy/garage -- /garage "$@" 2>/dev/null; }
key_id=GK00000000000000000000000a key_secret=$(printf '0%.0s' $(seq 64))
g layout assign -z local -c 5G "$(g node id -q | cut -d@ -f1)" >/dev/null
g layout apply --version 1 >/dev/null
for _ in $(seq 30); do g key import --yes -n vauban "$key_id" "$key_secret" >/dev/null && break; sleep 1; done
g bucket create vauban >/dev/null
g bucket allow --read --write --owner vauban --key "$key_id" >/dev/null

password=$(openssl rand -hex 24)
secret() { k create secret generic "$@" >/dev/null; }
secret vauban-db-migration --from-literal=uri='postgres://vauban_migration:migration_pw@postgres:5432/vauban?sslmode=disable'
secret vauban-db-app --from-literal=uri='postgres://vauban_app:app_pw@postgres:5432/vauban?sslmode=disable'
secret vauban-db-audit --from-literal=uri='postgres://vauban_audit_writer:audit_pw@postgres:5432/vauban?sslmode=disable'
secret vauban-bootstrap --from-literal=name=operator --from-literal=password="$password"
secret vauban-totp-keys --from-literal=keys="k=$(openssl rand -base64 32)"
secret vauban-token-signing --from-literal=keys="k=$(openssl rand -base64 32)"
secret vauban-s3 --from-literal=access-key-id="$key_id" --from-literal=secret-access-key="$key_secret"

sql() { k exec deploy/postgres -- psql -U postgres -d vauban -qtAc "$1"; }
placement() {
  zones=$(kubectl get nodes -o json | jq '[.items[] | { key: .metadata.name, value: (.metadata.labels["topology.kubernetes.io/zone"] // "control-plane") }] | from_entries')
  k get pods -l app.kubernetes.io/name=vauban -o json | jq -r --argjson zones "$zones" '[.items[] | select(.metadata.ownerReferences[0].kind == "ReplicaSet")
    | select(.metadata.deletionTimestamp == null) | select(.spec.nodeName != null)
    | "\(.metadata.labels["app.kubernetes.io/component"])@\($zones[.spec.nodeName])"] | sort | join(" ")'
}

step "the old build, installed"
cat > "$work/values.yaml" <<YAML
image: { registry: $registry }
gateway: { enabled: false }
ingress: { enabled: false }
registry:
  repositories:
    - "rehearsal/first;read=operator;write=operator"
  cacheMemorySize: 16777216
  cacheDiskSize: 268435456
  store: { endpoint: "http://garage:3900" }
maintain: { advisories: { feeds: [Alpine], source: "", mirrorClaim: advisories } }
YAML
install() {  # install <old|new> [more helm arguments]
  local which=$1 tree; shift
  tree="${which}_tree"
  helm upgrade --install vauban "$work/vauban-1.0.0-$which.tgz" --namespace vauban \
    --values "${!tree}/deploy/chart/vauban/examples/first-install.yaml" --values "$work/values.yaml" --wait --timeout 15m "$@"
}
started=$SECONDS
install old >/dev/null || { k get pods; k logs job/vauban-migrate --tail=30 || true; fail "the old build's install"; }
result "old build: ready in $((SECONDS - started)) s, $(k exec deployment/vauban-serve -- vauban --version)"
result "placement after install: $(placement)"

asked=(curl -sSf -H 'content-type: application/json' -H 'sec-fetch-site: same-origin')
cookie=$("${asked[@]}" -D - -o /dev/null -d "{\"name\":\"operator\",\"password\":\"$password\"}" "$base/api/session" |
  tr -d '\r' | awk 'tolower($1) == "set-cookie:" { sub(/;.*/, "", $2); print $2; exit }')
asked+=(-H "cookie: $cookie")
token=$("${asked[@]}" -d '{"name":"zones","expiresInDays":1}' "$base/api/tokens" | jq -r .secret)

step "advisories and a first image"
k create job first-advisories --from=cronjob/vauban-maintain >/dev/null
k wait --for=condition=complete job/first-advisories --timeout=20m >/dev/null || { k logs job/first-advisories --tail=30; fail "the advisories"; }
result "advisories: $(sql 'SELECT count(*) FROM vauban.advisory')"
{ docker save --platform "linux/$arch" "$known" -o "$work/first.tar" 2>/dev/null || docker save "$known" -o "$work/first.tar"; }
chmod a+r "$work/first.tar"
inside="$cluster-control-plane:30080"
mkdir -p "$work/crane"
crane() { docker run --rm -u "$(id -u):$(id -g)" --network kind -v "$work:/work" -e DOCKER_CONFIG=/work/crane "$crane_image" "$@"; }
crane auth login "$inside" -u operator -p "$token" --insecure >/dev/null 2>&1
crane push --insecure /work/first.tar "$inside/rehearsal/first:v1" >/dev/null
digest=$(crane digest --insecure "$inside/rehearsal/first:v1")
for _ in $(seq 120); do
  findings=$(sql "SELECT count(*) FROM vauban.finding WHERE artefact_digest = '$digest'")
  ((findings > 0)) && break; sleep 1
done
result "first image: $findings findings under the old build"

step "the watch: what a person and a client see, five times a second"
export VAUBAN_SOAK_PRINCIPAL=operator VAUBAN_SOAK_TOKEN="$token"
probe() {  # probe <name> <url> [curl arguments]
  local name=$1 url=$2; shift 2
  while true; do
    answer=$(curl -s -o /dev/null -m 10 -w '%{http_code} %{time_total}s' "$@" "$url") || answer="$answer curl-exit-$?"
    echo "$answer" >> "$work/probe-$name.all"
    [[ "$answer" == "200 "* && "$answer" != *curl-exit* ]] || echo "$(date +%s) $(date -u +%H:%M:%S) $answer" >> "$work/probe-$name.failed"
    sleep 0.2
  done
}
for name in api token health web; do : > "$work/probe-$name.failed"; done
probe api "$base/api/repositories" -H 'sec-fetch-site: same-origin' -H "cookie: $cookie" & background+=($!)
probe token "$base/v2/token" -u "operator:$token" & background+=($!)
probe health "$base/health" & background+=($!)
probe web "$web/" & background+=($!)
while true; do
  for component in serve web; do
    ready=$(k get endpointslices -l "kubernetes.io/service-name=reach-$component" -o json |
      jq '[.items[].endpoints[]? | select(.conditions.ready == true)] | length')
    echo "$(date +%s) $(date -u +%H:%M:%S) $component $ready"
  done
  echo "$(date +%s) $(date -u +%H:%M:%S) restarts $(k get pods -l app.kubernetes.io/name=vauban -o json |
    jq '[.items[].status.containerStatuses[]?.restartCount] | add // 0')"
  sleep 1
done > "$work/endpoints.log" 2>/dev/null & background+=($!)
while true; do
  for pod in $(k get pods -l app.kubernetes.io/name=vauban -o name 2>/dev/null); do
    file="$work/logs/${pod#pod/}.log"
    [[ -s "$file" ]] || pgrep -f "logs -f $pod " >/dev/null || (k logs -f "$pod" --all-containers > "$file" 2>/dev/null &)
  done
  sleep 2
done & background+=($!)
failed_between() {  # failed_between <probe> <from epoch> <to epoch>: how many, and the first and last moments
  awk -v from="$2" -v to="$3" '$1 >= from && $1 <= to { n++; if (!first) first = $2; last = $2 }
    END { if (n) printf "%d, from %s to %s", n, first, last; else printf "0" }' "$work/probe-$1.failed"
}
fewest() {  # fewest <component> <from epoch> <to epoch>: the fewest pods the Service sent to
  awk -v c="$1" -v from="$2" -v to="$3" '$3 == c && $1 >= from && $1 <= to { if (low == "" || $4 < low) low = $4 } END { print low }' "$work/endpoints.log"
}

most_restarts() {  # most_restarts <from epoch> <to epoch>: the most restarts seen at once
  awk -v from="$1" -v to="$2" '$3 == "restarts" && $1 >= from && $1 <= to && $4 > most { most = $4 } END { print most + 0 }' "$work/endpoints.log"
}
parked() { sql 'SELECT count(*) FROM vauban.outbox_delivery WHERE parked_at IS NOT NULL'; }
waiting() { sql 'SELECT count(*) FROM vauban.outbox_delivery WHERE delivered_at IS NULL AND parked_at IS NULL'; }
stopping() { k get pods -l app.kubernetes.io/name=vauban -o json | jq '[.items[] | select(.metadata.deletionTimestamp)] | length'; }
start_load() {  # start_load <leg>
  rm -f "$work/stop"
  python3 "$here/load.py" "$base" rehearsal/first v1 "$work/stop" "$work/pushed" > "$work/load-$1.log" 2>&1 & load=$!
  background+=("$load")
}
finish() {
  step "the end"
  for pid in "${background[@]}"; do kill "$pid" 2>/dev/null || true; done
  for name in api token health web; do
    result "probe $name: $(wc -l < "$work/probe-$name.all" | tr -d ' ') asked in all, slowest $(cut -d' ' -f2 "$work/probe-$name.all" | sort -n | tail -1)"
  done
  result "outbox: $(sql 'SELECT count(*) FROM vauban.outbox') events kept, $(parked) deliveries parked"
  result "memory held by the cluster's four containers: at most $(sort -k2 -n "$work/memory.log" | tail -1 | cut -d' ' -f2) MiB"
  k get pods -o wide
  [[ "${KEEP:-}" == true ]] || kind delete cluster --name "$cluster" >/dev/null 2>&1
  ((${#failed_legs[@]} == 0)) || fail "$(IFS=,; echo "${failed_legs[*]}")"
  result "PASS: nothing lost by an upgrade, a rollback, a drain or a setting"
}

failed_legs=()
leg() {  # leg <name> <command…>: the command under load, until the pods it replaced are gone
  local name=$1 leg_start leg_end started lost=0 missed restarts held; shift
  step "$name, under load"
  leg_start=$(date +%s)
  start_load "$name"
  sleep 15
  started=$SECONDS
  moment "$name starts"
  "$@" > "$work/$name.log" 2>&1 || { k get pods -o wide; k logs job/vauban-migrate --tail=40 || true; fail "$name: $(tail -3 "$work/$name.log")"; }
  moment "$name done"
  result "$name: done in $((SECONDS - started)) s, $(k exec deployment/vauban-serve -- vauban --version)"
  for _ in $(seq 90); do (($(stopping) == 0)) && break; sleep 2; done
  (($(stopping) == 0)) || { result "$name: a pod still stops after $((SECONDS - started)) s"; lost=1; }
  sleep 10
  touch "$work/stop"
  wait "$load" || lost=1
  leg_end=$(date +%s)
  result "$name, load: $(tr '\n' ' ' < "$work/load-$name.log")"
  for probed in api token health web; do
    missed=$(failed_between "$probed" "$leg_start" "$leg_end")
    [[ "$missed" == 0 ]] || { result "$name, probe $probed: not answered 200: $missed"; lost=1; }
  done
  for _ in $(seq 60); do (($(waiting) == 0)) && break; sleep 2; done
  (($(waiting) == 0)) || { result "$name: $(waiting) deliveries still wait two minutes after the load"; lost=1; }
  restarts=$(most_restarts "$leg_start" "$leg_end") held=$(parked)
  result "$name: $restarts restarts, $held deliveries parked; pods sent to at the fewest: serve $(fewest serve "$leg_start" "$leg_end"), web $(fewest web "$leg_start" "$leg_end")"
  ((restarts == 0 && held == 0)) || lost=1
  result "placement after $name: $(placement)"
  if ((lost)); then failed_legs+=("$name lost something"); result "$name: FAIL"; else result "$name: PASS, nothing lost"; fi
}

leg upgrade install new
result "migrations applied: $(sql 'SELECT count(*) FROM vauban._sqlx_migrations' 2>/dev/null || sql 'SELECT count(*) FROM _sqlx_migrations')"
leg rollback helm rollback vauban --namespace vauban --wait --timeout 15m
# Away from the node of PostgreSQL and Garage, which can't be drained.
kubectl cordon "$cluster-worker" >/dev/null
leg upgrade-again install new
kubectl uncordon "$cluster-worker" >/dev/null
drained=$(k get pods -l app.kubernetes.io/component=serve -o json | jq -r '.items[0].spec.nodeName')
leg drain kubectl drain "$drained" --ignore-daemonsets --delete-emptydir-data --timeout=10m
kubectl uncordon "$drained" >/dev/null
leg setting install new --set registry.cacheMemorySize=33554432
((loss_seconds > 0)) || { finish; exit; }

step "a zone lost for $loss_seconds s, under load"
lost_node=$(k get pods -l app.kubernetes.io/component=serve -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.nodeName]
  | map(select(. != "'"$cluster"'-worker")) | group_by(.) | max_by(length) | first // empty')
[[ -n "$lost_node" ]] || lost_node="$cluster-worker2"
lost_zone=$(kubectl get node "$lost_node" -o json | jq -r '.metadata.labels["topology.kubernetes.io/zone"]')
held=$(k get pods -l app.kubernetes.io/name=vauban --field-selector "spec.nodeName=$lost_node" -o json |
  jq -r '[.items[] | .metadata.labels["app.kubernetes.io/component"]] | sort | join(" ")')
start_load loss
sleep 30
lost_at=$(date +%s)
moment "$lost_zone lost"
docker pause "$lost_node" >/dev/null
result "zone lost: $lost_zone at $(date -u +%H:%M:%S), holding: ${held:-nothing of Vauban}"
before=$(k get deployment vauban-serve -o jsonpath='{.spec.replicas}')
noticed='' restored=''
while (($(date +%s) - lost_at < loss_seconds)); do
  if [[ -z "$noticed" && $(kubectl get node "$lost_node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}') != True ]]; then
    noticed=$(($(date +%s) - lost_at)); moment "node seen not ready"
  fi
  if [[ -z "$restored" && -n "$noticed" ]]; then
    ready=$(k get endpointslices -l kubernetes.io/service-name=reach-serve -o json | jq '[.items[].endpoints[]? | select(.conditions.ready == true)] | length')
    if ((ready >= before)); then restored=$(($(date +%s) - lost_at)); moment "serve back to $before pods"; fi
  fi
  sleep 2
done
result "zone lost: the cluster saw it after ${noticed:-more than $loss_seconds} s; serve was back to $before pods after ${restored:-more than $loss_seconds} s"
result "placement while the zone is lost: $(placement)"
docker unpause "$lost_node" >/dev/null
returned_at=$(date +%s)
moment "$lost_zone back"
sleep 90
touch "$work/stop"
wait "$load" || true
loss_end=$(date +%s)
result "zone lost, load: $(tr '\n' ' ' < "$work/load-loss.log")"
for name in api token health web; do
  result "zone lost, probe $name: not answered 200: $(failed_between "$name" "$lost_at" "$returned_at") while lost; $(failed_between "$name" "$returned_at" "$loss_end") after its return"
done
result "zone lost, pods sent to at the fewest: serve $(fewest serve "$lost_at" "$loss_end"), web $(fewest web "$lost_at" "$loss_end")"
result "placement after the zone's return: $(placement)"

finish
