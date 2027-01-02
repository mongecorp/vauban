#!/usr/bin/env bash
# What the chart renders, read back from `helm template`.
# Every case starts from lint-values.yaml, every optional branch on, and overrides with --set.
set -euo pipefail

chart="$(dirname "$0")/../../deploy/chart"
failures=0

render() {
  helm template vauban "$chart/vauban" --values "$chart/lint-values.yaml" "$@"
}

expect() {
  local description=$1 query=$2 expected=$3 rendered actual
  shift 3
  if ! rendered=$(render "$@" 2>&1); then
    echo "FAIL $description: the chart did not render: $rendered"; failures=$((failures + 1)); return
  fi
  actual=$(yq -r "$query" <<<"$rendered")
  if [[ $actual != "$expected" ]]; then
    echo "FAIL $description: got '$actual', expected '$expected'"; failures=$((failures + 1)); return
  fi
  echo "ok   $description"
}

refuses() {
  local description=$1 message=$2 output
  shift 2
  if output=$(render "$@" 2>&1); then
    echo "FAIL $description: the chart rendered"; failures=$((failures + 1)); return
  fi
  if ! grep -qF "$message" <<<"$output"; then
    echo "FAIL $description: '$message' not in: $output"; failures=$((failures + 1)); return
  fi
  echo "ok   $description"
}

# Whether these settings change what `query` answers.
is_changed() {
  local query=$1 before after
  shift
  before=$(render | yq "$query") && after=$(render "$@" | yq "$query") || exit 1
  [[ -n $before ]] || { echo "nothing answers '$query'" >&2; exit 1; }
  [[ $before != "$after" ]]
}

changes() {
  local description=$1
  shift
  if is_changed "$@"; then echo "ok   $description"; return; fi
  echo "FAIL $description: nothing changed"; failures=$((failures + 1))
}

leaves() {
  local description=$1
  shift
  if ! is_changed "$@"; then echo "ok   $description"; return; fi
  echo "FAIL $description: it changed"; failures=$((failures + 1))
}

# Across every pod the chart renders, the distinct answers to `query`, comma-separated.
expect_of_every_pod() {
  local description=$1 query=$2 expected=$3 rendered actual pods
  shift 3
  if ! rendered=$(render "$@" 2>&1); then
    echo "FAIL $description: the chart did not render: $rendered"; failures=$((failures + 1)); return
  fi
  actual=$(for pods in 'select(.kind == "Deployment") | .spec.template.spec' \
      'select(.kind == "Job") | .spec.template.spec' \
      'select(.kind == "CronJob") | .spec.jobTemplate.spec.template.spec'; do
    yq -r "$pods | $query" <<<"$rendered"
  done | grep -vxE -- '---|' | LC_ALL=C sort -u | paste -sd, -)
  if [[ $actual != "$expected" ]]; then
    echo "FAIL $description: got '$actual', expected '$expected'"; failures=$((failures + 1)); return
  fi
  echo "ok   $description"
}

serve='select(.kind == "Deployment" and .metadata.name == "vauban-serve") | .spec.template.spec'
maintain='select(.kind == "CronJob") | .spec.jobTemplate.spec.template.spec'
env() { echo "$1 | .containers[0].env[] | select(.name == \"$2\")"; }

expect "maintain runs as a CronJob" "$maintain | .containers[0].args[0]" maintain
expect "maintain never overlaps itself" 'select(.kind == "CronJob") | .spec.concurrencyPolicy' Forbid
expect "maintain connects as the application role" \
  "$(env "$maintain" DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-app
expect "maintain keeps the audit partitions as the migration role" \
  "$(env "$maintain" VAUBAN_MIGRATION_DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-migration
expect "maintain audits retention as the audit writer" \
  "$(env "$maintain" VAUBAN_AUDIT_DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-audit
expect "maintain collects garbage in the durable store" \
  "$(env "$maintain" VAUBAN_S3_BUCKET) | .value" vauban
expect "maintain reseals TOTP secrets under the newest key" \
  "$(env "$maintain" VAUBAN_TOTP_KEYS) | .valueFrom.secretKeyRef.name" vauban-totp-keys
expect "maintain purges sessions by the lifetime serve ends them by" \
  "$(env "$maintain" VAUBAN_SESSION_IDLE_SECONDS) | .value" 3600
expect "serve ends sessions by the same lifetime" \
  "$(env "$serve" VAUBAN_SESSION_IDLE_SECONDS) | .value" 3600
expect "serve starts with an operator whose Secret holds no password" \
  "$(env "$serve" VAUBAN_BOOTSTRAP_PASSWORD) | .valueFrom.secretKeyRef.optional" true
expect "serve needs the operator's Secret to hold a name" \
  "$(env "$serve" VAUBAN_BOOTSTRAP_PRINCIPAL) | .valueFrom.secretKeyRef.optional" null
expect "serve closes a stalled connection after the limit it is given" \
  "$(env "$serve" VAUBAN_STALLED_CONNECTION_SECONDS) | .value" 120
expect "serve keeps its own stall limit when none is given" \
  "$(env "$serve" VAUBAN_STALLED_CONNECTION_SECONDS) | .name" "" --set serve.stalledConnectionSeconds=
expect "maintain syncs the configured advisory feeds" \
  "$(env "$maintain" VAUBAN_ADVISORY_FEEDS) | .value" "Debian,Alpine,npm,Maven,crates.io"
expect "maintain reads the mirror bundle from its claim" \
  "$maintain | .volumes[] | select(.name == \"advisory-mirror\") | .persistentVolumeClaim.claimName" vauban-advisory-mirror
expect "maintain cannot write to the mirror bundle" \
  "$maintain | .containers[0].volumeMounts[] | select(.name == \"advisory-mirror\") | .readOnly" true
expect "maintain mounts no mirror without feeds" \
  "$maintain | .volumes[] | select(.name == \"advisory-mirror\") | .name" "" --set maintain.advisories.feeds=null
refuses "maintain needs a mirror to sync feeds from" "maintain.advisories.mirrorClaim is required" \
  --set maintain.advisories.mirrorClaim=
osv=https://osv-vulnerabilities.storage.googleapis.com
expect "maintain downloads the feeds from their source" \
  "$(env "$maintain" VAUBAN_ADVISORY_SOURCE) | .value" "$osv" --set maintain.advisories.source=$osv
expect "maintain downloads into scratch space rather than a claim" \
  "$maintain | .volumes[] | select(.name == \"advisory-mirror\") | .emptyDir.sizeLimit" 2Gi \
  --set maintain.advisories.source=$osv
expect "maintain can write the feeds it downloads" \
  "$maintain | .containers[0].volumeMounts[] | select(.name == \"advisory-mirror\") | .readOnly" false \
  --set maintain.advisories.source=$osv
expect "maintain has nothing to collect while the registry is off" \
  'select(.kind == "CronJob") | .kind' "" --set registry.enabled=false

expect "serve claims the disk cache it is given" \
  "$(env "$serve" VAUBAN_CACHE_DISK_SIZE) | .value" 1073741824
expect "the cache volume is sized from the disk cache, never smaller" \
  "$serve | .volumes[] | select(.name == \"cache\") | .emptyDir.sizeLimit" 1140850688
expect "the cache volume is mounted where serve keeps the disk cache" \
  "$serve | .containers[0].volumeMounts[] | select(.name == \"cache\") | .mountPath" /var/cache/vauban
expect "the node reserves the cache's disk before scheduling serve" \
  "$serve | .containers[0].resources.requests[\"ephemeral-storage\"]" 1207959552
expect "the kubelet never evicts serve for a full cache" \
  "$serve | .containers[0].resources.limits[\"ephemeral-storage\"]" 1207959552
expect "serve claims no cache volume without a disk cache" \
  "$serve | .volumes" null --set registry.cacheDiskSize=0 --set registry.upstreamCredentialsSecret.name= \
  --set registry.npmUpstreamCredentialsSecret.name=

expect "serve outlasts a large layer over a slow client, once it has stopped being sent to" \
  "$serve | .terminationGracePeriodSeconds" 1805

serve_scaling='select(.kind == "ScaledObject" and .metadata.name == "vauban-serve") | .spec'
work_scaling='select(.kind == "ScaledObject" and .metadata.name == "vauban-work") | .spec'
trigger() { echo "$1 | .triggers[] | select(.name == \"$2\")"; }
expect "the autoscaler of serve scales serve" "$serve_scaling | .scaleTargetRef.name" vauban-serve
expect "KEDA alone writes the autoscalers" 'select(.kind == "HorizontalPodAutoscaler") | .kind' ""
expect "serve scales out on the memory each pod in place has used lately" \
  "$(trigger "$serve_scaling" memory) | .metadata.query" \
  'sum(max by (pod) (max_over_time(container_memory_rss{namespace="registry",pod=~"vauban-serve-.+",container="serve"}[2m]) and container_memory_rss{namespace="registry",pod=~"vauban-serve-.+",container="serve"}))' \
  --namespace registry
serve_memory="$(trigger "$serve_scaling" memory) | .metadata.threshold"
expect "serve keeps half of its memory free" "$serve_memory" 268435456
expect "and half of a larger limit" "$serve_memory" 1073741824 --set serve.resources.limits.memory=2Gi
expect "or what an install says" "$serve_memory" 314572800 --set serve.autoscaling.memoryPerReplica=300Mi
refuses "serve cannot keep half of no limit free" "serve.autoscaling needs serve.resources.limits.memory" \
  --set serve.resources.limits.memory=null
expect "serve scales out on the transfers waiting for memory in each pod in place" \
  "$(trigger "$serve_scaling" waiting-transfers) | .metadata.query" \
  'sum(max by (pod) (max_over_time(vauban_memory_budget_waiting{namespace="registry"}[2m]) and vauban_memory_budget_waiting{namespace="registry"}))' \
  --namespace registry
expect "as soon as more than one waits for each" "$(trigger "$serve_scaling" waiting-transfers) | .metadata.threshold" 1
expect "serve scales out on the requests each pod in place has yet to answer" \
  "$(trigger "$serve_scaling" unanswered-requests) | .metadata.query" \
  'sum(max by (pod) (max_over_time(vauban_requests_unanswered{namespace="registry"}[2m]) and vauban_requests_unanswered{namespace="registry"}))' \
  --namespace registry
expect "at half of what each handles at once" "$(trigger "$serve_scaling" unanswered-requests) | .metadata.threshold" 512
expect "serve scales out on the bytes it sends" "$(trigger "$serve_scaling" bytes-sent) | .metadata.query" \
  'sum(rate(container_network_transmit_bytes_total{namespace="registry",pod=~"vauban-serve-.+"}[2m]))' \
  --namespace registry
expect "at 100 MB a second for each pod" "$(trigger "$serve_scaling" bytes-sent) | .metadata.threshold" 100000000
expect "nothing scales on CPU, and a value Prometheus doesn't give is never read as nothing to do" \
  'select(.kind == "ScaledObject") | .spec.triggers[] | select(.type != "prometheus" or .metadata.ignoreNullValues != "false") | .name' ""
for component in serve work; do
  other=$([[ $component == serve ]] && echo work || echo serve)
  refuses "$component cannot scale on what nobody is asked for" "need monitoring.prometheusUrl" \
    --set monitoring.prometheusUrl= --set "$other.autoscaling.enabled=false"
done
expect "without autoscaling an install needs neither KEDA nor Prometheus" 'select(.kind == "ScaledObject") | .kind' "" \
  --set monitoring.prometheusUrl= --set serve.autoscaling.enabled=false --set work.autoscaling.enabled=false
expect "serve scales in slowly enough for stopping pods to let their connections go" \
  "$serve_scaling | .advanced.horizontalPodAutoscalerConfig.behavior.scaleDown.policies[0].periodSeconds" 600
expect "the autoscaler alone sets serve's replicas" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-serve") | .spec.replicas' null
refuses "serve keeps two replicas however quiet it is" "serve.autoscaling.minReplicas must be at least 2" \
  --set serve.autoscaling.minReplicas=1

fixed_replicas=(--set serve.autoscaling.enabled=false --set work.autoscaling.enabled=false)
expect "two work keep delivering when one stops" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.replicas' 2 "${fixed_replicas[@]}"
expect "the default replicas fit the default connections" "$serve | .containers[0].name" serve \
  "${fixed_replicas[@]}" --set database.maxConnections=200
refuses "replicas that may open more connections than PostgreSQL takes are refused, naming how many" \
  "needs 253 connections" "${fixed_replicas[@]}" --set database.maxConnections=200 --set serve.replicas=3
refuses "an autoscaler is held to its most replicas" "needs 285 connections" --set database.maxConnections=284
expect "an autoscaler whose most replicas fit is accepted" "$serve | .containers[0].name" serve \
  --set database.maxConnections=285
expect "work is not counted while the registry is off" "$serve | .containers[0].name" serve \
  --set registry.enabled=false --set database.maxConnections=221
refuses "what connects beside Vauban keeps its share" "needs 295 connections" \
  --set database.otherConnections=30 --set database.maxConnections=294

expect "a node drain leaves serve answering" \
  'select(.kind == "PodDisruptionBudget" and .metadata.name == "vauban-serve") | .spec.maxUnavailable' 1
expect "a node drain leaves the SPA answering" \
  'select(.kind == "PodDisruptionBudget" and .metadata.name == "vauban-web") | .spec.maxUnavailable' 1

work='select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.template.spec'
expect "work delivers the outbox in its own Deployment" "$work | .containers[0].args[0]" work
expect "work reads the outbox as the application role" \
  "$(env "$work" DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-app
expect "work reads image layers from the durable store" \
  "$(env "$work" VAUBAN_S3_BUCKET) | .value" vauban
expect "work audits the waivers it lapses as the audit writer" \
  "$(env "$work" VAUBAN_AUDIT_DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-audit
expect "work is not deployed while the registry is off" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .kind' "" --set registry.enabled=false
expect "work is not autoscaled while the registry is off" \
  'select(.kind == "ScaledObject" and .metadata.name == "vauban-work") | .kind' "" --set registry.enabled=false
expect "work exports its backlog for the autoscaler" "$work | .containers[0].readinessProbe.httpGet.path" /metrics
expect "work has no outbox to read without a database" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .kind' "" --set serve.databaseSecret.name= --set registry.enabled=false
expect "work scales out on the outbox's depth, which every work exports whole" \
  "$(trigger "$work_scaling" outbox-depth) | .metadata.query" \
  'sum(max by (subscriber) (vauban_outbox_depth{namespace="registry"}))' --namespace registry
expect "work scales out on the age of the oldest undelivered event" \
  "$(trigger "$work_scaling" outbox-oldest-age) | .metadata.query" \
  'max(vauban_outbox_oldest_age_seconds{namespace="registry"})' --namespace registry
expect "an age is not shared between the pods" "$(trigger "$work_scaling" outbox-oldest-age) | .metricType" Value
expect "two work keep delivering when one stops, autoscaled too" "$work_scaling | .minReplicaCount" 2
expect "the autoscaler alone sets work's replicas" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.replicas' null

work_pod='select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.template.spec'
expect "work can write the copy of an RPM database it reads" \
  "$work_pod | .containers[0].volumeMounts[] | select(.mountPath == \"/tmp\") | .name" tmp
expect "even when nothing else is mounted" \
  "$work_pod | .volumes[] | select(.name == \"tmp\") | .emptyDir.sizeLimit" 1Gi \
  --set registry.upstreamCredentialsSecret.name= --set registry.npmUpstreamCredentialsSecret.name= \
  --set registry.trustedRootConfigMap.name= --set outbound.certificateAuthorityConfigMap.name=

expect "work requests the storage of the copies it reads and its logs" \
  "$work_pod | .containers[0].resources.requests[\"ephemeral-storage\"]" 1088Mi
expect "and is limited to it" \
  "$work_pod | .containers[0].resources.limits[\"ephemeral-storage\"]" 1088Mi
expect "maintain requests the storage of its logs alone when it reads a mirror" \
  "$maintain | .containers[0].resources.requests[\"ephemeral-storage\"]" 67108864
expect "and the room for the feeds it downloads besides" \
  "$maintain | .containers[0].resources.requests[\"ephemeral-storage\"]" 2214592512 \
  --set maintain.advisories.source=https://osv.example
expect "however that room is written" \
  "$maintain | .containers[0].resources.limits[\"ephemeral-storage\"]" 1677721600 \
  --set maintain.advisories.source=https://osv.example --set maintain.advisories.downloadSize=1.5Gi
expect "and keeps the memory it is given" \
  "$maintain | .containers[0].resources.limits.memory" 256Mi
refuses "a room for the feeds that is no size" "'plenty' is not a size such as 2Gi" \
  --set maintain.advisories.source=https://osv.example --set maintain.advisories.downloadSize=plenty

serve_pod='select(.kind == "Deployment" and .metadata.name == "vauban-serve") | .spec.template.spec'
web_pod='select(.kind == "Deployment" and .metadata.name == "vauban-web") | .spec.template.spec'
expect "web requests the storage of its scratch space and its logs" \
  "$web_pod | .containers[0].resources.requests[\"ephemeral-storage\"]" 80Mi
expect "and is limited to it" \
  "$web_pod | .containers[0].resources.limits[\"ephemeral-storage\"]" 80Mi
expect "a stopping serve keeps answering while the ingress stops sending to it" \
  "$serve_pod | .containers[0].lifecycle.preStop.sleep.seconds" 5
expect "a stopping web keeps answering while the ingress stops sending to it" \
  "$web_pod | .containers[0].lifecycle.preStop.sleep.seconds" 5
expect "the wait follows what an ingress needs to notice" \
  "$serve_pod | .containers[0].lifecycle.preStop.sleep.seconds" 15 \
  --set stopDelaySeconds=15
expect "values kept from before the wait existed wait not at all" \
  "$serve_pod | .containers[0].lifecycle" null \
  --set stopDelaySeconds=null
refuses "a cluster that cannot wait without a command in the image is refused" "requires kubeVersion: >=1.30.0-0" \
  --kube-version 1.29.0
expect "web is given the wait on top of its time to stop" "$web_pod | .terminationGracePeriodSeconds" 35
expect "web's time to stop follows a longer wait" "$web_pod | .terminationGracePeriodSeconds" 60 \
  --set stopDelaySeconds=30

scrape='select(.kind == "PodMonitor" and .metadata.name == "vauban") | .spec'
expect "Prometheus scrapes serve on its http port" "$scrape | .podMetricsEndpoints[0].port" http
expect "Prometheus scrapes work on its metrics port" "$scrape | .podMetricsEndpoints[1].port" metrics
expect "Prometheus scrapes this release's pods only" \
  "$scrape | .selector.matchLabels[\"app.kubernetes.io/instance\"]" vauban
expect "Prometheus reads metrics of serve and work, never of the web pods" \
  "$scrape | .selector.matchExpressions[] | select(.key == \"app.kubernetes.io/component\") | .values | join(\",\")" \
  serve,work
expect "serve is scraped with the token that lets metrics name repositories" \
  "$scrape | .podMetricsEndpoints[] | select(.port == \"http\") | .authorization.credentials | .name + \"/\" + .key" \
  vauban-metrics/token
expect "nothing but serve is handed that token" \
  "$scrape | .podMetricsEndpoints[] | select(.port != \"http\") | .authorization" null
expect "a scrape carries no token unless a Secret is named" \
  "$scrape | .podMetricsEndpoints[] | select(.port == \"http\") | .authorization" null \
  --set monitoring.podMonitor.tokenSecret.name=
web_scrape='select(.kind == "PodMonitor" and .metadata.name == "vauban-web") | .spec'
expect "Prometheus asks the web pods whether they are up" \
  "$web_scrape | .selector.matchLabels[\"app.kubernetes.io/component\"]" web
expect "the web pods are handed no token" "$web_scrape | .podMetricsEndpoints[0].authorization" null
rule() { echo "select(.kind == \"PrometheusRule\") | .spec.groups[].rules[] | select(.alert == \"$1\")"; }
expect "an outbox falling behind pages" "$(rule VaubanOutboxFallingBehind) | .labels.severity" page
expect "a parked event asks for a person" "$(rule VaubanOutboxParked) | .labels.severity" ticket
expect "a failed maintain run pages" "$(rule VaubanMaintainFailed) | .labels.severity" page
expect "the maintain alert watches this release's CronJob" \
  "$(rule VaubanMaintainFailed) | .expr | test(\"vauban-maintain\")" true
expect "a maintain overdue pages" "$(rule VaubanMaintainOverdue) | .labels.severity" page
expect "a read cache bypassed asks for a person" "$(rule VaubanReadCacheBypassing) | .labels.severity" ticket
expect "a serve that keeps failing pages" "$(rule VaubanServeFailing) | .labels.severity" page
expect "an outbox work cannot reach pages" "$(rule VaubanOutboxUnreachable) | .labels.severity" page
expect "the unreachable alert reads work's counter" \
  "$(rule VaubanOutboxUnreachable) | .expr | test(\"vauban_outbox_unreachable_total\")" true
expect "a stale advisory feed pages" "$(rule VaubanAdvisoryFeedStale) | .labels.severity" page
expect "a feed is stale after a day" \
  "$(rule VaubanAdvisoryFeedStale) | .expr | test(\"> 86400\")" true
expect "the feed alert waits as long as an install says" \
  "$(rule VaubanAdvisoryFeedStale) | .expr | test(\"> 691200\")" true \
  --set maintain.advisories.staleAfterHours=192
expect "the Overview waits as long as the feed alert" \
  "$(env "$serve" VAUBAN_ADVISORY_STALE_AFTER_HOURS) | .value" 192 \
  --set maintain.advisories.staleAfterHours=192
for hours in 0 1.5 8d; do
  refuses "the age a feed is stale at is a whole number of hours: ${hours} is none" \
    "maintain.advisories.staleAfterHours must be a whole number of hours, 1 or more" \
    --set "maintain.advisories.staleAfterHours=${hours}"
done
expect "pulls served unevaluated ask for a person" "$(rule VaubanPullsUnevaluated) | .labels.severity" ticket
expect "the unevaluated alert reads policy's counter" \
  "$(rule VaubanPullsUnevaluated) | .expr | test(\"vauban_pulls_unevaluated_total\")" true
expect "pulls refused because policy cannot be asked page" "$(rule VaubanPullsUnavailable) | .labels.severity" page
expect "remote tags that keep failing to refresh ask for a person" \
  "$(rule VaubanUpstreamTagsFailing) | .labels.severity" ticket
expect "a full read cache never alerts" \
  'select(.kind == "PrometheusRule") | .spec.groups[].rules[] | select(.expr | test("evictions")) | .alert' ""
expect "every alert points at its own steps in the documentation" \
  'select(.kind == "PrometheusRule") | .spec.groups[].rules[] | select(.annotations.runbook_url != "https://monge.build/vauban/docs/operate/alerts#" + .alert) | .alert' ""
expect "nothing is scraped unless asked" 'select(.kind == "PodMonitor") | .kind' "" \
  --set monitoring.podMonitor.enabled=false
  
expect "the Ingress sends the npm protocol to serve" \
  'select(.kind == "Ingress") | .spec.rules[0].http.paths[] | select(.path == "/npm") | .backend.service.name' \
  vauban-serve
expect "the Ingress sends the Cargo protocol to serve" \
  'select(.kind == "Ingress") | .spec.rules[0].http.paths[] | select(.path == "/cargo") | .backend.service.name' \
  vauban-serve

gateway=(--values "$chart/lint-values-gateway.yaml")
route='select(.kind == "HTTPRoute") | .spec'
expect "the route sends the backend's first prefix to serve" \
  "$route | .rules[0].matches[0].path.value" /api "${gateway[@]}"
expect "the route's backend prefixes go to serve" \
  "$route | .rules[0].backendRefs[0].name" vauban-serve "${gateway[@]}"
expect "the route sends the npm protocol to serve" \
  "$route | .rules[] | select(.matches[0].path.value == \"/npm\") | .backendRefs[0].name" vauban-serve \
  "${gateway[@]}"
expect "the route sends the Cargo protocol to serve" \
  "$route | .rules[] | select(.matches[0].path.value == \"/cargo\") | .backendRefs[0].name" vauban-serve \
  "${gateway[@]}"
expect "the route sends every other path to the SPA" \
  "$route | .rules[-1].backendRefs[0].name" vauban-web "${gateway[@]}"
serve_timeouts="$route | [.rules[] | select(.backendRefs[0].name == \"vauban-serve\") | .timeouts.request // \"unstated\"] | unique | .[]"
expect "the route sets no limit on how long a request to serve takes" \
  "$serve_timeouts" 0s "${gateway[@]}"
expect "the route limits a request to serve as the operator asks" \
  "$serve_timeouts" 1h "${gateway[@]}" --set gateway.requestTimeout=1h
expect "the route states no request timeout to a gateway that refuses the field" \
  "$serve_timeouts" unstated "${gateway[@]}" --set gateway.requestTimeout=
expect "the route answers for the gateway's host" "$route | .hostnames[0]" vauban.example "${gateway[@]}"
expect "standalone, the chart brings its own Gateway" \
  'select(.kind == "Gateway") | .spec.gatewayClassName' envoy "${gateway[@]}"
expect "standalone, the route attaches to the chart's Gateway" \
  "$route | .parentRefs[0].name" vauban "${gateway[@]}"
expect "the Gateway terminates TLS with the named certificate" \
  'select(.kind == "Gateway") | .spec.listeners[0].tls.certificateRefs[0].name' vauban-tls "${gateway[@]}"
expect "attached to an existing Gateway, the chart brings none" \
  'select(.kind == "Gateway") | .kind' "" "${gateway[@]}" --set gateway.parentRef.name=core
expect "attached to an existing Gateway, the route names it" \
  "$route | .parentRefs[0].namespace" core "${gateway[@]}" \
  --set gateway.parentRef.name=core --set gateway.parentRef.namespace=core
expect "serve is told the ingress host as its public URL, where clients are sent for a token" \
  "$(env "$serve" VAUBAN_PUBLIC_URL) | .value" https://vauban.example
expect "serve is told the gateway's host as its public URL" \
  "$(env "$serve" VAUBAN_PUBLIC_URL) | .value" https://vauban.example "${gateway[@]}"
expect "the Ingress steps aside for the Gateway" 'select(.kind == "Ingress") | .kind' "" "${gateway[@]}"
refuses "routes through one edge, never both" "ingress.enabled and gateway.enabled exclude each other" \
  "${gateway[@]}" --set ingress.enabled=true
refuses "routes through one edge even without a database" "ingress.enabled and gateway.enabled exclude each other" \
  "${gateway[@]}" --set ingress.enabled=true --set serve.databaseSecret.name= --set registry.enabled=false \
  --set serve.oidc.issuer=
refuses "a Gateway of its own needs a class" "gateway.className" "${gateway[@]}" --set gateway.className=
migrate='select(.kind == "Job" and .metadata.name == "vauban-migrate") | .spec.template.spec'
expect "the migrate hook's preflight reaches the durable store" \
  "$(env "$migrate" VAUBAN_S3_BUCKET) | .value" vauban
expect "the migrate hook checks no store while the registry is off" \
  "$(env "$migrate" VAUBAN_S3_BUCKET) | .value" "" --set registry.enabled=false
expect "the migrate hook checks room for a rebuild in the storage the operator declares" \
  "$(env "$migrate" VAUBAN_DATABASE_STORAGE_BYTES) | .value" 107374182400
expect "the migrate hook checks no room without a declared storage" \
  "$(env "$migrate" VAUBAN_DATABASE_STORAGE_BYTES) | .value" "" --set migrate.databaseStorageBytes=
expect "maintain checks room for a rebuild in the storage the operator declares" \
  "$(env "$maintain" VAUBAN_DATABASE_STORAGE_BYTES) | .value" 107374182400
expect "maintain checks no room without a declared storage" \
  "$(env "$maintain" VAUBAN_DATABASE_STORAGE_BYTES) | .value" "" --set migrate.databaseStorageBytes=

for process in serve work maintain migrate; do
  case $process in
    serve) spec="$serve" ;;
    work) spec="$work" ;;
    maintain) spec="$maintain" ;;
    migrate) spec="$migrate" ;;
  esac
  expect "$process sends its spans to the collector the operator names" \
    "$(env "$spec" OTEL_EXPORTER_OTLP_ENDPOINT) | .value" https://otel.example:4318
  expect "$process authenticates to the collector with the headers in a Secret" \
    "$(env "$spec" OTEL_EXPORTER_OTLP_HEADERS) | .valueFrom.secretKeyRef.name" vauban-otlp
done
expect "nothing is exported unless a collector is named" \
  "$(env "$serve" OTEL_EXPORTER_OTLP_ENDPOINT) | .value" "" --set telemetry.otlp.endpoint=

# Given only what the chart requires, the images are the ones this repository publishes.
version=$(yq -r .appVersion "$chart/vauban/Chart.yaml")
defaults=$(helm template vauban "$chart/vauban" --set migrate.databaseSecret.name=vauban-db-migration)
for image in vauban vauban-web; do
  if grep -qxE "\s+image: ghcr\.io/mongecorp/${image}:${version}" <<<"$defaults"; then
    echo "ok   by default, ${image} is pulled from where this repository publishes it"
  else
    echo "FAIL by default, ${image} is not ghcr.io/mongecorp/${image}:${version}: $(grep -E 'image:' <<<"$defaults" | sort -u | xargs)"
    failures=$((failures + 1))
  fi
done

# The install the chart's README walks through: its example, and every Secret it names created there.
example="$chart/vauban/examples/first-install.yaml"
guide="$chart/vauban/README.md"
if example_rendered=$(helm template vauban "$chart/vauban" --values "$example" 2>&1); then
  echo "ok   the first-install example renders on its own"
  for secret in $(yq -r '.. | (.secretKeyRef?.name, .secretName?) | select(. != null)' <<<"$example_rendered" | grep -vxF -- '---' | sort -u); do
    if grep -qE "create secret [a-z]+ ${secret}( |\\|$)" "$guide" 2>/dev/null; then
      echo "ok   the guide creates ${secret}, which the example names"
    else
      echo "FAIL the guide never creates ${secret}, which the example names"; failures=$((failures + 1))
    fi
  done
  edge=$(yq -r 'select(.kind == "Gateway" or .kind == "HTTPRoute" or .kind == "Ingress") | .kind' <<<"$example_rendered" | grep -vxF -- '---' | sort | paste -sd, -)
  if [[ $edge == Gateway,HTTPRoute ]]; then
    echo "ok   the example routes through the Gateway API"
  else
    echo "FAIL the example routes through $edge, not the Gateway API"; failures=$((failures + 1))
  fi
  unsettable=$(yq -r '.registry.repositories[] | select(test("set-policy=operator") | not)' "$example")
  if [[ -z $unsettable ]]; then
    echo "ok   the example lets the operator enforce policy on every repository it declares"
  else
    echo "FAIL the example lets nobody enforce policy on: $unsettable"; failures=$((failures + 1))
  fi
  settings=$(yq -r 'select(.kind == "CronJob") | .spec.jobTemplate.spec.template.spec.containers[0].env[]
    | select(.name == "VAUBAN_ADVISORY_FEEDS" or .name == "VAUBAN_ADVISORY_SOURCE") | .value' <<<"$example_rendered" |
    { grep -vxF -- '---' || true; } | sort | paste -sd' ' -)
  if [[ $settings == "Debian,Alpine,npm,Maven,crates.io https://osv-vulnerabilities.storage.googleapis.com" ]]; then
    echo "ok   the example downloads every advisory feed Vauban compares"
  else
    echo "FAIL the example downloads '$settings', not every advisory feed Vauban compares"; failures=$((failures + 1))
  fi
else
  echo "FAIL the first-install example did not render: $example_rendered"; failures=$((failures + 1))
fi

autoscaling="$chart/vauban/examples/autoscaling.yaml"
if autoscaled=$(helm template vauban "$chart/vauban" --values "$example" --values "$autoscaling" 2>&1); then
  scaled=$(yq -r 'select(.kind == "ScaledObject") | .spec.scaleTargetRef.name' <<<"$autoscaled" | grep -vxF -- '---' | sort | xargs)
  if [[ $scaled == "vauban-serve vauban-work" ]]; then
    echo "ok   the autoscaling example scales serve and work of the first install"
  else
    echo "FAIL the autoscaling example scales '$scaled'"; failures=$((failures + 1))
  fi
else
  echo "FAIL the autoscaling example did not render over the first install: $autoscaled"; failures=$((failures + 1))
fi

expect "serve runs wherever the scheduler puts it" "$serve_pod | .affinity" null
expect "serve asks for the nodes its affinity names" \
  "$serve_pod | .affinity.podAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.topologyKey" \
  kubernetes.io/hostname \
  --set 'serve.affinity.podAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.topologyKey=kubernetes.io/hostname'

rollout='select(.kind == "Deployment" and .metadata.name == "vauban-serve") | .spec.strategy.rollingUpdate'
expect "an upgrade replaces serve's pods without lowering the number ready" "$rollout.maxUnavailable" 0
expect "an upgrade starts one new serve pod at a time" "$rollout.maxSurge" 1

# The declaration is applied once per release, by a Job after the rollout, never by serve's pods.
declare_job='select(.kind == "Job" and .metadata.name == "vauban-declare")'
declare="$declare_job | .spec.template.spec"
expect "serve never carries the repository list" "$(env "$serve" VAUBAN_REPOSITORIES) | .name" ""
expect "a Job applies the declaration after every install and upgrade" \
  "$declare_job | .metadata.annotations[\"helm.sh/hook\"]" post-install,post-upgrade
expect "a finished declare Job stays, so its log can be read, until the next one replaces it" \
  "$declare_job | .metadata.annotations[\"helm.sh/hook-delete-policy\"]" before-hook-creation
expect "the Job applies the declaration and nothing else" "$declare | .containers[0].args[1]" --apply-declaration
declared_list='select(.kind == "ConfigMap" and .metadata.name == "vauban-repositories")'
listed="$declared_list | .data.repositories"
expect "the declared repositories are kept in a ConfigMap, comma-separated" \
  "$listed" "releases;immutable;read=ci;write=ci,dockerhub=registry-1.docker.io;anonymous-read"
expect "the ConfigMap is no hook, so a tool that syncs from Git compares it" \
  "$declared_list | .metadata.annotations" null
expect "the Job reads the repositories from it" \
  "$(env "$declare" VAUBAN_REPOSITORIES) | .valueFrom.configMapKeyRef | .name + \"/\" + .key" vauban-repositories/repositories
expect "the list keeps a virtual repository's members and a quote as they were declared" \
  "$listed" 'docker=[team+hub],odd"name'"'"'s;read=a+b' \
  --set-json 'registry.repositories=["docker=[team+hub]","odd\"name'"'"'s;read=a+b"]'
many=$(seq -f '"team/application-%g;enforce;read=ci+developers;write=ci"' -s, 1 1500)
expect "the list is whole however many repositories it holds" \
  "$listed" "$(tr -d '"' <<<"$many")" --set-json "registry.repositories=[$many]"
expect "no list is kept while nothing is declared" "$declared_list | .metadata.name" "" --set-json 'registry.repositories=[]'
expect "no list is kept while the registry is off" "$declared_list | .metadata.name" "" --set registry.enabled=false
only_the_list=(--set-json 'registry.repositories=["another"]')
changes "a change of the list alone is one a tool that syncs from Git compares" \
  'select(.metadata.annotations["helm.sh/hook"] == null)' "${only_the_list[@]}"
leaves "a change of the list alone restarts no pod" 'select(.kind == "Deployment")' "${only_the_list[@]}"
access_list='select(.kind == "ConfigMap" and .metadata.name == "vauban-access")'
granted=(--set-json 'registry.access={"repositories":{"releases":{"read":["ana","ci"],"write":["ci"]}}}')
expect "who may do what is kept in a ConfigMap of its own, as JSON" \
  "$access_list | .data[\"access.json\"]" '{"repositories":{"releases":{"read":["ana","ci"],"write":["ci"]}}}' "${granted[@]}"
expect "the Job reads it as a file the setting names" \
  "$(env "$declare" VAUBAN_ACCESS_FILE) | .value" /etc/vauban/access/access.json "${granted[@]}"
expect "the file is the ConfigMap's, mounted read-only" \
  "$declare | .containers[0].volumeMounts[] | select(.name == \"access\") | .mountPath + \" \" + (.readOnly | tostring)" \
  "/etc/vauban/access true" "${granted[@]}"
expect "serve never carries the access file" "$(env "$serve" VAUBAN_ACCESS_FILE) | .name" "" "${granted[@]}"
expect "no access ConfigMap is kept while no access is declared" "$access_list | .metadata.name" ""
expect "the Job names no access file while no access is declared" "$(env "$declare" VAUBAN_ACCESS_FILE) | .name" ""
expect "the groups are kept in the same file" \
  "$access_list | .data[\"access.json\"]" '{"groups":{"backend":["ana","ben"]},"repositories":{"releases":{"read":["@backend"]}}}' \
  --set-json 'registry.access={"groups":{"backend":["ana","ben"]},"repositories":{"releases":{"read":["@backend"]}}}'
from_a_secret=(--set-json 'registry.access={"service-accounts":{"ci":{},"cluster":{"token":{"secret":"vauban-pull"}},"edge":{"token":{"secret":"vauban-pull"}}}}')
expect "the Job reads each Secret an account takes its token from, once, and starts without it" \
  "$declare | .volumes[] | select(.name == \"pull-secrets\") | .projected.sources[].secret | .name + \" \" + (.optional | tostring) + \" \" + .items[].key + \" \" + .items[].path" \
  "vauban-pull true .dockerconfigjson vauban-pull/.dockerconfigjson" \
  "${from_a_secret[@]}"
expect "the Secrets are mounted read-only where the setting says" \
  "$declare | .containers[0] | (.env[] | select(.name == \"VAUBAN_PULL_SECRETS\") | .value) + \" \" + (.volumeMounts[] | select(.name == \"pull-secrets\") | .mountPath + \" \" + (.readOnly | tostring))" \
  "/etc/vauban/pull-secrets /etc/vauban/pull-secrets true" "${from_a_secret[@]}"
expect "nothing but the Job reads them" \
  'select(.kind == "Deployment" or .kind == "CronJob") | .. | select(. == "pull-secrets" or . == "VAUBAN_PULL_SECRETS")' "" \
  "${from_a_secret[@]}"
expect "the Job mounts no Secret while no account names one" \
  "$declare | .volumes[] | select(.name == \"pull-secrets\") | .name" "" "${granted[@]}"
for token in null '"vauban-pull"' '{}'; do
  refuses "a token that names no Secret is refused by its account: ${token}" \
    "registry.access.service-accounts.cluster.token must name a Secret, as {secret: <name>}" \
    --set-json "registry.access={\"service-accounts\":{\"cluster\":{\"token\":${token}}}}"
done
refuses "access is refused while no repository is declared" \
  "registry.access gives rights on repositories, but registry.repositories declares none" \
  "${granted[@]}" --set-json 'registry.repositories=[]'
expect "the Job declares as the application role" "$(env "$declare" DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-app
expect "the Job audits as the audit writer" \
  "$(env "$declare" VAUBAN_AUDIT_DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-audit
expect "no Job runs while nothing is declared" "$declare_job | .metadata.name" "" --set-json 'registry.repositories=[]'
expect "no Job runs while the registry is off" "$declare_job | .metadata.name" "" --set registry.enabled=false

through=(--set outbound.proxy.url=http://proxy.example:3128
  --set 'outbound.proxy.exceptions={login.example,10.0.0.0/8}')
trusting=(--set outbound.certificateAuthorityConfigMap.name=company-ca)
authority() { echo "$1 | .volumes[]? | select(.name == \"certificate-authority\")"; }
for process in serve work maintain migrate declare; do
  expect "$process goes out through the proxy" \
    "$(env "${!process}" HTTPS_PROXY) | .value" http://proxy.example:3128 "${through[@]}"
  expect "$process goes out through the proxy without TLS too" \
    "$(env "${!process}" HTTP_PROXY) | .value" http://proxy.example:3128 "${through[@]}"
  expect "$process reaches the cluster, the store, the collector and the exceptions directly" \
    "$(env "${!process}" NO_PROXY) | .value" \
    localhost,127.0.0.1,.svc,.cluster.local,s3.example,otel.example,login.example,10.0.0.0/8 "${through[@]}"
  expect "$process trusts the company's certificate authority" \
    "$(env "${!process}" SSL_CERT_FILE) | .value" /etc/vauban/certificate-authority/ca.crt "${trusting[@]}"
  expect "$process trusts the image's own roots beside it" \
    "$(env "${!process}" SSL_CERT_DIR) | .value" /etc/ssl/certs "${trusting[@]}"
  expect "$process mounts the authority's ConfigMap, whatever its key" \
    "$(authority "${!process}") | .configMap | .name + \" \" + .items[0].key + \" \" + .items[0].path" \
    "company-ca bundle.pem ca.crt" "${trusting[@]}" --set outbound.certificateAuthorityConfigMap.key=bundle.pem
  expect "$process mounts it where it reads it, read-only" \
    "${!process} | .containers[0].volumeMounts[]? | select(.name == \"certificate-authority\") | .mountPath + \" \" + (.readOnly | tostring)" \
    "/etc/vauban/certificate-authority true" "${trusting[@]}"
done
expect "the store and the collector are left out of the exceptions when there is none" \
  "$(env "$migrate" NO_PROXY) | .value" localhost,127.0.0.1,.svc,.cluster.local \
  --set outbound.proxy.url=http://proxy.example:3128 --set registry.enabled=false --set telemetry.otlp.endpoint=
expect "nothing is given a proxy or an authority unless the operator names one" \
  '.. | .name? | select(. == "HTTPS_PROXY" or . == "HTTP_PROXY" or . == "NO_PROXY" or . == "SSL_CERT_FILE" or . == "SSL_CERT_DIR" or . == "certificate-authority")' ""
refuses "a proxy is reached over HTTP or HTTPS" "outbound.proxy.url must start with http:// or https://" \
  --set outbound.proxy.url=ftp://proxy.example
refuses "a proxy is named with its scheme" "outbound.proxy.url must start with http:// or https://" \
  --set outbound.proxy.url=proxy.example:3128
refuses "a proxy's address holds no password" "outbound.proxy.url must hold no user or password" \
  --set outbound.proxy.url=http://robot:hunter2@proxy.example:3128
refuses "a proxy's address names its host" "outbound.proxy.url must be a URL naming its host" \
  --set outbound.proxy.url=http://:3128
refuses "an exception names a host, not an address" "outbound.proxy.exceptions are hosts, domains or CIDR blocks" \
  --set outbound.proxy.url=http://proxy.example:3128 --set-json 'outbound.proxy.exceptions=["https://login.example"]'
refuses "an exception names a domain without a wildcard" "outbound.proxy.exceptions are hosts, domains or CIDR blocks" \
  --set outbound.proxy.url=http://proxy.example:3128 --set-json 'outbound.proxy.exceptions=["*.corp.example"]'
refuses "an exception names a host without a port" "outbound.proxy.exceptions are hosts, domains or CIDR blocks" \
  --set outbound.proxy.url=http://proxy.example:3128 --set-json 'outbound.proxy.exceptions=["login.example:8443"]'
refuses "an exception names an IPv6 address without brackets" "outbound.proxy.exceptions are hosts, domains or CIDR blocks" \
  --set outbound.proxy.url=http://proxy.example:3128 --set-json 'outbound.proxy.exceptions=["[2001:db8::1]"]'
expect "an exception may be an IPv6 address or block" \
  "$(env "$migrate" NO_PROXY) | .value" \
  "localhost,127.0.0.1,.svc,.cluster.local,s3.example,otel.example,2001:db8::1,fd00::/8" \
  --set outbound.proxy.url=http://proxy.example:3128 --set-json 'outbound.proxy.exceptions=["2001:db8::1","fd00::/8"]'
refuses "the exceptions are a list" "outbound.proxy.exceptions must be a list" \
  "${through[@]}" --set outbound.proxy.exceptions=login.example
refuses "the store is reached directly by its host" "registry.store.endpoint must be a URL naming its host" \
  "${through[@]}" --set registry.store.endpoint=garage.storage:3900
refuses "the collector is reached directly by its host" "telemetry.otlp.endpoint must be a URL naming its host" \
  "${through[@]}" --set telemetry.otlp.endpoint=otel-collector:4318

# Settings the binary reads, which the chart passes only when the operator sets them.
expect "serve signs in to upstreams with the Docker config.json from a Secret" \
  "$(env "$serve" VAUBAN_UPSTREAM_CREDENTIALS) | .value" /var/run/vauban/upstream/config.json
expect "serve mounts that Secret" \
  "$serve | .volumes[] | select(.name == \"upstream-credentials\") | .secret.secretName" vauban-upstream
expect "serve mounts it read-only" \
  "$serve | .containers[0].volumeMounts[] | select(.name == \"upstream-credentials\") | .readOnly" true
expect "serve signs in to no upstream unless a Secret is named" \
  "$(env "$serve" VAUBAN_UPSTREAM_CREDENTIALS) | .name" "" --set registry.upstreamCredentialsSecret.name=
expect "work signs in to upstreams with the same config.json" \
  "$(env "$work" VAUBAN_UPSTREAM_CREDENTIALS) | .value" /var/run/vauban/upstream/config.json
expect "work mounts that Secret" \
  "$work | .volumes[] | select(.name == \"upstream-credentials\") | .secret.secretName" vauban-upstream
expect "work mounts it read-only" \
  "$work | .containers[0].volumeMounts[] | select(.name == \"upstream-credentials\") | .readOnly" true
expect "work signs in to no upstream unless a Secret is named" \
  "$(env "$work" VAUBAN_UPSTREAM_CREDENTIALS) | .name" "" --set registry.upstreamCredentialsSecret.name=
expect "serve downloads as many layers at once as the operator sets" \
  "$(env "$serve" VAUBAN_UPSTREAM_DOWNLOADS) | .value" 3 --set registry.upstreamDownloads=3
expect "serve sends npm upstreams the tokens of the .npmrc from a Secret" \
  "$(env "$serve" VAUBAN_NPM_UPSTREAM_CREDENTIALS) | .value" /var/run/vauban/npm-upstream/.npmrc
expect "serve mounts that .npmrc's Secret" \
  "$serve | .volumes[] | select(.name == \"npm-upstream-credentials\") | .secret.secretName" vauban-npm-upstream
expect "serve mounts the .npmrc read-only" \
  "$serve | .containers[0].volumeMounts[] | select(.name == \"npm-upstream-credentials\") | .readOnly" true
expect "work sends npm upstreams the tokens of the same .npmrc" \
  "$(env "$work" VAUBAN_NPM_UPSTREAM_CREDENTIALS) | .value" /var/run/vauban/npm-upstream/.npmrc
expect "work mounts that .npmrc's Secret read-only" \
  "$work | .containers[0].volumeMounts[] | select(.name == \"npm-upstream-credentials\") | .readOnly" true
expect "serve answers a kept npm package document until the interval the chart sets" \
  "$(env "$serve" VAUBAN_NPM_PACKUMENT_REFRESH_SECONDS) | .value" 600
expect "work reads a kept npm package document again after that interval" \
  "$(env "$work" VAUBAN_NPM_PACKUMENT_REFRESH_SECONDS) | .value" 600
expect "serve trusts where a remote's tag points until the interval the chart sets" \
  "$(env "$serve" VAUBAN_OCI_TAG_REFRESH_SECONDS) | .value" 600
expect "serve sends no npm upstream a token unless a Secret is named" \
  "$(env "$serve" VAUBAN_NPM_UPSTREAM_CREDENTIALS) | .name" "" --set registry.npmUpstreamCredentialsSecret.name=
for checking in work maintain; do
  expect "$checking checks signatures against the trusted root the operator gives" \
    "$(env "${!checking}" VAUBAN_TRUSTED_ROOT) | .value" /etc/vauban/trusted-root/trusted_root.json
  expect "$checking mounts that root's ConfigMap" \
    "${!checking} | .volumes[] | select(.name == \"trusted-root\") | .configMap.name" vauban-trusted-root
  expect "$checking finds the root under the name it reads, whatever its key" \
    "${!checking} | .volumes[] | select(.name == \"trusted-root\") | .configMap.items[0] | .key + \" \" + .path" \
    "private.json trusted_root.json" --set registry.trustedRootConfigMap.key=private.json
  expect "$checking keeps the root built in unless a ConfigMap is named" \
    "$(env "${!checking}" VAUBAN_TRUSTED_ROOT) | .name" "" --set registry.trustedRootConfigMap.name=
  expect "$checking mounts nothing of the operator's when it needs nothing" \
    "${!checking} | .volumes[] | select(has(\"emptyDir\") | not) | .name" "" \
    --set registry.trustedRootConfigMap.name= --set registry.npmUpstreamCredentialsSecret.name= \
    --set registry.upstreamCredentialsSecret.name= \
    --set-json 'maintain.advisories.feeds=[]'
done
expect "maintain waits the grace the operator sets before collecting an unreferenced blob" \
  "$(env "$maintain" VAUBAN_GC_GRACE_SECONDS) | .value" 3600
expect "maintain keeps its own grace unless one is set" \
  "$(env "$maintain" VAUBAN_GC_GRACE_SECONDS) | .name" "" --set maintain.gcGraceSeconds=
expect "maintain drops audit partitions past the retention the operator sets" \
  "$(env "$maintain" VAUBAN_AUDIT_RETENTION_MONTHS) | .value" 24
expect "maintain keeps the whole audit record unless a retention is set" \
  "$(env "$maintain" VAUBAN_AUDIT_RETENTION_MONTHS) | .name" "" --set maintain.auditRetentionMonths=

through_vauban=(--set image.registry=vauban.example/ghcr --set 'imagePullSecrets[0].name=vauban-pull')
expect_of_every_pod "every pod pulls Vauban's images through the registry the chart names" \
  '.containers[].image' "vauban.example/ghcr/vauban-web:${version},vauban.example/ghcr/vauban:${version}" \
  "${through_vauban[@]}"
expect_of_every_pod "every pod presents the pull secret the chart names" \
  '.imagePullSecrets[0].name' vauban-pull "${through_vauban[@]}"

exit $((failures > 0))
