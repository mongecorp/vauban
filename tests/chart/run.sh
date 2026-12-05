#!/usr/bin/env bash
# What the chart renders, read back from `helm template` (SAD §7.2, §7.6).
# Every case starts from lint-values.yaml, every optional branch on, and overrides with --set.
set -euo pipefail

chart="$(dirname "$0")/../../deploy/chart"
failures=0

render() {
  helm template vauban "$chart/vauban" --values "$chart/lint-values.yaml" "$@"
}

expect() {
  local description=$1 query=$2 expected=$3 actual
  shift 3
  actual=$(render "$@" | yq -r "$query")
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
  "$serve | .volumes" null --set registry.cacheDiskSize=0

expect "serve outlasts a large layer over a slow client" "$serve | .terminationGracePeriodSeconds" 1800

expect "serve scales out on network I/O" \
  'select(.kind == "HorizontalPodAutoscaler" and .metadata.name == "vauban-serve") | .spec.metrics[0].pods.metric.name' \
  container_network_transmit_bytes_per_second
expect "serve never scales on CPU" \
  'select(.kind == "HorizontalPodAutoscaler") | .spec.metrics[] | select(.type == "Resource") | .type' ""
expect "the autoscaler alone sets serve's replicas" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-serve") | .spec.replicas' null
refuses "serve keeps two replicas however quiet it is" "serve.autoscaling.minReplicas must be at least 2" \
  --set serve.autoscaling.minReplicas=1

expect "a node drain leaves serve answering" \
  'select(.kind == "PodDisruptionBudget" and .metadata.name == "vauban-serve") | .spec.maxUnavailable' 1
expect "a node drain leaves the SPA answering" \
  'select(.kind == "PodDisruptionBudget" and .metadata.name == "vauban-web") | .spec.maxUnavailable' 1

work='select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.template.spec'
expect "work delivers the outbox in its own Deployment" "$work | .containers[0].args[0]" work
expect "work reads the outbox as the application role" \
  "$(env "$work" DATABASE_URL) | .valueFrom.secretKeyRef.name" vauban-db-app
expect "work exports its backlog for the autoscaler" "$work | .containers[0].readinessProbe.httpGet.path" /metrics
expect "work has no outbox to read without a database" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .kind' "" --set serve.databaseSecret.name= --set registry.enabled=false
expect "work scales out on the outbox's depth" \
  'select(.kind == "HorizontalPodAutoscaler" and .metadata.name == "vauban-work") | .spec.metrics[0].external.metric.name' \
  vauban_outbox_depth
expect "work scales out on the age of the oldest undelivered event" \
  'select(.kind == "HorizontalPodAutoscaler" and .metadata.name == "vauban-work") | .spec.metrics[1].external.metric.name' \
  vauban_outbox_oldest_age_seconds
expect "the autoscaler alone sets work's replicas" \
  'select(.kind == "Deployment" and .metadata.name == "vauban-work") | .spec.replicas' null

scrape='select(.kind == "PodMonitor") | .spec'
expect "Prometheus scrapes serve on its http port" "$scrape | .podMetricsEndpoints[0].port" http
expect "Prometheus scrapes work on its metrics port" "$scrape | .podMetricsEndpoints[1].port" metrics
expect "Prometheus scrapes this release's pods only" \
  "$scrape | .selector.matchLabels[\"app.kubernetes.io/instance\"]" vauban
rule() { echo "select(.kind == \"PrometheusRule\") | .spec.groups[].rules[] | select(.alert == \"$1\")"; }
expect "an outbox falling behind pages" "$(rule VaubanOutboxFallingBehind) | .labels.severity" page
expect "a parked event asks for a person" "$(rule VaubanOutboxParked) | .labels.severity" ticket
expect "a failed maintain run pages" "$(rule VaubanMaintainFailed) | .labels.severity" page
expect "the maintain alert watches this release's CronJob" \
  "$(rule VaubanMaintainFailed) | .expr | test(\"vauban-maintain\")" true
expect "a read cache bypassed asks for a person" "$(rule VaubanReadCacheBypassing) | .labels.severity" ticket
expect "a full read cache never alerts" \
  'select(.kind == "PrometheusRule") | .spec.groups[].rules[] | select(.expr | test("evictions")) | .alert' ""
expect "every alert points at its runbook line" \
  'select(.kind == "PrometheusRule") | [.spec.groups[].rules[] | select(.annotations.runbook_url == null)] | length' 0
expect "nothing is scraped unless asked" 'select(.kind == "PodMonitor") | .kind' "" \
  --set monitoring.podMonitor.enabled=false

exit $((failures > 0))
