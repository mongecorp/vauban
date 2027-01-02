#!/usr/bin/env bash
# CI jobs at once on a few serves held to the chart's memory limit, more at each step: how many they
# hold, and that past it they slow down or ask to be retried, never restart. A job does what every
# file of scenarios/ says: install, resolve, pull, push. Each step starts with nothing of its remotes kept,
# then asks for everything again; started `kept`, one job fills the remotes first and every step finds
# them full. Started with a share, one job fills the remotes first, then that share of what each job asks
# is its own, never asked before: what teams that build different things ask. What is pulled through is
# made up, and served by this machine.
# Usage: run.sh <backend-image> [jobs at each step] [replicas] [scenarios] [empty|kept|<percent of its own>]
#   e.g. run.sh vauban:candidate-production "10 20 40" 2 "npm oci" kept
#   VAUBAN_LOAD_MEMORY_MIB   each serve's memory limit, the chart's 512 by default
set -euo pipefail

image=${1:?the vauban image}
read -ra steps <<<"${2:-2}"
replicas=${3:-2}
start=${5:-empty}

cd "$(dirname "$0")/../.."
source tests/support/serve.sh
read -ra scenarios <<<"${4:-$(basename -s .sh tests/load/scenarios/*.sh | xargs)}"
# shellcheck disable=SC1090
for scenario in "${scenarios[@]}"; do source "tests/load/scenarios/$scenario.sh"; done

MEMORY_LIMIT=$((${VAUBAN_LOAD_MEMORY_MIB:-512} * 1024 * 1024))
HIGHEST_MEMORY_PERCENT=90
SLOWEST_REQUEST_SECONDS=300
FIRST_PORT=18090
UPSTREAM_PORT=18089
# shellcheck disable=SC2034 # the scenarios declare their remotes over it
UPSTREAM="http://127.0.0.1:$UPSTREAM_PORT"

export COMPOSE_PROJECT_NAME=vauban-load
compose=(docker compose -f deploy/local/compose.yaml -f tests/load/compose.yaml)
work=$(mktemp -d)
export VAUBAN_LOAD_GARAGE="$work/garage.toml"
sed 's/^db_engine = .*/db_engine = "lmdb"/' deploy/local/garage.toml >"$VAUBAN_LOAD_GARAGE"
chmod 644 "$VAUBAN_LOAD_GARAGE"
serves=()
for ((replica = 0; replica < replicas; replica++)); do serves+=("load-serve-$replica"); done

down() {
  kill "${upstream:-}" 2>/dev/null || true
  docker rm -f "${serves[@]}" >/dev/null 2>&1 || true
  "${compose[@]}" down -v >/dev/null 2>&1 || true
}
trap 'down; rm -rf "$work"' EXIT
down
if docker ps --format '{{.Ports}}' | grep -qE ':(5432|9000)->'; then
  echo "run.sh: another stack holds 5432 or 9000; stop it first" >&2
  exit 1
fi

# The remotes a step asks: its own, or the ones every step shares.
remotes_of() { if [[ $start == empty ]]; then echo "$1"; else echo kept; fi; }

# Whether what bears that number, as spread as the sizes are, is each job's own.
own_percent=0
is_own() { (($1 * 37 % 100 < own_percent)); }

declared() {
  local step scenario
  for step in "${steps[@]}"; do
    for scenario in "${scenarios[@]}"; do "${scenario}_repositories" "$(remotes_of "$step")"; done
  done | sort -u | paste -sd,
}

export VAUBAN_OCI_ENABLED=true VAUBAN_BOOTSTRAP_PRINCIPAL="$PRINCIPAL" VAUBAN_BOOTSTRAP_PASSWORD="$PASSWORD"
VAUBAN_TOKEN_SIGNING_KEYS="run=$(openssl rand -base64 32)"
VAUBAN_REPOSITORIES=$(declared)
export VAUBAN_TOKEN_SIGNING_KEYS VAUBAN_REPOSITORIES
settings=()
for name in DATABASE_URL VAUBAN_MIGRATION_DATABASE_URL VAUBAN_AUDIT_DATABASE_URL PGSSLMODE PGSSLROOTCERT \
  VAUBAN_S3_ENDPOINT VAUBAN_S3_REGION VAUBAN_S3_BUCKET VAUBAN_S3_ACCESS_KEY_ID VAUBAN_S3_SECRET_ACCESS_KEY \
  VAUBAN_OCI_ENABLED VAUBAN_BOOTSTRAP_PRINCIPAL VAUBAN_BOOTSTRAP_PASSWORD VAUBAN_TOKEN_SIGNING_KEYS \
  VAUBAN_REPOSITORIES; do
  settings+=(--env "$name")
done
backend() {
  docker run --read-only --network host "${settings[@]}" -v "$PGSSLROOTCERT:$PGSSLROOTCERT:ro" "$@"
}

mkdir "$work/upstream"
python3 tests/load/upstream.py "$UPSTREAM_PORT" "$work/upstream" &
upstream=$!
./deploy/local/postgres/certificates.sh
for service in postgres garage; do just pulled "$service" >/dev/null; done
"${compose[@]}" --progress quiet up -d --wait postgres garage
./deploy/local/garage-bootstrap.sh
backend --rm "$image" migrate >/dev/null
# Restarted when it ends, as a pod's container is.
for ((replica = 0; replica < replicas; replica++)); do
  backend -d --name "${serves[replica]}" --restart always --memory "$MEMORY_LIMIT" --memory-swap "$MEMORY_LIMIT" \
    --env VAUBAN_LISTEN="127.0.0.1:$((FIRST_PORT + replica))" "$image" serve >/dev/null
  curl -sf --retry 50 --retry-connrefused --retry-delay 1 -o /dev/null "http://127.0.0.1:$((FIRST_PORT + replica))/health"
done
BASE="http://127.0.0.1:$FIRST_PORT"
# shellcheck disable=SC2034 # the scenarios send it
token=$(mint_token)
until [[ -e $work/upstream/packages ]]; do kill -0 "$upstream"; sleep 0.2; done

# curl, each request answered as `<served|retry|failed> <seconds> <status>`: one Vauban asks to send
# again later is not a failure, one cut short is, whatever its status.
requests() {
  curl -s --max-time "$SLOWEST_REQUEST_SECONDS" \
    -w '%{http_code} %{exitcode} %{time_total} %header{retry-after}\n' "$@" | awk '{
      if ($1 ~ /^2/ && $2 == 0) came = "served"
      else if (($1 == 429 || $1 == 503) && $2 == 0 && $4 != "") came = "retry"
      else came = "failed"
      print came, $3, $1 }' || true
}

failures=0
broken=0
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
# What ends the climb: past it, the serves no longer hold the load.
breaks() { fail "$1"; broken=1; }

# The most memory a serve was charged for since it last started, in bytes, under either cgroup version.
highest_memory() {
  local id
  id=$(docker inspect --format '{{.Id}}' "$1")
  find /sys/fs/cgroup -path "*$id*" \( -name memory.peak -o -name memory.max_usage_in_bytes \) -exec cat {} + 2>/dev/null |
    sort -n | tail -1 | grep . || echo 0
}

serves_held() {
  local serve restarts memory percent
  for serve in "${serves[@]}"; do
    restarts=$(docker inspect --format '{{.RestartCount}}' "$serve")
    if ((restarts > 0)); then
      breaks "$serve restarted $restarts times"
      continue
    fi
    memory=$(highest_memory "$serve")
    percent=$((memory * 100 / MEMORY_LIMIT))
    echo "     $serve: no restart, $((memory / 1024 / 1024)) MiB at most, $percent% of its limit"
    if ((memory == 0)); then fail "the memory $serve took could not be read"; fi
    if ((percent > HIGHEST_MEMORY_PERCENT)); then fail "$serve took more than $HIGHEST_MEMORY_PERCENT% of its limit"; fi
  done
}

retried=0
jobs_at_once() {
  local jobs=$1 described=$2 started=$SECONDS answers=$work/answers running=() job scenario base count
  local remotes
  remotes=$(remotes_of "$jobs")
  rm -rf "$answers"
  mkdir "$answers"
  echo "→ $jobs CI jobs at once, $described"
  for ((job = 0; job < jobs; job++)); do
    base="http://127.0.0.1:$((FIRST_PORT + job % replicas))"
    for scenario in "${scenarios[@]}"; do
      "${scenario}_job" "$base" "$remotes" "$jobs-$job" >"$answers/$scenario-$job" &
      running+=($!)
    done
  done
  # A job stops early on a request it lost, which its answers tell.
  wait "${running[@]}" || true
  echo "     over after $((SECONDS - started)) s"
  for scenario in "${scenarios[@]}"; do
    cat "$answers/$scenario"-* >"$answers/$scenario"
    sort -n -k2 "$answers/$scenario" | awk -v name="$scenario" '
      { seconds[NR] = $2; came[$1]++; if ($1 != "served") statuses[$3]++ }
      END {
        printf "     %s: %d served, %d asked to retry, %d failed; half within %.2f s, 95%% within %.2f s", name,
          came["served"], came["retry"], came["failed"], seconds[int((NR + 1) / 2)], seconds[int((NR * 95 + 99) / 100)]
        for (status in statuses) printf "; %d × %s", statuses[status], status
        print "" }'
    count=$(grep -c ^failed "$answers/$scenario" || true)
    if ((count > 0)); then breaks "$count $scenario requests failed"; fi
    for ((job = 0; job < jobs; job++)); do
      [[ -s $answers/$scenario-$job ]] || breaks "a $scenario job was answered nothing"
    done
    retried=$((retried + $(grep -c ^retry "$answers/$scenario" || true)))
  done
  serves_held
}

held=0
described="everything kept"
if [[ $start != empty ]]; then jobs_at_once 1 "to fill the remotes"; fi
if [[ $start == [0-9]* ]]; then own_percent=$start described="$start% of what each asks its own, the rest kept"; fi
for step in "${steps[@]}"; do
  if [[ $start == empty ]]; then jobs_at_once "$step" "nothing kept yet"; fi
  ((broken == 0)) || break
  jobs_at_once "$step" "$described"
  ((broken == 0)) || break
  if ((retried == 0)); then held=$step; fi
done

if ((failures > 0)); then
  for serve in "${serves[@]}"; do echo "── the last lines of $serve"; docker logs --tail 5 "$serve" 2>&1 | cut -c1-500; done
fi
echo "load: $replicas serves of $((MEMORY_LIMIT / 1024 / 1024)) MiB held $held CI jobs at once, their remotes $start at first, none asked to retry"
exit $((failures > 0))
