#!/usr/bin/env bash
# What deploy/minikube/run.sh does to the machine it runs on, against stubs of minikube, Helm and Docker.
set -euo pipefail

cd "$(dirname "$0")/../.."

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
export WORK
mkdir "$WORK/bin"

cat > "$WORK/bin/minikube" <<'STUB'
#!/usr/bin/env bash
echo "minikube $*" >>"$MACHINE/asked"
case "$*" in
  *" status") [[ -e $MACHINE/running ]] ;;
  *"get secret vauban-bootstrap --output"*) printf 'a password' | base64 ;;
  *" get "*) [[ -e $MACHINE/deployed ]] ;;
  *"--filename -") cat >>"$MACHINE/applied" ;;
esac
STUB
cat > "$WORK/bin/helm" <<'STUB'
#!/usr/bin/env bash
echo "helm $*" >>"$MACHINE/asked"
STUB
cat > "$WORK/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" != "image inspect" ]] || echo "sha256:an-image"
STUB
cat > "$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
[[ $* != *" --data @- "* ]] || cat >>"$MACHINE/sent"
if [[ $* == *" http://localhost:8280/api/tokens" ]]; then
  [[ ! -e $MACHINE/refusing-tokens ]] || exit 22
  echo '{"secret":"a-token"}'
fi
STUB
chmod +x "$WORK"/bin/*

failures=0
expect() {
  local description=$1; shift
  if "$@"; then echo "ok   $description"; else echo "FAIL $description"; failures=$((failures + 1)); fi
}
# A new machine in the state the arguments name: running, deployed, refusing-tokens.
machine() {
  MACHINE=$(mktemp -d -p "$WORK")
  export MACHINE
  touch "$MACHINE/asked"
  local state
  for state in "$@"; do touch "$MACHINE/$state"; done
}
ran() { PATH="$WORK/bin:$PATH" ./deploy/minikube/run.sh "$@" >"$MACHINE/out" 2>&1 || { cat "$MACHINE/out"; return 1; }; }
asked() { grep -qE -- "$1" "$MACHINE/asked"; }
never_asked() { ! asked "$1"; }
prints() { grep -qE -- "$1" "$MACHINE/out"; }
applied() { grep -qE -- "$1" "$MACHINE/applied"; }
leaves_nothing_to_fill() { [[ -s $MACHINE/applied ]] && ! grep -E '[A-Z]+_(IMAGE|CHECKSUM)' "$MACHINE/applied"; }
gives_no_pod_a_token() {
  [[ $(grep -c '^kind: Deployment$' "$MACHINE/applied") == $(grep -c '^      automountServiceAccountToken: false$' "$MACHINE/applied") ]]
}
names_its_own_cluster_alone() { ! grep -vE '^(minikube --profile|helm --kube-context) vauban-local ' "$MACHINE/asked"; }
signs_in_as_its_own_cluster() { ! grep -E ' kubectl -- ' "$MACHINE/asked" | grep -qvE ' kubectl -- --context vauban-local '; }

machine
expect "a machine whose minikube is not started is brought up" ran up
expect "by starting it" asked ' start --driver=docker '
expect "without changing the cluster kubectl talks to" asked ' start .*--keep-context'
expect "on this machine's loopback alone" asked ' start .*--ports=127\.0\.0\.1:8280:30080$'
expect "with every image named" leaves_nothing_to_fill
expect "and no pod given a token for the cluster" gives_no_pod_a_token
expect "and the password to sign in with printed" prints 'as operator, with the password a password$'
expect "and Grafana beside it" applied '^metadata: \{ name: grafana \}'
expect "with Vauban's dashboard" asked ' create configmap grafana-dashboard --from-file=observability/grafana-dashboard.json '
expect "which is told how many pods there should be" applied 'kube_deployment_spec_replicas'
expect "and how PostgreSQL is doing" applied '^metadata: \{ name: postgres-exporter \}'
expect "with the statements it finds slow" asked ' exec deployment/postgres -- psql .*CREATE EXTENSION IF NOT EXISTS pg_stat_statements'
expect "whose metrics name repositories, as a token of the operator's allows" \
  asked ' create secret generic vauban-metrics --from-literal=token=a-token$'
expect "issued under a name of its own, as no name is given twice" grep -qE '"name": "metrics-[0-9]+"' "$MACHINE/sent"
expect "and where to find it printed" prints ' http://localhost:8280/grafana/'
expect "no other cluster is touched" names_its_own_cluster_alone
expect "nor shown the credentials of another" signs_in_as_its_own_cluster

machine running deployed
expect "a running install is brought up to this tree" ran up --set serve.replicas=4
expect "without starting minikube again" never_asked ' start '
expect "keeping its passwords and keys" never_asked 'create secret'
expect "with the settings given to Helm" asked '^helm .* --set serve.replicas=4 '

machine refusing-tokens
expect "an install refused a token for its metrics is not said to be up" eval '! ran up'
expect "and keeps no empty one" never_asked 'create secret generic vauban-metrics'

machine running deployed
VAUBAN_TELEMETRY=off expect "a running install is brought up without Grafana" ran up
expect "which is taken away" asked ' delete --ignore-not-found --filename -$'
expect "with the dashboard" asked ' delete configmap grafana-dashboard --ignore-not-found$'
expect "and its collector" never_asked '^helm .*telemetry-values'
expect "and named nowhere" eval '! prints grafana'

machine running deployed
ran soak 0 >/dev/null || true
expect "a soak's token bears a name of its own, as no name is given twice" grep -qE '"name": "soak-[0-9]+"' "$MACHINE/sent"

machine running deployed
expect "an install is taken down" ran down
expect "with its minikube" asked ' delete$'
expect "and no other" names_its_own_cluster_alone

exit $((failures > 0))
