#!/usr/bin/env bash
# What deploy/microk8s/run.sh does to the machine it runs on, against stubs of snap, MicroK8s and Docker.
set -euo pipefail

cd "$(dirname "$0")/../.."

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
export WORK
mkdir "$WORK/bin"
ln -s "$(command -v just)" "$WORK/bin/just"

cat > "$WORK/microk8s" <<'STUB'
#!/usr/bin/env bash
echo "microk8s $*" >>"$MACHINE/asked"
case "$*" in
  start) touch "$MACHINE/running" ;;
  "status --addon"*) if [[ -e $MACHINE/enabled-$3 ]]; then echo enabled; else echo disabled; fi ;;
  "enable "*) touch "$MACHINE/enabled-$2" ;;
  status) if [[ -e $MACHINE/running ]]; then echo "microk8s is running"; else echo "microk8s is not running"; fi ;;
  *"get secret vauban-bootstrap --output"*) printf 'a password' | base64 ;;
  *" get "*) [[ -e $MACHINE/deployed ]] ;;
  *"--filename -" | "ctr image import -") cat >>"$MACHINE/applied" ;;
esac
STUB
cat > "$WORK/bin/sudo" <<'STUB'
#!/usr/bin/env bash
exec "$@"
STUB
cat > "$WORK/bin/snap" <<'STUB'
#!/usr/bin/env bash
echo "snap $*" >>"$MACHINE/asked"
cp "$WORK/microk8s" "$MACHINE/microk8s" && touch "$MACHINE/running"
STUB
cat > "$WORK/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" != "image inspect" ]] || echo "sha256:an-image"
STUB
printf '#!/usr/bin/env bash\n' > "$WORK/bin/curl"
chmod +x "$WORK"/microk8s "$WORK"/bin/{sudo,snap,docker,curl}

failures=0
expect() {
  local description=$1; shift
  if "$@"; then echo "ok   $description"; else echo "FAIL $description"; failures=$((failures + 1)); fi
}
# A new machine in the state the arguments name: installed, running, deployed.
machine() {
  MACHINE=$(mktemp -d -p "$WORK")
  export MACHINE
  touch "$MACHINE/asked"
  local state
  for state in "$@"; do
    if [[ $state == installed ]]; then cp "$WORK/microk8s" "$MACHINE/microk8s"; else touch "$MACHINE/$state"; fi
  done
}
# /snap/bin is left out of the path: a MicroK8s this machine has is never touched.
ran() {
  PATH="$MACHINE:$WORK/bin:/usr/bin:/bin" ./deploy/microk8s/run.sh "$@" >"$MACHINE/out" 2>&1 || { cat "$MACHINE/out"; return 1; }
}
asked() { grep -qE -- "$1" "$MACHINE/asked"; }
never_asked() { ! asked "$1"; }
prints() { grep -qE -- "$1" "$MACHINE/out"; }
leaves_nothing_to_fill() { [[ -s $MACHINE/applied ]] && ! grep -E '[A-Z]+_IMAGE|EDGE_PORT' "$MACHINE/applied"; }
asked_once() { [[ $(wc -l <"$MACHINE/asked") == 1 ]]; }

machine
expect "a machine without MicroK8s is brought up" ran up
expect "by installing it" asked '^snap install microk8s --classic$'

machine installed
expect "a stopped MicroK8s is brought up" ran up
expect "by starting it" asked '^microk8s start$'
expect "without installing it again" never_asked '^snap '
expect "with the storage its databases are kept on" asked '^microk8s enable hostpath-storage$'
expect "with every image and port named" leaves_nothing_to_fill
expect "and the password to sign in with printed" prints 'as operator, with the password a password$'

machine installed running deployed
expect "a running install is brought up to this tree" ran up --set serve.replicas=4
expect "without starting MicroK8s again" never_asked '^microk8s start$'
expect "keeping its passwords and keys" never_asked 'create secret'
expect "with the settings given to Helm" asked 'helm3 upgrade .* --set serve.replicas=4 '

machine installed running deployed
expect "an install is taken down" ran down
expect "with its namespace" asked 'kubectl delete namespace vauban-local '
expect "and nothing else of the cluster's" asked_once

exit $((failures > 0))
