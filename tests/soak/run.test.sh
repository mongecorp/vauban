#!/usr/bin/env bash
# The soak, against a stub registry and a stub kubectl whose events have expired: it fails on a serve
# pod evicted while it ran, and what it prints never names the install.
set -euo pipefail

cd "$(dirname "$0")/../.."

WORK="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
export WORK

cat > "$WORK/registry.py" <<'STUB'
import hashlib, http.server, os, pathlib
work, blobs = pathlib.Path(os.environ["WORK"]), {}
class Registry(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def answer(self, status, body=b""):
        self.send_response(status); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/v2/token"): return self.answer(200, b'{"token":"t"}')
        self.answer(200, blobs[self.path.rsplit("/", 1)[1]])
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        blobs["sha256:" + hashlib.sha256(body).hexdigest()] = body
        (work / "pushed").touch(); self.answer(201)
    do_PUT = do_POST
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
(work / "port.part").write_text(str(server.server_port)); (work / "port.part").rename(work / "port")
server.serve_forever()
STUB

mkdir "$WORK/bin"
cat > "$WORK/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$WORK/asked"
ended() { echo ", {\"metadata\":{\"name\":\"serve-$1\"},\"spec\":{\"containers\":[{}]},\"status\":$2}"; }
evicted='{"phase":"Failed","reason":"Evicted"}'
exited='{"phase":"Succeeded","containerStatuses":[{"restartCount":0}]}'
case "$*" in
  "config view"*) echo "https://cluster.test:6443" ;;
  *"get events"*) echo '{"items":[]}' ;;
  *"get pods"*)
    echo '{"items":[{"metadata":{"name":"serve-a"},"spec":{"nodeName":"a-node","containers":[{"resources":{"limits":{"ephemeral-storage":"1207959552"}}}]},"status":{"phase":"Running","containerStatuses":[{"restartCount":0}]}}'
    [[ $EVICTED != before ]] || ended old "$evicted"
    [[ $EVICTED != during || ! -e $WORK/pushed ]] || ended new "$evicted"
    [[ $EVICTED != cleanly || ! -e $WORK/pushed ]] || ended new "$exited"
    echo ']}' ;;
esac
STUB
chmod +x "$WORK/bin/kubectl"

python3 "$WORK/registry.py" &
until [[ -e $WORK/port ]]; do sleep 0.1; done
export VAUBAN_SOAK_PRINCIPAL=soaker VAUBAN_SOAK_TOKEN=t VAUBAN_SOAK_BLOB_SIZE=4096

failures=0
expect() {
  local description=$1; shift
  if "$@"; then echo "ok   $description"; else echo "FAIL $description"; failures=$((failures + 1)); fi
}
soaked() {
  rm -f "$WORK/pushed"
  EVICTED=$1 PATH="$WORK/bin:$PATH" just soak "http://127.0.0.1:$(<"$WORK/port")" 1 an-install >"$WORK/out" 2>&1
}
refused() { ! soaked "$1" && grep -q 'FAIL 1 serve pods stopped for good' "$WORK/out"; }
asks_only_for_its_pods() { ! grep -vE '^-n an-install get pods ' "$WORK/asked"; }
names_no_install() { ! grep -E '127\.0\.0\.1|an-install' "$WORK/out"; }
masked() {
  PATH="$WORK/bin:$PATH" just soak-masks https://vauban.test/ 2>/dev/null |
    grep -qxF "::add-mask::$1"
}

expect "a serve pod evicted during the soak fails it" refused during
expect "one evicted that stopped cleanly, which the cluster lists as completed, fails it" refused cleanly
expect "one evicted before it does not" soaked before
expect "a soak without an eviction passes" soaked never
expect "it asks the cluster for nothing but the pods of its namespace" asks_only_for_its_pods
expect "what it prints names neither the install nor its namespace" names_no_install
expect "the install's host is masked, as curl's errors name it" masked vauban.test
expect "the cluster's API server is masked, as kubectl's errors name it" masked cluster.test

exit $((failures > 0))
