#!/usr/bin/env bash
# A pull request passes only where SonarQube Cloud says it holds no unresolved finding: not when it can't tell.
# curl is stubbed: it answers with ISSUES and HOTSPOTS, or fails where one is empty.
set -euo pipefail

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
mkdir "${WORK}/bin"
cat > "${WORK}/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "${CALLS}"
case "$*" in *api/issues/search*) answer="${ISSUES}" ;; *api/hotspots/search*) answer="${HOTSPOTS}" ;; esac
[[ -n "${answer}" ]] && echo "${answer}"
STUB
chmod +x "${WORK}/bin/curl"
export CALLS="${WORK}/calls" PATH="${WORK}/bin:${PATH}" SONAR_TOKEN=token

none_issues='{"paging": {"total": 0}, "issues": []}'
none_hotspots='{"paging": {"total": 0}, "hotspots": []}'
issue='{"paging": {"total": 1}, "issues": [{"component": "p:web/a.ts", "line": 7, "rule": "typescript:S1", "message": "Say it once."}]}'
hotspot='{"paging": {"total": 1}, "hotspots": [{"component": "p:web/b.ts", "line": 9, "ruleKey": "typescript:S2", "message": "Is it safe?"}]}'

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
passes() { : > "${CALLS}"; ISSUES="$1" HOTSPOTS="$2" ./scripts/ci/sonar-findings.sh 42 > "${WORK}/said" 2>&1; }
refuses() { ! passes "$@"; }
says() { grep -qF -- "$1" "${WORK}/said"; }

expect "a pull request with no finding passes" passes "${none_issues}" "${none_hotspots}"
expect "only what is unresolved on that pull request is asked for" \
  grep -q 'pullRequest=42.*issueStatuses=OPEN,CONFIRMED' "${CALLS}"
expect "an unresolved issue is refused" refuses "${issue}" "${none_hotspots}"
expect "and told where it is" says "web/a.ts:7 typescript:S1 Say it once."
expect "a security hotspot nobody reviewed is refused" refuses "${none_issues}" "${hotspot}"
expect "and told where it is" says "web/b.ts:9 typescript:S2 Is it safe?"
expect "issues that can't be read are refused" refuses "" "${none_hotspots}"
expect "hotspots that can't be read are refused" refuses "${none_issues}" ""
expect "so is an answer with no count" refuses "{}" "${none_hotspots}"

(( failures == 0 ))
