#!/usr/bin/env bash
# Refuses a pull request SonarQube Cloud has an unresolved finding on: an open issue, or a security hotspot to review.
# Usage: SONAR_TOKEN=… sonar-findings.sh <pull request>
set -euo pipefail
shopt -s inherit_errexit
pull_request=$1
project=$(sed -n 's/^sonar.projectKey=//p' sonar-project.properties)

ask() { curl -sSf --retry 5 --retry-all-errors --oauth2-bearer "$SONAR_TOKEN" "https://sonarcloud.io/api/$1&pullRequest=$pull_request&ps=100$2"; }
issues=$(ask "issues/search?componentKeys=$project" "&issueStatuses=OPEN,CONFIRMED")
hotspots=$(ask "hotspots/search?projectKey=$project" "&status=TO_REVIEW")
found=$(jq -es 'map(.paging.total | numbers) | select(length == 2) | add' <<<"$issues $hotspots") ||
  { echo "SonarQube Cloud did not say what it found" >&2; exit 1; }
((found)) || { echo "no unresolved finding"; exit 0; }
jq -r '(.issues // .hotspots)[] | "\(.component | sub("^[^:]*:"; "")):\(.line // 1) \(.rule // .ruleKey) \(.message)"' <<<"$issues $hotspots" >&2
echo "$found to fix, or to accept with its reason on https://sonarcloud.io/project/issues?id=$project&pullRequest=$pull_request, then run this job again" >&2
exit 1
