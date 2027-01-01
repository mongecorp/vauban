#!/usr/bin/env bash
# The network policy renders valid peers in every combination of its values, above all the defaults:
# Kubernetes refuses an empty peer (`from: [{}]` or `to: [{}]`), so an open edge and the default DNS
# egress must leave the peer list out, not render an empty one.
set -euo pipefail

chart="$(dirname "$0")/../../deploy/chart"
failures=0

# The policy on, with the values given as JSON for networkPolicy, read back through a jq query.
render() {
  local network_policy=$1
  shift
  helm template vauban "$chart/vauban" --values "$chart/lint-values.yaml" \
    --set-json "networkPolicy=$network_policy" "$@"
}

expect() {
  local description=$1 network_policy=$2 query=$3 expected=$4 rendered actual
  if ! rendered=$(render "$network_policy" 2>&1); then
    echo "FAIL $description: the chart did not render: $rendered"; failures=$((failures + 1)); return
  fi
  actual=$(yq -rs "$query" <<<"$rendered")
  if [[ $actual != "$expected" ]]; then
    echo "FAIL $description: got '$actual', expected '$expected'"; failures=$((failures + 1)); return
  fi
  echo "ok   $description"
}

defaults='{"enabled":true,"edge":[],"scraper":[],"egress":[],"dns":{"namespaceSelector":{},"podSelector":{}}}'
confined='{"enabled":true,"edge":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"gw"}}}],"scraper":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"mon"}}}],"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{"protocol":"TCP","port":5432}]}],"dns":{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{}}}'

# No rule names an empty peer, which Kubernetes refuses, in any default-or-set combination.
empty_peers='[.[].spec.ingress[]?.from[]?, .[].spec.egress[]?.to[]?] | map(select(. == {})) | length'
expect "the defaults name no empty peer" "$defaults" "$empty_peers" 0
expect "a confined policy names no empty peer" "$confined" "$empty_peers" 0

# An open edge lets any pod reach 8080, by leaving the peer list out rather than rendering an empty one.
open_edge='[.[] | select(.metadata.name=="vauban-edge") | .spec.ingress[0]] | first | (has("from") | not) and (.ports[0].port == 8080)'
expect "an open edge allows 8080 from anywhere" "$defaults" "$open_edge" true

# The inner pods take no ingress when nothing scrapes them.
inner_ingress='[.[] | select(.metadata.name=="vauban-inner") | .spec.ingress] | first'
expect "the inner pods deny ingress without a scraper" "$defaults" "$inner_ingress" '[]'

# DNS is always reachable: every policy carries an egress rule opening port 53.
dns='[.[] | select(.kind=="NetworkPolicy") | ([.spec.egress[]?.ports[]?.port] | index(53) != null)] | all'
expect "every policy allows DNS" "$defaults" "$dns" true
expect "every policy allows DNS when confined" "$confined" "$dns" true

# With no egress named, every destination stays reachable, through one catch-all rule.
catch_all='[.[] | select(.metadata.name=="vauban-edge") | .spec.egress[]] | map(select(. == {})) | length'
expect "an unconfined egress keeps a catch-all rule" "$defaults" "$catch_all" 1
expect "a confined egress drops the catch-all rule" "$confined" "$catch_all" 0

if (( failures > 0 )); then
  echo "$failures network-policy checks failed"; exit 1
fi
echo "all network-policy checks passed"
