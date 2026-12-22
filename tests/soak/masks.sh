#!/usr/bin/env bash
# What a public CI log must not name: the hosts of an install and of its cluster's API server, and
# their addresses, which curl's and kubectl's errors repeat. Printed as the masks GitHub applies.
set -euo pipefail

{
  echo "${1:?the registry URL}"
  kubectl config view --raw -o jsonpath='{range .clusters[*]}{.cluster.server}{"\n"}{end}'
} | while read -r url; do
  host=${url#*://} host=${host%%/*} host=${host%:*}
  printf '%s\n' "$url" "$host"
  getent ahosts "$host" | cut -d' ' -f1 || true
done | sort -u | sed -n 's/^./::add-mask::&/p'
