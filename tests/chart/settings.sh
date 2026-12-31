#!/usr/bin/env bash
# Every VAUBAN_* setting the binary reads is either passed by the chart or left to its default on
# purpose, and the chart passes nothing the binary does not read.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# Settings the chart leaves to the binary's default, each for a reason.
LEFT_TO_THE_DEFAULT=(
  VAUBAN_LISTEN                                # 0.0.0.0:8080, the port the chart's Services target
  VAUBAN_CACHE_DIRECTORY                       # /var/cache/vauban, where the chart mounts the disk cache
  VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER   # work's hard limits on reading a layer, documented in the
  VAUBAN_EXTRACTION_INFLATED_BYTES_PER_IMAGE   # documentation and not offered as chart values
  VAUBAN_EXTRACTION_ENTRIES
  VAUBAN_EXTRACTION_PATH_DEPTH
  VAUBAN_EXTRACTION_PACKAGE_DATABASE_BYTES
  VAUBAN_EXTRACTION_EXECUTABLE_BYTES
  VAUBAN_EXTRACTION_DURATION_SECONDS
  VAUBAN_MIGRATION_PATIENCE_SECONDS            # the hook's four attempts end within Helm's five minutes
)

read_by_the_binary() {
  grep -rhoE --include='*.rs' --exclude-dir=tests 'env *= *"VAUBAN_[A-Z0-9_]+"|env::var(_os)?\("VAUBAN_[A-Z0-9_]+"\)' \
    "${ROOT}/crates" | grep -oE 'VAUBAN_[A-Z0-9_]+' | sort -u
}
set_by_the_chart() {
  grep -rhoE 'VAUBAN_[A-Z0-9_]+' "${ROOT}/deploy/chart/vauban/templates" | sort -u
}
left_to_the_default() { printf '%s\n' "${LEFT_TO_THE_DEFAULT[@]}" | grep . | sort -u || true; }

failures=0
unset_settings=$(comm -23 <(read_by_the_binary) <(sort -u <(set_by_the_chart) <(left_to_the_default)))
if [[ -z "${unset_settings}" ]]; then
  echo "ok   every setting the binary reads is passed by the chart or left to its default on purpose"
else
  echo "FAIL read by the binary, but neither passed by the chart nor left to its default:" ${unset_settings}
  failures=$((failures + 1))
fi
unread_settings=$(comm -13 <(read_by_the_binary) <(set_by_the_chart))
if [[ -z "${unread_settings}" ]]; then
  echo "ok   the chart passes nothing the binary does not read"
else
  echo "FAIL passed by the chart, but read by nothing:" ${unread_settings}
  failures=$((failures + 1))
fi

exit "${failures}"
