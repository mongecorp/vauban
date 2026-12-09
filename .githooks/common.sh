# shellcheck shell=bash
set -uo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT" || exit 1

if [[ -t 2 ]]; then
  RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; DIM=$'\033[2m'; OFF=$'\033[0m'
else
  RED=''; YEL=''; GRN=''; DIM=''; OFF=''
fi

FAILED=0

die()  { printf '%s✗%s %s\n' "$RED" "$OFF" "$*" >&2; FAILED=1; }
warn() { printf '%s!%s %s\n' "$YEL" "$OFF" "$*" >&2; }
step() { printf '%s·%s %s\n' "$DIM" "$OFF" "$*" >&2; }
ok()   { printf '%s✓%s %s\n' "$GRN" "$OFF" "$*" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

run() {
  local label=$1; shift
  step "$label"
  "$@" || die "$label"
}

finish() {
  (( FAILED )) && printf '\n%s%s blocked — fix the above, or set VAUBAN_SKIP_HOOKS=1 to bypass.%s\n' \
    "$RED" "$(basename "$0")" "$OFF" >&2
  exit "$FAILED"
}
