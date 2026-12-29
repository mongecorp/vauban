#!/usr/bin/env bash
# `prune-build.sh` keeps every build unit the gates still use and drops the rest, in the per-crate
# layout cargo writes (`build/<crate>/<hash>/`) as in the flat one (`deps/<crate>-<hash>`).
# Cargo is stubbed: it reports the units it would use, as `--message-format=json` does.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

live=1111111111111111
stale=2222222222222222
flat_live=3333333333333333
flat_stale=4444444444444444

mkdir -p "${WORK}/bin" \
  "${WORK}/target/debug/build/vauban/${live}/out" "${WORK}/target/debug/build/vauban/${stale}/out" \
  "${WORK}/target/debug/deps" "${WORK}/target/debug/incremental/vauban-x" "${WORK}/target/llvm-cov-target/debug"
touch "${WORK}/target/debug/build/vauban/${live}/out/vauban-${live}" \
  "${WORK}/target/debug/build/vauban/${stale}/out/vauban-${stale}" \
  "${WORK}/target/debug/deps/libaxum-${flat_live}.rlib" "${WORK}/target/debug/deps/libaxum-${flat_stale}.rlib"

cat > "${WORK}/bin/cargo" <<STUB
#!/usr/bin/env bash
echo '{"reason":"compiler-artifact","filenames":["${WORK}/target/debug/build/vauban/${live}/out/vauban-${live}"],"executable":null}'
echo '{"reason":"compiler-artifact","filenames":["${WORK}/target/debug/deps/libaxum-${flat_live}.rlib"],"executable":null}'
STUB
chmod +x "${WORK}/bin/cargo"

(cd "${WORK}" && PATH="${WORK}/bin:${PATH}" "${ROOT}/scripts/ci/prune-build.sh") > "${WORK}/out" 2>&1

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
expect "a unit the gates use is kept, in the per-crate layout" test -d "${WORK}/target/debug/build/vauban/${live}"
expect "a unit nothing uses is dropped, in the per-crate layout" test ! -e "${WORK}/target/debug/build/vauban/${stale}"
expect "a unit the gates use is kept, in the flat layout" test -e "${WORK}/target/debug/deps/libaxum-${flat_live}.rlib"
expect "a unit nothing uses is dropped, in the flat layout" test ! -e "${WORK}/target/debug/deps/libaxum-${flat_stale}.rlib"
expect "incremental state is dropped" test ! -e "${WORK}/target/debug/incremental"
expect "the build that measures coverage is dropped, as nothing reads it again" test ! -e "${WORK}/target/llvm-cov-target"

exit "${failures}"
