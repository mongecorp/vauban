#!/usr/bin/env bash
# What merged-coverage.sh makes of a file two test binaries measured, one under a path of its own.
set -euo pipefail
cd "$(dirname "$0")/../.."
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

{
  printf 'SF:crates/app/src/connection.rs\nDA:1,2\nDA:2,0\nDA:3,0\nLF:3\nLH:1\nend_of_record\n'
  printf 'SF:crates/app/tests/it/../../src/connection.rs\nDA:1,1\nDA:2,4\nDA:3,0\nLF:3\nLH:2\nend_of_record\n'
  printf 'SF:crates/app/tests/it/connection.rs\nDA:1,1\nLF:1\nLH:1\nend_of_record\n'
} >"${WORK}/rust.lcov"

merged="$(./scripts/ci/merged-coverage.sh "${WORK}/rust.lcov")"

expected="$(printf 'SF:crates/app/src/connection.rs\nDA:1,3\nDA:2,4\nDA:3,0\nLF:3\nLH:2\nend_of_record')"
if [[ $merged != "$expected" ]]; then
  echo "FAIL a file measured twice is told once, its lines counted together, and no test is"
  diff <(echo "$expected") <(echo "$merged") || true
  exit 1
fi
echo "ok   a file measured twice is told once, its lines counted together, and no test is"
