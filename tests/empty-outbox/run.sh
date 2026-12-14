#!/usr/bin/env bash
# `empty-outbox` empties the outbox of the `just up` database only: any other database is refused before psql runs.
# `just test` starts from it, so no test waits behind events an earlier run left undelivered.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

mkdir "${WORK}/bin"
printf '#!/usr/bin/env bash\necho "$*" >> %q\n' "${WORK}/psql-calls" > "${WORK}/bin/psql"
chmod +x "${WORK}/bin/psql"

empty_outbox() { (cd "${ROOT}" && env "$@" just empty-outbox) > "${WORK}/out" 2>&1; }
pending_events() { psql "${DATABASE_URL}" -Atc "SELECT count(*) FROM outbox"; }

failures=0
expect() {
  local description="$1"; shift
  if "$@"; then echo "ok   ${description}"; else echo "FAIL ${description}"; failures=$((failures + 1)); fi
}
refuses_another_database() {
  ! empty_outbox PATH="${WORK}/bin:${PATH}" DATABASE_URL="postgres://vauban_app:app_pw@db.example.com:5432/vauban" \
    && grep -q "just up" "${WORK}/out" && [[ ! -e "${WORK}/psql-calls" ]]
}
empties_the_outbox_of_the_local_database() {
  psql "${DATABASE_URL}" -qc "INSERT INTO outbox (id, topic, payload) VALUES (gen_random_uuid(), 'empty-outbox.test', '{}')"
  empty_outbox && [[ "$(pending_events)" == 0 ]]
}

starts_the_tests_from_an_empty_outbox() {
  mkdir -p "${WORK}/tests"
  printf '#!/usr/bin/env bash\npsql "$DATABASE_URL" -Atc "SELECT count(*) FROM outbox" > %q\n' \
    "${WORK}/pending-when-tested" > "${WORK}/tests/cargo"
  printf '#!/usr/bin/env bash\n' > "${WORK}/tests/pnpm"
  chmod +x "${WORK}/tests/cargo" "${WORK}/tests/pnpm"
  psql "${DATABASE_URL}" -qc "INSERT INTO outbox (id, topic, payload) VALUES (gen_random_uuid(), 'empty-outbox.test', '{}')"
  (cd "${ROOT}" && PATH="${WORK}/tests:${PATH}" just test) > "${WORK}/out" 2>&1 \
    && [[ "$(cat "${WORK}/pending-when-tested")" == 0 ]]
}

expect "another database is refused before psql runs" refuses_another_database
expect "the outbox of the just up database is emptied" empties_the_outbox_of_the_local_database
expect "just test starts from an empty outbox" starts_the_tests_from_an_empty_outbox
exit "${failures}"
