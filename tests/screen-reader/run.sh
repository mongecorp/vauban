#!/usr/bin/env bash
# What a screen reader is told, against a fresh install: a database of its own, migrated from
# nothing, under the journeys' serve and the SPA's dev server.

set -euo pipefail

cd "$(dirname "$0")/../.."

FRESH="vauban_screen_reader"
# The cluster's superuser, as deploy/local/compose.yaml and CI start it.
SUPERUSER="postgres://postgres:postgres@localhost:5432"

psql "${SUPERUSER}/postgres" -q -c "DROP DATABASE IF EXISTS ${FRESH} WITH (FORCE)" \
  -c "CREATE DATABASE ${FRESH}"
sed -n '/^CREATE SCHEMA/,$p' deploy/local/initdb/01-roles.sql | psql "${SUPERUSER}/${FRESH}" -q

export DATABASE_URL="postgres://vauban_app:app_pw@localhost:5432/${FRESH}"
export VAUBAN_MIGRATION_DATABASE_URL="postgres://vauban_migration:migration_pw@localhost:5432/${FRESH}"
export VAUBAN_AUDIT_DATABASE_URL="postgres://vauban_audit_writer:audit_pw@localhost:5432/${FRESH}"
cargo run --quiet --bin vauban -- migrate

./tests/e2e/run.sh --config playwright.screen-reader.config.ts "$@"
