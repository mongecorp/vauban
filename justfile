set shell := ["bash", "-euo", "pipefail", "-c"]

export DATABASE_URL := env_var_or_default("DATABASE_URL", \
  "postgres://vauban_app:app_pw@localhost:5432/vauban")

export VAUBAN_MIGRATION_DATABASE_URL := env_var_or_default("VAUBAN_MIGRATION_DATABASE_URL", \
  "postgres://vauban_migration:migration_pw@localhost:5432/vauban")

PG_FLOOR := "14"

default: lint test

# ── gates ────────────────────────────────────────────────────────────────────
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cd web && pnpm exec prettier --check "src/**/*.{ts,html,css}"

test:
    cargo test --workspace
    cd web && pnpm test --no-watch

e2e:
    cd web && pnpm e2e

check-sql:
    cargo sqlx prepare --workspace --check -- --all-targets

api-spec:
    cargo run --bin vauban -- dump-openapi > contract/openapi.json
    cd web && pnpm exec openapi-typescript ../contract/openapi.json -o ../contract/ts/api.d.ts

api-check: api-spec
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ -n "$(git status --porcelain contract/)" ]]; then
      git status --short contract/
      echo "contract/ is stale or uncommitted — commit the regenerated files"
      exit 1
    fi
    oasdiff breaking contract/openapi.base.json contract/openapi.json --fail-on ERR

# ── the architecture checks ────────────────────────────────────────────
licence-check:
    cargo deny check licenses advisories bans

crate-rules:
    #!/usr/bin/env bash
    set -euo pipefail
    found=$(cargo metadata --format-version 1 --no-deps | jq -r '
      ([.packages[] | {key: .name,
                       value: (.manifest_path | capture("crates/(?<r>[^/]+)/").r)}]
        | from_entries) as $ring
      | {core:     ["core"],
         inbound:  ["core","inbound"],
         outbound: ["core","outbound"],
         infra:    ["infra"]} as $ok
      | ["vauban-telemetry"] as $crosscut
      | ["vauban-registry -> vauban-outbox"] as $named
      | .packages[]
      | .name as $from | ($ring[$from]) as $fr
      | select($ok[$fr] != null)            # the composition root is exempt
      | .dependencies[] | .name as $to | ($ring[$to]) as $tr
      | select($tr != null)
      | select($crosscut | index($to) | not)
      | select($named | index("\($from) -> \($to)") | not)
      | select($ok[$fr] | index($tr) | not)
      | "FORBIDDEN: \($fr)/\($from) -> \($tr)/\($to)"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi

conformance:
    ./tests/conformance/run.sh

airgap-test:
    ./tests/airgap/run.sh

# ── release ───────────────────────────────────────────────────────────
build:
    cargo build --release --workspace
    cd web && pnpm build
    docker build -t vauban:{{ `git describe --tags --always` }} -t vauban:latest .

sbom:
    syft scan dir:. -o cyclonedx-json=dist/sbom-source.json
    syft scan docker:vauban:latest -o cyclonedx-json=dist/sbom-image.json

sign:
    cosign sign --yes vauban:latest
    cosign attest --yes --predicate dist/sbom-image.json --type cyclonedx vauban:latest

ci: lint licence-check crate-rules check-sql api-check test e2e conformance airgap-test

# ── development ──────────────────────────────────────────────────────────────
up: && migrate
    docker compose -f deploy/local/compose.yaml up -d --wait

migrate:
    cargo run --bin vauban -- migrate

pg-floor:
    @echo {{ PG_FLOOR }}

down:
    docker compose -f deploy/local/compose.yaml down -v

serve:
    cargo watch -x 'run --bin vauban -- serve'
