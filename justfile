set shell := ["bash", "-euo", "pipefail", "-c"]

export DATABASE_URL := env_var_or_default("DATABASE_URL", \
  "postgres://vauban_app:app_pw@localhost:5432/vauban")

# Builds read the committed .sqlx metadata, so the binary that migrates compiles before the schema exists.
export SQLX_OFFLINE := "true"

export VAUBAN_MIGRATION_DATABASE_URL := env_var_or_default("VAUBAN_MIGRATION_DATABASE_URL", \
  "postgres://vauban_migration:migration_pw@localhost:5432/vauban")

export VAUBAN_AUDIT_DATABASE_URL := env_var_or_default("VAUBAN_AUDIT_DATABASE_URL", \
  "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban")

# Garage from `just up`; development values only.
export VAUBAN_S3_ENDPOINT := env_var_or_default("VAUBAN_S3_ENDPOINT", "http://localhost:9000")
export VAUBAN_S3_REGION := env_var_or_default("VAUBAN_S3_REGION", "garage")
export VAUBAN_S3_BUCKET := env_var_or_default("VAUBAN_S3_BUCKET", "vauban")
export VAUBAN_S3_ACCESS_KEY_ID := env_var_or_default("VAUBAN_S3_ACCESS_KEY_ID", \
  "GK00000000000000000000000a")
export VAUBAN_S3_SECRET_ACCESS_KEY := env_var_or_default("VAUBAN_S3_SECRET_ACCESS_KEY", \
  "0000000000000000000000000000000000000000000000000000000000000000")

PG_FLOOR := "14"

REGISTRY := env_var_or_default("VAUBAN_REGISTRY", "ghcr.io/mongecorp")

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
    ./tests/e2e/run.sh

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

chart-check:
    helm lint --strict deploy/chart/vauban --values deploy/chart/lint-values.yaml
    helm lint --strict deploy/chart/vauban --values deploy/chart/lint-values.yaml \
      --values deploy/chart/lint-values-gateway.yaml
    ./tests/chart/run.sh

# ── the architecture checks ────────────────────────────────────────────
licence-check:
    cargo deny check licenses advisories bans

crate-rules:
    #!/usr/bin/env bash
    set -euo pipefail
    found=$(cargo metadata --format-version 1 --no-deps | jq -r '
      ([.packages[] | {key: .name,
                       value: (.manifest_path | capture("crates/(?<b>[^/]+)/").b)}]
        | from_entries) as $bucket
      | {contexts: ["contexts","shared"],
         shared:   ["shared"],
         adapters: ["shared"]} as $ok
      | .packages[]
      | .name as $from | ($bucket[$from]) as $fb
      | select($ok[$fb] != null)            # the composition root is exempt
      | .dependencies[] | .name as $to | ($bucket[$to]) as $tb
      | select($tb != null)
      | select($to | endswith("-contract") | not)
      | select($ok[$fb] | index($tb) | not)
      | "FORBIDDEN: \($fb)/\($from) -> \($tb)/\($to)"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi
    # No Vauban code holds an RSA private key: rsa is a test dependency only (RUSTSEC-2023-0071).
    found=$(cargo metadata --format-version 1 --no-deps | jq -r '
      .packages[] | .name as $from
      | .dependencies[] | select(.name == "rsa" and .kind != "dev")
      | "FORBIDDEN: \($from) -> rsa outside its tests"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi
    # VADR-033: TLS never runs on ring, which offers no hybrid post-quantum key exchange.
    found=$(cargo metadata --format-version 1 | jq -r '
      .resolve.nodes[] | select(.id | test("#(rustls|hyper-rustls|tokio-rustls)@"))
      | select(.features | index("ring"))
      | "FORBIDDEN: \(.id | sub(".*#"; "")) runs on ring"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi

# SAD §10.4: OS package databases match their distribution's own tooling, image by image.
golden-corpus corpus="target/golden-corpus":
    crates/contexts/composition/vauban-composition/tests/golden/fetch-corpus.sh {{ corpus }}
    EXTRACTION_CORPUS={{ absolute_path(corpus) }} cargo test -p vauban-composition --test golden_corpus -- --ignored

conformance:
    ./tests/conformance/run.sh

provider-journey:
    ./tests/provider/run.sh

airgap-test:
    ./tests/airgap/run.sh

# The durable store's suite against one S3 implementation: rustfs, or external (VAUBAN_TEST_S3_*).
s3-compat implementation:
    ./tests/s3-compat/run.sh {{ implementation }}

# The read cache under sustained push and pull; given a namespace, no serve pod evicted (VFR-30).
soak url seconds namespace="":
    ./tests/soak/run.sh {{ url }} {{ seconds }} {{ namespace }}

# VADR-022: the SPA's server — cache rules and no shell for an unknown asset.
web-check:
    #!/usr/bin/env bash
    set -euo pipefail
    docker buildx build --load --tag vauban-web:check --build-context contract=contract/ts \
      --cache-from "type=registry,ref={{ REGISTRY }}/vauban-web:buildcache" web
    container=$(docker run -d --rm -p 127.0.0.1::8080 vauban-web:check)
    trap 'docker stop "$container" >/dev/null' EXIT
    port=$(docker port "$container" 8080/tcp | head -1 | cut -d: -f2)
    for _ in $(seq 30); do curl -fs "http://127.0.0.1:$port/" >/dev/null && break; sleep 0.5; done
    ./tests/web/run.sh "http://127.0.0.1:$port"

# ── release ───────────────────────────────────────────────────────────
build:
    cargo build --release --workspace
    cd web && pnpm build
    docker build -t vauban:{{ `git describe --tags --always` }} -t vauban:latest .
    docker build -t vauban-web:{{ `git describe --tags --always` }} -t vauban-web:latest \
      --build-context contract=contract/ts web

sbom:
    syft scan dir:. -o cyclonedx-json=dist/sbom-source.json
    syft scan docker:vauban:latest -o cyclonedx-json=dist/sbom-image.json
    syft scan docker:vauban-web:latest -o cyclonedx-json=dist/sbom-web-image.json

sign:
    cosign sign --yes vauban:latest
    cosign attest --yes --predicate dist/sbom-image.json --type cyclonedx vauban:latest
    cosign sign --yes vauban-web:latest
    cosign attest --yes --predicate dist/sbom-web-image.json --type cyclonedx vauban-web:latest

# The pull request's images, named for the content they were built from rather than the commit.
candidates:
    #!/usr/bin/env bash
    set -euo pipefail
    tree="tree-$(git rev-parse --short=12 'HEAD^{tree}')"
    for image in vauban:. vauban-web:web; do
      name="${image%%:*}"
      candidate="{{ REGISTRY }}/$name-ci:$tree"
      if docker buildx imagetools inspect "$candidate" >/dev/null 2>&1; then
        echo "→ $candidate already built"
        continue
      fi
      cache="type=registry,ref={{ REGISTRY }}/$name:buildcache"
      docker buildx build --push --tag "$candidate" --build-context contract=contract/ts \
        --cache-from "$cache" --cache-to "$cache,mode=max" "${image#*:}"
    done

# Deletes candidate images nobody has pushed to for `days`; released images live in other packages.
prune-candidates days="14":
    #!/usr/bin/env bash
    set -euo pipefail
    owner="$(basename "{{ REGISTRY }}")"
    cutoff=$(( $(date +%s) - {{ days }} * 86400 ))
    for package in vauban-ci vauban-web-ci; do
      versions="orgs/$owner/packages/container/$package/versions"
      if ! gh api "orgs/$owner/packages/container/$package" >/dev/null 2>&1; then
        echo "→ $package: not published yet"
        continue
      fi
      expired=()
      for page in $(seq 1 100); do
        listed=$(gh api "$versions?per_page=100&page=$page")
        [[ $(jq length <<<"$listed") == 0 ]] && break
        expired+=($(jq -r --argjson cutoff "$cutoff" \
          '.[] | select((.updated_at | fromdateiso8601) < $cutoff) | .id' <<<"$listed"))
      done
      for id in "${expired[@]}"; do
        gh api -X DELETE "$versions/$id"
      done
      echo "→ $package: pruned ${#expired[@]}"
    done

# Re-tags the candidate CI built for this exact tree; builds only when there is none.
publish build_number:
    #!/usr/bin/env bash
    set -euo pipefail
    tag="sha-$(git rev-parse --short=12 HEAD)"
    tree="tree-$(git rev-parse --short=12 'HEAD^{tree}')"
    chart_version="$(helm show chart deploy/chart/vauban | sed -n 's/^version: //p')-main.{{ build_number }}"
    for image in vauban:. vauban-web:web; do
      name="${image%%:*}"
      candidate="{{ REGISTRY }}/$name-ci:$tree"
      if docker buildx imagetools inspect "$candidate" >/dev/null 2>&1; then
        echo "→ $name: reusing $candidate"
        docker buildx imagetools create --tag "{{ REGISTRY }}/$name:$tag" "$candidate"
        continue
      fi
      echo "→ $name: no candidate for $tree, building"
      docker buildx build --push --tag "{{ REGISTRY }}/$name:$tag" --build-context contract=contract/ts \
        --cache-from "type=registry,ref={{ REGISTRY }}/$name:buildcache" \
        --cache-to "type=registry,ref={{ REGISTRY }}/$name:buildcache,mode=max" "${image#*:}"
    done
    helm package deploy/chart/vauban --version "$chart_version" --app-version "$tag" --destination dist
    helm push "dist/vauban-$chart_version.tgz" "oci://{{ REGISTRY }}/charts"

ci: lint licence-check crate-rules chart-check check-sql api-check test golden-corpus e2e provider-journey web-check conformance airgap-test

# ── development ──────────────────────────────────────────────────────────────
hooks:
    git config core.hooksPath .githooks
    @echo "core.hooksPath = $(git config core.hooksPath)"

up: hooks && migrate
    docker compose -f deploy/local/compose.yaml up -d --wait
    ./deploy/local/garage-bootstrap.sh

migrate:
    cargo run --bin vauban -- migrate

pg-floor:
    @echo {{ PG_FLOOR }}

down:
    docker compose -f deploy/local/compose.yaml down -v

serve:
    cargo watch -x 'run --bin vauban -- serve'

# ── the spikes: SAD §10.3–§10.4, go/no-go before 1.0 commits ─────────────────
# Each is its own Cargo workspace, outside every product gate.

SPIKE_DATABASE_URL := env_var_or_default("SPIKE_DATABASE_URL", \
  "postgres://postgres:postgres@localhost:5432/spike")

spike-reevaluation:
    spikes/reevaluation/fetch-vectors.sh
    cd spikes/reevaluation && cargo test --release
    psql "{{ replace(SPIKE_DATABASE_URL, '/spike', '/postgres') }}" -tc "SELECT 1 FROM pg_database WHERE datname = 'spike'" | grep -q 1 \
      || psql "{{ replace(SPIKE_DATABASE_URL, '/spike', '/postgres') }}" -c "CREATE DATABASE spike"
    cd spikes/reevaluation && SPIKE_DATABASE_URL={{ SPIKE_DATABASE_URL }} sh -c \
      'cargo run --release -- load && cargo run --release -- full && cargo run --release -- delta && cargo run --release -- lookups'

spike-extraction:
    cd spikes/extraction && cargo test --release
