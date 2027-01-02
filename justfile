set shell := ["bash", "-euo", "pipefail", "-c"]

LOCAL_DATABASE_URL := "postgres://vauban_app:app_pw@localhost:5432/vauban"

export DATABASE_URL := env_var_or_default("DATABASE_URL", LOCAL_DATABASE_URL)

# Builds read the committed .sqlx metadata, so the binary that migrates compiles before the schema exists.
export SQLX_OFFLINE := "true"

export VAUBAN_MIGRATION_DATABASE_URL := env_var_or_default("VAUBAN_MIGRATION_DATABASE_URL", \
  "postgres://vauban_migration:migration_pw@localhost:5432/vauban")

export VAUBAN_AUDIT_DATABASE_URL := env_var_or_default("VAUBAN_AUDIT_DATABASE_URL", \
  "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban")
# What every connection to PostgreSQL checks, `psql`'s too, unless its URL says otherwise.
export PGSSLMODE := env_var_or_default("PGSSLMODE", "verify-full")
export PGSSLROOTCERT := env_var_or_default("PGSSLROOTCERT", \
  justfile_directory() / "deploy/local/postgres/tls/ca.crt")

# Garage from `just up`; development values only.
export VAUBAN_S3_ENDPOINT := env_var_or_default("VAUBAN_S3_ENDPOINT", "http://localhost:9000")
export VAUBAN_S3_REGION := env_var_or_default("VAUBAN_S3_REGION", "garage")
export VAUBAN_S3_BUCKET := env_var_or_default("VAUBAN_S3_BUCKET", "vauban")
export VAUBAN_S3_ACCESS_KEY_ID := env_var_or_default("VAUBAN_S3_ACCESS_KEY_ID", \
  "GK00000000000000000000000a")
export VAUBAN_S3_SECRET_ACCESS_KEY := env_var_or_default("VAUBAN_S3_SECRET_ACCESS_KEY", \
  "0000000000000000000000000000000000000000000000000000000000000000")

default: lint test

# ── gates ────────────────────────────────────────────────────────────────────
lint:
    cargo fmt --all -- --check
    cargo fmt --manifest-path fuzz/Cargo.toml -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cd web && pnpm exec prettier --check "src/**/*.{ts,html,css}"
    cd web && node --test lint/*.test.mjs
    cd web && pnpm exec eslint src/app
    ./tests/lint/colours.test.sh
    ./tests/lint/colours.sh web/src
    just theme-check

# Every colour pair the SPA puts together, legible in both modes: at its WCAG AA minimum, or no
# fainter than the accepted deviation recorded for it.
theme-check:
    ./tests/theme/contrast.test.sh
    node tests/theme/contrast.mjs web/src/styles.css tests/theme/pairs tests/theme/deviations

# From an empty outbox, so no test waits behind events an earlier run left undelivered.
test:
    {{ just_executable() }} empty-outbox
    cargo test --workspace --locked
    cd web && pnpm test --no-watch

# What `test` runs, and the lines it reaches as LCOV in target/coverage. The latency budgets are left out: an instrumented
# build is no clock.
coverage: coverage-rust coverage-web

coverage-rust:
    mkdir -p target/coverage
    {{ just_executable() }} empty-outbox
    cargo llvm-cov --workspace --locked --no-default-ignore-filename-regex \
        --ignore-filename-regex '/(registry/src|rustc|target)/' --lcov --output-path target/coverage/rust.lcov
    cargo test --workspace --locked --doc
    sed -i "s|^SF:$PWD/|SF:|" target/coverage/rust.lcov

coverage-web:
    mkdir -p target/coverage
    cd web && pnpm test --no-watch --coverage --coverage-include 'src/app/**/*.ts' --coverage-exclude '**/*.{spec,testing}.ts' --coverage-reporters lcovonly
    sed 's|^SF:|SF:web/|' web/coverage/vauban-web/lcov.info > target/coverage/web.lcov

# The latency budgets alone, one test at a time, from an empty outbox, so nothing else competes for the clock they measure.
budget:
    {{ just_executable() }} empty-outbox
    cargo test --workspace --locked --test budget -- --test-threads=1

# Re-evaluation's budgets on a generated corpus of `artefacts`, on a database emptied for it: a
# sync of 200 changed advisories, a full rebuild and a draft policy's preview. Outside `ci`; only
# 500,000 is the budget.
budget-scale artefacts="500000": down up
    @echo "machine: $(nproc) CPUs, $(free -g | awk '/^Mem:/ { print $2 }') GiB of memory"
    VAUBAN_SCALE_ARTEFACTS={{artefacts}} cargo test --locked -p vauban --test scale -- --test-threads=1 --nocapture

e2e:
    ./tests/e2e/run.sh

# What a screen reader is told on each routed screen and along three journeys, on a fresh install.
screen-reader *args:
    ./tests/screen-reader/run.sh {{ args }}

# What a person does, against the images: the SPA's web server and serve behind the edge, work beside it.
scenarios web_image backend_image *args:
    ./tests/scenarios/run.sh "{{ web_image }}" "{{ backend_image }}" {{ args }}

# deploy/try/compose.yaml from the images given: it starts, is signed in to, and takes a push, a promotion and a pull.
try-check web_image backend_image:
    ./tests/try/run.sh "{{ web_image }}" "{{ backend_image }}"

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
    helm lint --strict deploy/chart/vauban --values deploy/chart/vauban/examples/first-install.yaml
    helm lint --strict deploy/chart/vauban --values deploy/chart/vauban/examples/first-install.yaml \
      --values deploy/minikube/values.yaml --values deploy/minikube/telemetry-values.yaml
    ./tests/chart/run.sh
    ./tests/chart/settings.sh
    ./tests/chart/forwarded-paths.sh
    ./tests/chart/alerts.sh
    ./tests/chart/dashboard.sh
    ./tests/chart/networkpolicy.sh

# The commits in `range` scanned for a secret, every branch's by default; .gitleaks.toml names the fixtures that look like one.
secret-check range="--all":
    gitleaks git --log-opts={{ quote(range) }} --redact --no-banner .

# What secret-check refuses and passes, against throwaway repositories.
secret-check-test:
    ./tests/secrets/run.sh

# Each migration version is taken once, a branch adds only versions newer than the newest on `base`, and never
# deletes, edits or renames one `base` holds.
migration-check base="origin/main":
    #!/usr/bin/env bash
    set -euo pipefail
    version() { sed -E 's|.*/||; s|_.*||'; }
    repeated=$(git ls-files 'migrations/*.sql' | version | sort | uniq -d)
    if [[ -n "$repeated" ]]; then echo "migration version taken twice: $repeated" >&2; exit 1; fi
    newest=$(git ls-tree --name-only {{ quote(base) }} migrations/ | grep '\.sql$' | version | sort | tail -1)
    changed=$(git diff --name-only --no-renames --diff-filter=DM {{ quote(base) }}...HEAD -- 'migrations/*.sql')
    if [[ -n "$changed" ]]; then echo "a migration on {{ base }} is never deleted, edited or renamed: $changed" >&2; exit 1; fi
    stale=$(git diff --name-only --no-renames --diff-filter=A {{ quote(base) }}...HEAD -- 'migrations/*.sql' \
      | while read -r added; do [[ "$(version <<<"$added")" > "$newest" ]] || echo "$added"; done)
    if [[ -n "$stale" ]]; then echo "not newer than $newest on {{ base }}: $stale" >&2; exit 1; fi

# What migration-check refuses and passes, against throwaway repositories.
migration-check-test:
    ./tests/migrations/run.sh

# Every shell script and git hook through shellcheck, warnings included.
shell-check:
    git ls-files -z '*.sh' .githooks | xargs -0 shellcheck --severity=warning

# Every workflow checked for what breaks it (actionlint) and for what makes it unsafe (zizmor).
workflow-check:
    actionlint
    zizmor --offline --min-severity=low .github/workflows

# The pre-commit hook refuses what it cannot scan, against a throwaway repository.
hooks-test:
    ./tests/hooks/run.sh

# What `web-licences` allows and refuses.
web-licences-test:
    ./tests/licences/run.sh

# Every event still waiting in the `just up` database's outbox, dropped; any other database is refused.
empty-outbox:
    @[[ "$DATABASE_URL" == {{ quote(LOCAL_DATABASE_URL) }} ]] || { echo "empty-outbox empties only the just up database" >&2; exit 1; }
    psql "$DATABASE_URL" -qc "DELETE FROM outbox"

# What `empty-outbox` refuses and empties.
empty-outbox-test:
    ./tests/empty-outbox/run.sh

# The locked dependencies against today's advisories and yanks, which change without a commit.
advisories:
    cargo deny check advisories
    {{ just_executable() }} web-advisory-check

# What reads bytes a stranger wrote, on inputs made up to break it: each target of `fuzz/` for that many
# seconds, on the dependencies Vauban ships. libFuzzer needs flags the pinned toolchain only takes when told.
fuzz seconds="60":
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTC_BOOTSTRAP=1
    cp Cargo.lock fuzz/Cargo.lock
    cargo fuzz build
    for target in $(cargo fuzz list); do
      cargo fuzz run "$target" -- -max_total_time={{ quote(seconds) }} -timeout=10 -print_final_stats=1
    done

# ── the architecture checks ────────────────────────────────────────────
licence-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo deny check licenses advisories bans && exit 0
    report="$(mktemp)"
    trap 'rm -f "$report"' EXIT
    cargo deny --format json check advisories 2> "$report" || true
    ./scripts/ci/advisory-summary.sh "$report" <(git show origin/main:Cargo.lock 2>/dev/null || true) \
      >> "${GITHUB_STEP_SUMMARY:-/dev/stderr}"
    exit 1

# Every web/ dependency, shipped or not, under a licence cargo deny allows or one an exception names.
web-licence-check:
    #!/usr/bin/env bash
    set -euo pipefail
    report="$(mktemp)"
    trap 'rm -f "$report"' EXIT
    (cd web && pnpm licenses list --json) > "$report"
    {{ just_executable() }} web-licences "$report" web/licence-exceptions.json

# Refuses an npm package with a known advisory, high or critical, that web/pnpm-workspace.yaml doesn't accept.
web-advisory-check:
    cd web && pnpm audit --audit-level high

# Each package of a `pnpm licenses list --json` report whose licence cargo deny does not allow and
# `exceptions` (package name → licence) does not name.
web-licences report exceptions:
    #!/usr/bin/env bash
    set -euo pipefail
    allow="$(sed -n '/^\[licenses\]/,/^\[/s/^allow = //p' deny.toml)"
    refused="$(jq -r --argjson allow "$allow" --slurpfile exceptions {{ quote(exceptions) }} '
      def allowed: gsub("[()]"; "") | split(" OR ") | any(split(" AND ") | all(. as $l | $allow | index($l)));
      to_entries[] | .key as $licence | .value[]
      | select(($licence | allowed) or $exceptions[0][.name] == $licence | not)
      | "\($licence): \(.name)@\(.versions | join(","))"' {{ quote(report) }})"
    [[ -z "$refused" ]] && exit 0
    echo "licences cargo deny does not allow:" >&2
    echo "$refused" >&2
    exit 1

# A dependency declared and never used refused, a crate's or the workspace's.
unused-dependency-check:
    cargo shear --locked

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
    # A contract depends on no context: only on another contract or on shared.
    found=$(cargo metadata --format-version 1 --no-deps | jq -r '
      ([.packages[] | {key: .name,
                       value: (.manifest_path | capture("crates/(?<b>[^/]+)/").b)}]
        | from_entries) as $bucket
      | .packages[] | select(.name | endswith("-contract")) | .name as $from
      | .dependencies[] | select(.kind != "dev") | .name as $to
      | select($bucket[$to] == "contexts")
      | select($to | endswith("-contract") | not)
      | "FORBIDDEN: \($from) -> \($to): a contract depends on no context"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi
    # No Vauban code holds an RSA private key: rsa is a test dependency only (RUSTSEC-2023-0071).
    found=$(cargo metadata --format-version 1 --no-deps | jq -r '
      .packages[] | .name as $from
      | .dependencies[] | select(.name == "rsa" and .kind != "dev")
      | "FORBIDDEN: \($from) -> rsa outside its tests"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi
    # TLS never runs on ring, which offers no hybrid post-quantum key exchange.
    found=$(cargo metadata --format-version 1 | jq -r '
      .resolve.nodes[] | select(.id | test("#(rustls|hyper-rustls|tokio-rustls)@"))
      | select(.features | index("ring"))
      | "FORBIDDEN: \(.id | sub(".*#"; "")) runs on ring"')
    if [[ -n "$found" ]]; then echo "$found"; exit 1; fi

# OS package databases match their distribution's own tooling, image by image.
golden-corpus corpus=(cache_directory() / "vauban-golden-corpus"):
    crates/contexts/composition/vauban-composition/tests/golden/fetch-corpus.sh {{ corpus }}
    EXTRACTION_CORPUS={{ absolute_path(corpus) }} cargo test -p vauban-composition --test it golden_corpus:: -- --ignored

conformance:
    ./tests/conformance/run.sh

# npm, pnpm and yarn, classic and berry, publish to Vauban and install from it, unmodified.
npm-clients:
    ./tests/npm-clients/run.sh

# Gradle publishes a library of two variants to Vauban and resolves one only its module metadata names.
gradle-clients:
    ./tests/gradle-clients/run.sh

# mvn deploys to Vauban and resolves through a virtual repository over a remote, plugins by
# prefix included, and Gradle resolves through it too, with the documentation's settings, unmodified.
maven-clients: gradle-clients
    ./tests/maven-clients/run.sh

# podman and Helm push to Vauban and pull from it, unmodified; each is refused what is unsigned.
oci-clients: empty-outbox
    ./tests/oci-clients/run.sh

# A refused pull reads as DENIED to docker and crane, an outage as a served pull.
enforcement:
    ./tests/enforcement/run.sh

# What a team meets, end to end with real clients: a released image an advisory flips, its next
# promotion refused, and nothing of it read again from storage; a pull refused, held, then waived.
acceptance: empty-outbox
    ./tests/acceptance/run.sh

provider-journey:
    ./tests/provider/run.sh

airgap-test:
    ./tests/airgap/run.sh

# What only CI runs, each script against its test; `ci` leaves them out.
scripts-test:
    for test in scripts/*/*.test.sh; do "./$test" || exit 1; done

# The durable store's suite against one S3 implementation: rustfs, ceph, or external (VAUBAN_TEST_S3_*).
s3-compat implementation:
    ./tests/s3-compat/run.sh {{ implementation }}

# The read cache under sustained push and pull; given a namespace, no serve pod evicted, ended or restarted.
soak url seconds namespace="":
    @./tests/soak/run.sh {{ quote(url) }} {{ seconds }} {{ quote(namespace) }}

# CI jobs at once, more at each step, on serves held to the chart's memory limit: none restarts, nears its
# limit or fails a request. Each ecosystem adds its scenario. The remotes start `empty`, `kept` full, or
# full but for a percentage that is each job's own. Of this tree, or of `image`.
load jobs="2" replicas="2" scenarios="" start="empty" image="":
    #!/usr/bin/env bash
    set -euo pipefail
    image={{ quote(image) }}
    if [[ -z "$image" ]]; then
      image=vauban:load
      docker build --target production --tag "$image" .
    fi
    ./tests/load/run.sh "$image" {{ quote(jobs) }} {{ quote(replicas) }} {{ quote(scenarios) }} {{ quote(start) }}

# An upgrade from `old`, the last release by default, to this tree, its rollback, a node drained and a setting
# changed, each under load, on a kind cluster of this machine: nothing may be lost.
upgrade-rehearsal old="":
    @LOSS=0 ./tests/zones/run.sh {{ quote(old) }}

# The same, then a zone lost.
upgrade-across-zones old="":
    @./tests/zones/run.sh {{ quote(old) }}

# What names an install, as the masks that keep it out of a public CI log.
soak-masks url:
    @./tests/soak/masks.sh {{ quote(url) }}

# What `soak` fails on, and that it never prints the install's name, against stubs.
soak-test:
    ./tests/soak/run.test.sh

# The SPA's server — cache rules, no shell for an unknown asset, no other origin — in a vauban-web image.
web-check image:
    #!/usr/bin/env bash
    set -euo pipefail
    container=$(docker run -d --rm -p 127.0.0.1::8080 "{{ image }}")
    trap 'docker stop "$container" >/dev/null' EXIT
    port=$(docker port "$container" 8080/tcp | head -1 | cut -d: -f2)
    for _ in $(seq 30); do curl -fs "http://127.0.0.1:$port/" >/dev/null && break; sleep 0.5; done
    ./tests/web/run.sh "http://127.0.0.1:$port"

# An image that holds nothing to run a command with: no shell, no package manager.
bare-check image:
    ./tests/bare/run.sh "{{ image }}"

# ── release ───────────────────────────────────────────────────────────
# Every image the build and the gates pull, pinned where Dependabot bumps it.
images-test:
    ./tests/images/run.sh
    ./tests/pulled/run.sh

# The pull request's images, built and checked on this machine; main's cache is read and none is written.
# `shard` is the share of the scenarios to run, as Playwright's --shard takes it.
candidates shard="1/1":
    #!/usr/bin/env bash
    set -euo pipefail
    for image in vauban:. vauban-web:web; do
      name="${image%%:*}"
      for target in production debug; do
        docker buildx build --load --target "$target" --tag "$name:candidate-$target" \
          --build-context contract=contract/ts --cache-from "type=gha,scope=$name" "${image#*:}"
      done
      {{ just_executable() }} bare-check "$name:candidate-production"
    done
    {{ just_executable() }} web-check vauban-web:candidate-production
    {{ just_executable() }} scenarios vauban-web:candidate-production vauban:candidate-production --shard={{ quote(shard) }}
    {{ just_executable() }} try-check vauban-web:candidate-debug vauban:candidate-debug

# Refuses a commit after a release whose chart would sort below it, or whose contract is compared with an older one.
newer-than-released:
    ./scripts/release/newer-than-released.sh

# Every gate, in four parts CI runs side by side on separate runners; here, the system gates on a
# `just up` database made afresh, as each of CI's runners starts from one.
ci: ci-static ci-test ci-budget
    {{ just_executable() }} down
    {{ just_executable() }} up
    {{ just_executable() }} ci-system

ci-static: (disk "before ci-static") lint shell-check workflow-check secret-check-test migration-check-test hooks-test empty-outbox-test web-licences-test (secret-check "origin/main..HEAD") migration-check licence-check web-licence-check web-advisory-check unused-dependency-check crate-rules chart-check newer-than-released images-test soak-test minikube-test check-sql api-check && (disk "after ci-static")

ci-test: (disk "before ci-test") coverage && (disk "after ci-test")

ci-budget: (disk "before ci-budget") budget && (disk "after ci-budget")

ci-system: (disk "before ci-system") golden-corpus e2e provider-journey conformance oci-clients npm-clients gradle-clients maven-clients enforcement acceptance airgap-test screen-reader && (disk "after ci-system")

# The disk in use and the build output's share of it, for reading CI's peak from its log (#153).
disk moment:
    @echo "── disk {{ moment }}: $(df -h --output=used,avail / | tail -1 | xargs) used/free; target $(du -sh target 2>/dev/null | cut -f1 || echo 0)"

# ── development ──────────────────────────────────────────────────────────────
hooks:
    git config core.hooksPath .githooks
    @echo "core.hooksPath = $(git config core.hooksPath)"

up: hooks && migrate
    ./deploy/local/postgres/certificates.sh
    {{ just_executable() }} pulled postgres
    {{ just_executable() }} pulled garage
    docker compose -f deploy/local/compose.yaml up -d --wait
    ./deploy/local/garage-bootstrap.sh

migrate:
    cargo run --bin vauban -- migrate

# An image the gates, the release or the local services run, as `name:tag@sha256:…`.
image name:
    @sed -n '/^  {{ name }}:$/,/^    image: /s/^    image: //p' deploy/ci/compose.yaml deploy/local/compose.yaml | grep .

# The same, once it is held here: pulled if it is not, again when the registry cuts the connection.
pulled name:
    #!/usr/bin/env bash
    set -euo pipefail
    image=$({{ just_executable() }} image "{{ name }}")
    for wait in 2 5 10 20 0; do
      if docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null; then
        echo "$image"
        exit 0
      fi
      sleep "$wait"
    done
    echo "$image could not be pulled in five tries" >&2
    exit 1

pg-floor:
    @{{ just_executable() }} image postgres-floor | sed -E 's/.*:([0-9]+)-alpine@.*/\1/'

down:
    docker compose -f deploy/local/compose.yaml down -v

serve:
    cargo watch -x 'run --bin vauban -- serve'

# This tree on a minikube of its own, started if it is not, at http://localhost:8280.
# What follows goes to Helm: `just minikube-up --set serve.replicas=4`.
minikube-up *args:
    @./deploy/minikube/run.sh up {{ args }}

# That minikube and all it holds, removed.
minikube-down:
    @./deploy/minikube/run.sh down

# `soak` against that install, from as many clients at once as asked.
minikube-soak seconds clients="1":
    @./deploy/minikube/run.sh soak {{ quote(seconds) }} {{ quote(clients) }}

# What minikube-up and minikube-down do to a machine, against stubs.
minikube-test:
    ./tests/minikube/run.sh
