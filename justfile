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

REGISTRY := env_var_or_default("VAUBAN_REGISTRY", "ghcr.io/mongecorp")

default: lint test

# ── gates ────────────────────────────────────────────────────────────────────
lint:
    cargo fmt --all -- --check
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

# deploy/try/compose.yaml from the images given: it starts, is signed in to, and takes a push and a pull.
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
    ./tests/chart/run.sh
    ./tests/chart/settings.sh
    ./tests/chart/forwarded-paths.sh
    ./tests/chart/alerts.sh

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

# What `prune-build` keeps and drops, against a stubbed cargo and a throwaway build directory.
prune-test:
    ./tests/prune/run.sh

# What `web-licences` allows and refuses.
web-licences-test:
    ./tests/licences/run.sh

# What `advisory-summary` tells apart, against a real cargo deny report.
advisory-summary-test:
    ./tests/advisories/run.sh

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
    cd web && pnpm audit --prod --audit-level high

# ── the architecture checks ────────────────────────────────────────────
licence-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo deny check licenses advisories bans && exit 0
    report="$(mktemp)"
    trap 'rm -f "$report"' EXIT
    cargo deny --format json check advisories 2> "$report" || true
    {{ just_executable() }} advisory-summary "$report" <(git show origin/main:Cargo.lock 2>/dev/null || true) \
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

# Each advisory or yanked release a cargo deny `report` flags, and whether `main_lock` already holds that version.
advisory-summary report main_lock:
    #!/usr/bin/env bash
    set -euo pipefail
    flagged=$(jq -r 'select(.type == "diagnostic") | .fields
      | select(.code | IN("vulnerability", "unsound", "unmaintained", "notice", "yanked"))
      | [.code, (.advisory.id // "-"), .graphs[0].Krate.name, .graphs[0].Krate.version] | @tsv' {{ quote(report) }} | sort -u)
    [[ -n "$flagged" ]] || exit 0
    main_lock=$(cat {{ quote(main_lock) }})
    echo "### cargo deny flags these crate versions"
    while IFS=$'\t' read -r code advisory name version; do
      if awk -v name="$name" -v version="$version" \
          '$0 == "name = \"" name "\"" { getline; if ($0 == "version = \"" version "\"") found = 1 } END { exit !found }' \
          <<<"$main_lock"; then
        whose="already on main: the advisory database's news, not this diff; bump it in its own pull request"
      else
        whose="added by this branch"
      fi
      [[ "$advisory" == - ]] && advisory=""
      echo "- ${code}${advisory:+ ${advisory}}: ${name} ${version}, ${whose}"
    done <<<"$flagged"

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

release-test:
    ./tests/release/tag.sh
    ./tests/release/images.sh
    ./tests/release/versions.sh
    ./tests/release/notes.sh
    ./tests/release/newer.sh
    ./tests/release/registry.sh
    ./tests/release/run.sh

# The durable store's suite against one S3 implementation: rustfs, ceph, or external (VAUBAN_TEST_S3_*).
s3-compat implementation:
    ./tests/s3-compat/run.sh {{ implementation }}

# The read cache under sustained push and pull; given a namespace, no serve pod evicted, ended or restarted.
soak url seconds namespace="":
    @./tests/soak/run.sh {{ quote(url) }} {{ seconds }} {{ quote(namespace) }}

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

# ── release ───────────────────────────────────────────────────────────
# Every image the build and the gates pull, pinned where Dependabot bumps it.
images-test:
    ./tests/images/run.sh
    ./tests/pulled/run.sh

# Signs a published artefact keyless as this workflow, with its CycloneDX SBOM.
sign artefact source=("registry:" + artefact):
    #!/usr/bin/env bash
    set -euo pipefail
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    run() {
      docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "$work:/work" -w /work \
        -v "${DOCKER_CONFIG:-$HOME/.docker}:/docker:ro" -e DOCKER_CONFIG=/docker \
        -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e COSIGN_PASSWORD \
        ${RELEASE_PLAIN_HTTP:+-e SYFT_REGISTRY_INSECURE_USE_HTTP=true} "$@"
    }
    artefact="{{ artefact }}"
    oras=$({{ just_executable() }} pulled oras)
    syft=$({{ just_executable() }} pulled syft)
    cosign=$({{ just_executable() }} pulled cosign)
    subject="${artefact%:*}@$(run "$oras" resolve ${RELEASE_PLAIN_HTTP:+--plain-http} "$artefact")"
    case "{{ source }}" in
      sbom:*) cp "{{ trim_start_match(source, "sbom:") }}" "$work/sbom.json" ;;
      *) run "$syft" scan "{{ source }}" -q -o cyclonedx-json=/work/sbom.json ;;
    esac
    signed=(--yes ${SIGNING_KEY:+--key signing.key --signing-config signing-config.json})
    signed+=(${RELEASE_PLAIN_HTTP:+--allow-http-registry})
    [[ -z "${SIGNING_KEY:-}" ]] || { cp "$SIGNING_KEY" "$work/signing.key"; cp "$SIGNING_CONFIG" "$work/signing-config.json"; }
    run "$cosign" sign "${signed[@]}" "$subject"
    run "$cosign" attest "${signed[@]}" --type cyclonedx --predicate sbom.json "$subject"
    [[ "{{ source }}" == sbom:* ]] || exit 0
    attached=$(run "$oras" attach ${RELEASE_PLAIN_HTTP:+--plain-http} --no-tty --format go-template='{{{{.digest}}' \
      --artifact-type application/vnd.cyclonedx+json "$subject" sbom.json:application/vnd.cyclonedx+json)
    {{ just_executable() }} served "${artefact%:*}@$attached" "$attached"
    run "$cosign" sign "${signed[@]}" "${artefact%:*}@$attached"

# The SBOM of the chart that installs the images pushed under `tag`: the two, by digest.
chart-sbom tag chart_version:
    #!/usr/bin/env bash
    set -euo pipefail
    for name in vauban vauban-web; do
      image="{{ REGISTRY }}/$name"
      digest=$(docker buildx imagetools inspect --format '{{{{.Manifest.Digest}}' "$image:{{ tag }}")
      jq -n --arg name "$image" --arg digest "$digest" --arg tag "{{ tag }}" '{
        type: "container", name: $name, version: $digest,
        purl: "pkg:oci/\($name | split("/") | last)@\($digest | @uri)?repository_url=\($name)&tag=\($tag)" }'
    done | jq -s --arg version "{{ chart_version }}" '{
      bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
      metadata: { component: { type: "application", name: "vauban", version: $version } },
      components: . }'

# Attests the SLSA provenance of this run for a published artefact, signed as this workflow.
attest-provenance artefact:
    #!/usr/bin/env bash
    set -euo pipefail
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    run() {
      docker run --rm -u "$(id -u):$(id -g)" -e HOME=/work -e TMPDIR=/work --network host -v "$work:/work" -w /work \
        -v "${DOCKER_CONFIG:-$HOME/.docker}:/docker:ro" -e DOCKER_CONFIG=/docker \
        -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e COSIGN_PASSWORD "$@"
    }
    artefact="{{ artefact }}"
    oras=$({{ just_executable() }} pulled oras)
    cosign=$({{ just_executable() }} pulled cosign)
    subject="${artefact%:*}@$(run "$oras" resolve ${RELEASE_PLAIN_HTTP:+--plain-http} "$artefact")"
    jq -n --arg server "$GITHUB_SERVER_URL" --arg repository "$GITHUB_REPOSITORY" \
      --arg ref "$GITHUB_REF" --arg sha "$GITHUB_SHA" --arg event "$GITHUB_EVENT_NAME" \
      --arg workflow "${GITHUB_WORKFLOW_REF#"$GITHUB_REPOSITORY"/}" \
      --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" '{
        buildDefinition: {
          buildType: "https://actions.github.io/buildtypes/workflow/v1",
          externalParameters: { workflow: {
            ref: $ref, repository: "\($server)/\($repository)", path: ($workflow | sub("@.*"; "")) } },
          internalParameters: { github: { event_name: $event } },
          resolvedDependencies: [
            { uri: "git+\($server)/\($repository)@\($ref)", digest: { gitCommit: $sha } } ]
        },
        runDetails: {
          builder: { id: "https://github.com/actions/runner/github-hosted" },
          metadata: { invocationId: "\($server)/\($repository)/actions/runs/\($run)/attempts/\($attempt)" }
        }
      }' > "$work/provenance.json"
    signed=(--yes ${SIGNING_KEY:+--key signing.key --signing-config signing-config.json})
    signed+=(${RELEASE_PLAIN_HTTP:+--allow-http-registry})
    [[ -z "${SIGNING_KEY:-}" ]] || { cp "$SIGNING_KEY" "$work/signing.key"; cp "$SIGNING_CONFIG" "$work/signing-config.json"; }
    run "$cosign" attest "${signed[@]}" --type slsaprovenance1 --predicate provenance.json "$subject"

# Verifies a published artefact with egress blocked, as an air-gapped operator would.
release-verify artefact:
    ./tests/release/verify.sh "{{ artefact }}"

# The pull request's images, named for the content they were built from rather than the commit.
candidates:
    #!/usr/bin/env bash
    set -euo pipefail
    tree="tree-$(git rev-parse --short=12 'HEAD^{tree}')"
    declare -A digest
    pushed=$(mktemp)
    trap 'rm -f "$pushed"' EXIT
    for image in vauban:. vauban-web:web; do
      name="${image%%:*}"
      candidate="{{ REGISTRY }}/$name-ci:$tree"
      if digest[$name]=$({{ just_executable() }} digest "$candidate" 2>/dev/null); then
        echo "→ $candidate already built"
        continue
      fi
      cache="type=registry,ref={{ REGISTRY }}/$name:buildcache"
      docker buildx build --push --tag "$candidate" --build-context contract=contract/ts \
        --metadata-file "$pushed" --cache-from "$cache" --cache-to "$cache,mode=max" "${image#*:}"
      digest[$name]=$(jq -r '."containerimage.digest"' "$pushed")
      {{ just_executable() }} served "$candidate" "${digest[$name]}"
    done
    web="{{ REGISTRY }}/vauban-web-ci@${digest[vauban-web]}"
    {{ just_executable() }} web-check "$web"
    {{ just_executable() }} scenarios "$web" "{{ REGISTRY }}/vauban-ci@${digest[vauban]}"
    {{ just_executable() }} try-check "$web" "{{ REGISTRY }}/vauban-ci@${digest[vauban]}"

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

# Main's and a version's images, built from this tree with a cache only main and tags write.
release-images tag version:
    #!/usr/bin/env bash
    set -euo pipefail
    commit=$(git rev-parse HEAD)
    pushed=$(mktemp)
    trap 'rm -f "$pushed"' EXIT
    for image in vauban:. vauban-web:web; do
      name="${image%%:*}"
      cache="type=gha,scope=$name"
      docker buildx build --push --tag "{{ REGISTRY }}/$name:{{ tag }}" --build-context contract=contract/ts \
        --build-arg VERSION="{{ version }}" --build-arg COMMIT="$commit" \
        --metadata-file "$pushed" --cache-from "$cache" --cache-to "$cache,mode=max" "${image#*:}"
      {{ just_executable() }} served "{{ REGISTRY }}/$name:{{ tag }}" "$(jq -r '."containerimage.digest"' "$pushed")"
    done

# Refuses a build whose binary, images and packaged chart don't all name its version and this commit.
versions-agree tag package:
    #!/usr/bin/env bash
    set -euo pipefail
    commit=$(git rev-parse HEAD)
    chart=$(helm show chart "{{ package }}")
    version=$(sed -n 's/^version: //p' <<<"$chart")
    agree() { [[ "$2" == "$3" ]] || { echo "$1 says '$2', not '$3'" >&2; exit 1; }; }
    agree "the chart's appVersion" "$(sed -n 's/^appVersion: //p' <<<"$chart")" "{{ tag }}"
    agree "the binary" "$(docker run --rm "{{ REGISTRY }}/vauban:{{ tag }}" --version)" "vauban $version (commit $commit)"
    labels='version revision source'
    format=$(for label in $labels; do printf '{{{{index .Config.Labels "org.opencontainers.image.%s"}} ' "$label"; done)
    for name in vauban vauban-web; do
      docker pull -q "{{ REGISTRY }}/$name:{{ tag }}" >/dev/null
      agree "$name's labels" "$(docker inspect --format "${format% }" "{{ REGISTRY }}/$name:{{ tag }}")" \
        "$version $commit https://github.com/mongecorp/vauban"
    done

# The digest the registry serves under a name.
digest artefact:
    @docker buildx imagetools inspect --format '{{{{.Manifest.Digest}}' "{{ artefact }}"

# Waits until the registry serves what was just pushed; past `tries`, two seconds apart, refuses it.
served artefact digest tries="30":
    #!/usr/bin/env bash
    set -euo pipefail
    for _ in $(seq {{ tries }}); do
      found=$({{ just_executable() }} digest "{{ artefact }}" 2>&1) || true
      [[ "$found" == "{{ digest }}" ]] && exit 0
      sleep 2
    done
    echo "the registry does not serve {{ artefact }} as {{ digest }}, just pushed; it answers: $found" >&2
    exit 1

# Pushes a packaged chart, again when the registry does not find what it has just taken, and waits for it.
push-chart package chart:
    #!/usr/bin/env bash
    set -euo pipefail
    for _ in $(seq 5); do
      if said=$(helm push "{{ package }}" "oci://$(dirname "{{ chart }}")" 2>&1); then
        exec {{ just_executable() }} served "{{ chart }}" "$(sed -n 's/^Digest: //p' <<<"$said")"
      fi
      echo "$said" >&2
      grep -qE 'sha256:[0-9a-f]{64}: not found' <<<"$said" || exit 1
      sleep 5
    done
    echo "the registry never found {{ chart }}, pushed five times" >&2
    exit 1

# Main's build, under its commit.
publish build_number:
    #!/usr/bin/env bash
    set -euo pipefail
    version="$(helm show chart deploy/chart/vauban | sed -n 's/^version: //p')"
    {{ just_executable() }} promote "sha-$(git rev-parse --short=12 HEAD)" "$version-main.{{ build_number }}"

# A version tag's release, under its version, then its page with its notes.
release tag: (version-tag tag) (release-notes tag)
    {{ just_executable() }} promote "{{ tag }}" "{{ trim_start_match(tag, "v") }}"
    {{ just_executable() }} publish-notes "{{ tag }}"

# Refuses a tag whose notes are missing, or leave out what someone acts on.
release-notes tag:
    #!/usr/bin/env bash
    set -euo pipefail
    notes="releases/{{ tag }}.md"
    [[ -s "$notes" ]] || { echo "write $notes before tagging {{ tag }}" >&2; exit 1; }
    for section in "What it brings" "Before you upgrade" "After you upgrade" "Known limits" "Verify it"; do
      grep -qx "## $section" "$notes" || { echo "$notes has no section '$section'" >&2; exit 1; }
    done

# Creates the release's page with its notes, or corrects them where it exists.
publish-notes tag:
    #!/usr/bin/env bash
    set -euo pipefail
    asked=(create "{{ tag }}" --verify-tag)
    ! gh release view "{{ tag }}" >/dev/null 2>&1 || asked=(edit "{{ tag }}")
    [[ "{{ tag }}" != *-* ]] || prerelease=--prerelease
    gh release "${asked[@]}" --title "Vauban {{ trim_start_match(tag, "v") }}" --notes-file "releases/{{ tag }}.md" \
      ${prerelease:+"$prerelease"}

# Refuses a commit after a release whose chart would sort below it, or whose contract is compared with an older one.
newer-than-released:
    #!/usr/bin/env bash
    set -euo pipefail
    line() { sed -E 's/^v?([0-9]+\.[0-9]+\.[0-9]+).*/\1/'; }
    tag=$(git tag --list 'v[0-9]*' --merged HEAD --no-contains HEAD | sed 's/-/~/' | sort -V | tail -1 | tr '~' '-')
    [[ -n "$tag" ]] || exit 0
    released=$(line <<<"$tag")
    chart=$(sed -n 's/^version: //p' deploy/chart/vauban/Chart.yaml | line)
    if [[ "$chart" == "$released" || "$(printf '%s\n' "$chart" "$released" | sort -V | tail -1)" != "$chart" ]]; then
      echo "main's charts, $chart-main.N, would sort below $tag: raise the version in deploy/chart/vauban/Chart.yaml" >&2
      exit 1
    fi
    git show "$tag:contract/openapi.json" | cmp -s - contract/openapi.base.json || {
      echo "$tag is released: copy its contract/openapi.json to contract/openapi.base.json" >&2; exit 1; }

# Refuses any name but a version tag, before a release puts it in a command.
version-tag tag:
    @[[ {{ quote(tag) }} =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "not a version tag: "{{ quote(tag) }} >&2; exit 1; }

# Builds this tree's images, then pushes the chart, each signed and verified offline before the next.
promote tag chart_version: release-test (release-images tag chart_version) (web-check REGISTRY + "/vauban-web:" + tag)
    #!/usr/bin/env bash
    set -euo pipefail
    helm package deploy/chart/vauban --version "{{ chart_version }}" --app-version "{{ tag }}" --destination dist
    {{ just_executable() }} versions-agree "{{ tag }}" "dist/vauban-{{ chart_version }}.tgz"
    for name in vauban vauban-web; do
      image="{{ REGISTRY }}/$name:{{ tag }}"
      {{ just_executable() }} sign "$image"
      {{ just_executable() }} attest-provenance "$image"
      {{ just_executable() }} release-verify "$image"
    done
    chart="{{ REGISTRY }}/charts/vauban:{{ chart_version }}"
    {{ just_executable() }} push-chart "dist/vauban-{{ chart_version }}.tgz" "$chart"
    sbom="dist/vauban-{{ chart_version }}.cdx.json"
    {{ just_executable() }} chart-sbom "{{ tag }}" "{{ chart_version }}" > "$sbom"
    {{ just_executable() }} sign "$chart" "sbom:$sbom"
    {{ just_executable() }} attest-provenance "$chart"
    {{ just_executable() }} release-verify "$chart"

# Every gate, in three parts CI runs side by side on separate runners; here, the system gates on a
# `just up` database made afresh, as each of CI's runners starts from one.
ci: ci-static ci-test
    {{ just_executable() }} down
    {{ just_executable() }} up
    {{ just_executable() }} ci-system

ci-static: (disk "before ci-static") lint shell-check workflow-check secret-check-test migration-check-test hooks-test prune-test empty-outbox-test advisory-summary-test web-licences-test (secret-check "origin/main..HEAD") migration-check licence-check web-licence-check crate-rules chart-check release-test newer-than-released images-test soak-test check-sql api-check && (disk "after ci-static")

ci-test: (disk "before ci-test") test budget && (disk "after ci-test")

ci-system: (disk "before ci-system") golden-corpus e2e provider-journey conformance oci-clients npm-clients gradle-clients maven-clients enforcement acceptance airgap-test screen-reader && (disk "after ci-system")

# The disk in use and the build output's share of it, for reading CI's peak from its log (#153).
disk moment:
    @echo "── disk {{ moment }}: $(df -h --output=used,avail / | tail -1 | xargs) used/free; target $(du -sh target 2>/dev/null | cut -f1 || echo 0)"

# Every build output `ci` no longer uses, so the Rust cache CI saves stops growing (#153).
prune-build: (disk "before pruning")
    #!/usr/bin/env bash
    set -euo pipefail
    live=$(mktemp)
    trap 'rm -f "$live"' EXIT
    { cargo clippy --workspace --all-targets --message-format=json -- -D warnings
      cargo check --workspace --all-targets --message-format=json
      cargo test --workspace --no-run --message-format=json
      cargo test -p vauban-composition --test it --no-run --message-format=json
      cargo test --workspace --test budget --no-run --message-format=json
      cargo build --bin vauban --message-format=json
    } 2>/dev/null | jq -r '
        (select(.reason == "compiler-artifact") | .filenames[], (.executable // empty)),
        (select(.reason == "build-script-executed") | .out_dir)' \
      | grep -oE '[-/][0-9a-f]{16}([./]|$)' | tr -d './-' | sort -u > "$live"
    for unit in target/debug/deps/* target/debug/build/* target/debug/build/*/* target/debug/.fingerprint/*; do
      [[ -e "$unit" ]] || continue
      name=$(basename "$unit")
      if [[ "$name" =~ ^[0-9a-f]{16}$ ]]; then
        hash="$name"
      else
        hash=$(grep -oE '[-][0-9a-f]{16}([.]|$)' <<<"$name" | tr -d '.-' || true)
      fi
      [[ -z "$hash" ]] && continue
      grep -qxF "$hash" "$live" && continue
      rm -rf "$unit"
    done
    rm -rf target/debug/incremental
    just disk "after pruning"
    echo "── build units kept: $(find target/debug/deps target/debug/build -mindepth 1 -maxdepth 2 2>/dev/null | wc -l)"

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
