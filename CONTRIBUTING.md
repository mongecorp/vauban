# Contributing to Vauban

Vauban is EUPL-1.2, and what you contribute is licensed under it too.

## Before you start

- **Start from an issue.** It is the brief: for a change in what Vauban does, wait until the
  maintainer confirms it there.
- **A vulnerability never goes in an issue.** See [SECURITY.md](./SECURITY.md).

## Set up

The devcontainer in `.devcontainer/` has the toolchains, and what `just up`, `just`, `just ci` and the commit
hook call. It runs a Docker of its own, apart from the host's. Then:

```bash
just up     # PostgreSQL + Garage, migrated, and the git hooks installed
just        # lint + test, the loop
just ci     # every gate, as CI runs it, before you push
```

`just up` runs PostgreSQL 17, and CI runs the oldest version Vauban supports, 14. The two can plan
one query differently: when a change depends on a plan, check it on both. `just image postgres-floor`
names the image CI uses.

Three database roles, not one: `deploy/local/initdb/` creates them, and only `vauban_migration` holds DDL.

Without the devcontainer, `.claude/cloud-setup.sh` shows how to install most of them on a bare Linux:
`cargo-watch` for `just serve`, `gitleaks` for the commit hook, `sqlx-cli`, `cargo-deny`, `cargo-shear`, `cargo-llvm-cov`, `oasdiff`, `helm` …
`just` also calls psql, and `just ci` shellcheck, yq, strace, zip and a JDK.

## The rules

[CLAUDE.md](./CLAUDE.md) is the rule book, for people and coding agents alike;
[AGENTS.md](./AGENTS.md) points agents that read that name to it. Read its Design, Layout and
Code sections before your first change. The ones a first pull request most often misses:

- Test first: each step starts with a failing test named for the behaviour it adds.
- `contract/` and `web/libs/ui/` are generated: regenerate them, never edit them.
- Commits: [gitmoji](https://gitmoji.dev), one concern each.
- A change an agent wrote is still yours: read the diff as its reviewer before you open.

## Pull requests

Branch from `main`, keep one concern, and open once `just ci` is green; the template asks for
the rest. A pull request from a fork does not run `candidates`: the maintainer runs it before
merging.

## Recipes

The justfile holds what a machine of yours can run, `just --list` prints it all, and CI invokes the same
names for what it shares with you. What only CI runs is a script under `scripts/`. The four
parts of `just ci` run side by side in CI, each on its own runner, and its `gate` check passes only when all
four do. On a pull request, `gate` also refuses what SonarQube Cloud finds, whatever its severity, until it is
fixed, or accepted there with its reason and the `analysis` job run again.

| While you work | What it does |
| --- | --- |
| `up` · `down` · `migrate` | the local services, their volumes, and the schema. `migrate` runs the binary, not the sqlx CLI: the path an install takes |
| `serve` | `cargo watch` on the `serve` entry point |
| `lint` | `cargo fmt --check`, clippy denying warnings, prettier and eslint over `web/`, and `theme-check` |
| `test` | `cargo test --workspace`, then the web unit suite, from an emptied `just up` outbox so no test waits behind what an earlier run left |
| `api-spec` · `check-sql` | regenerate `contract/` from the handlers, and `.sqlx/` against the live schema; the second fails on a diff |
| `hooks` | the git hooks installed, which `up` does too: before a commit, gitleaks scans what is staged, and what is staged is formatted |
| `empty-outbox` | the `just up` database's outbox emptied; any other database is refused |

| `ci-static`, on the tree | What it checks |
| --- | --- |
| `lint` · `shell-check` · `workflow-check` | the code; every shell script and git hook, through shellcheck; every workflow, through actionlint (what breaks it) and zizmor (what makes it unsafe) |
| `secret-check [range]` | the commits in `range` scanned for a secret by gitleaks: a pull request's own in `ci`, every branch's by default |
| `migration-check` | a migration's version is taken once and newer than `main`'s, and none on `main` is edited, renamed or deleted |
| `licence-check` · `web-licence-check` · `web-advisory-check` | every dependency's licence and known advisories, the crates' and `web/`'s. `web/licence-exceptions.json` names the exceptions, each under exactly its licence |
| `crate-rules` | the dependency table under [Layout](#layout) |
| `chart-check` | `helm lint --strict` on the chart, every optional branch on, and on the first-install example; what it renders read back; every Secret the example names created by the chart's guide; every `VAUBAN_*` setting the binary reads passed by the chart or left to its default on purpose; and when the alerts fire and stop, on series played to `promtool` |
| `newer-than-released` | `main` went on above the last release: its charts, and the contract it is compared with |
| `images-test` | every image the gates pull carries its tag and digest in the compose files Dependabot bumps, and none is named elsewhere |
| `api-check` | `contract/` is what the handlers say, and nothing in it breaks a client of the last release |
| the `*-test` recipes | what a recipe refuses and passes, against throwaway repositories and stubs |

| `ci-test`, on the code | What it checks |
| --- | --- |
| `coverage` | what `test` runs, on a build that records the lines it reaches, as LCOV in `target/coverage`; it needs `cargo-llvm-cov`. CI sends it to SonarQube Cloud |

| `ci-budget`, on the clock | What it checks |
| --- | --- |
| `budget` | the latency budgets alone, one test at a time. Among them, an image of a thousand Debian packages, pushed, matched against some 10,000 advisories and judged within a minute at the 95th percentile |

| `ci-system`, on Vauban running | What it checks |
| --- | --- |
| `golden-corpus` | the packages read in real images against their distribution's own tooling |
| `e2e` · `screen-reader` · `provider-journey` | Playwright: journeys and AXE, on a dev server it starts; what a screen reader is told on each screen; sign-in through a real OIDC provider |
| `conformance` | the OCI distribution suite: pull, push, content discovery and content management |
| `oci-clients` · `npm-clients` · `gradle-clients` · `maven-clients` | podman and Helm; npm, pnpm and Yarn, classic and berry; Gradle; and mvn, each unmodified, publishing and reading back; all but podman and Helm also read what is public without an account |
| `enforcement` | a pull refused by policy and one served through an outage, as docker and crane tell them apart |
| `acceptance` | what a team meets, with crane and docker: a released image an advisory flips, its next promotion refused, and none of it read again from the store; a pull refused, answered 503 while it can't be judged, then served once waived |
| `airgap-test` | `migrate`, `serve`, `work` and `maintain` with only the database and the store named: every `connect()` is recorded, and any other destination fails. A feed is imported from a bundle, a signature and a provenance are verified, and an image is refused and promoted, all the same |

| On images, which `ci` leaves out | What it does |
| --- | --- |
| `candidates [shard]` | CI on a pull request, on two runners that each take half the scenarios: build the two images and their debug ones from this tree, from the cache `main` wrote, then run the next four on them. None is pushed |
| `bare-check <image>` | a production image holds nothing to run but its own process: no shell, no package manager |
| `web-check <image>` | a `vauban-web` image: its cache rules, no shell for an unknown asset, and nothing it ships fetched from another origin |
| `scenarios <web-image> <backend-image> [playwright args]` | what a person does, on a fresh install behind an edge, signed in for real. After the run it prints what `serve` and `work` logged during each attempt that failed, with every setting's value masked |
| `try-check <web-image> <backend-image>` | `deploy/try/compose.yaml`: it starts, is signed in to, and takes a push, a promotion and a pull |

| By hand or on a schedule | What it does |
| --- | --- |
| `advisories` · `secret-check` | nightly: the locked dependencies against the day's advisories, and every branch for a secret |
| `fuzz [seconds]` | what reads the files and documents strangers push, on inputs libFuzzer makes up: each target of `fuzz/`, for a minute unless told otherwise. It needs `cargo install --locked cargo-fuzz`. Nightly, for ten minutes each |
| `scripts-test` | what `scripts/` does, script by script; for a release, signed with a throwaway key against a local registry: what is published verifies offline, and an unsigned, partly attested or foreign-signed artefact is refused, as is a chart without its signed SBOM. CI runs it on a pull request that changes `scripts/`, the justfile or the images the scripts run, and nowhere else |
| `soak <url> <seconds> [namespace]` | push and pull against a registry for that long, as `VAUBAN_SOAK_PRINCIPAL` with a token of theirs in `VAUBAN_SOAK_TOKEN`, every pull checked by digest. Given a namespace, it fails on a `serve` pod that ended by itself, was evicted or restarted, and not on one the cluster deleted. Nightly for four hours where the repository variable `VAUBAN_SOAK_ENABLED` is `true`, its log masked by `soak-masks` |
| `minikube-up [helm arguments]` · `minikube-down` | this tree on a minikube of your machine ([below](#on-a-cluster-of-your-machine)), and its removal |
| `load [jobs] [replicas] [scenarios] [empty\|kept\|percent] [image]` | CI jobs at once, more at each step of `jobs`, on serves held to the chart's memory limit: each installs, resolves, pulls and pushes as [every ecosystem's scenario](#a-new-ecosystem-is-load-tested) says, from upstreams this machine makes up. It fails on a request lost, a restart, or a serve past 90% of its memory, and says how many jobs were held. Each night, by the `load` workflow |
| `minikube-soak <seconds> [clients]` | `soak` against that install, from as many clients at once as asked |
| `upgrade-rehearsal [old]` · `upgrade-across-zones [old]` | before a release: this tree over the last one by `helm upgrade`, back by `helm rollback`, then a node drained and a setting changed, on a kind cluster, under pulls, pushes and probes. It fails on one request lost, a pod restarted or a delivery parked. The `upgrade` workflow runs it by hand. The second then loses a zone, and says what a client saw |
| `budget-scale [artefacts]` | re-evaluation's budgets on a generated corpus of 500,000 artefacts, on a database emptied for it, some 22 GB. The `scale` workflow runs it by hand |
| `s3-compat <implementation>` | the durable store's suite against `rustfs` or `ceph`, or `external`: the endpoint `VAUBAN_TEST_S3_*` names. `test` runs it on Garage |
| `image <name>` · `pulled <name>` · `pg-floor` | an image the gates run, read from the compose files; the same once it is held here; and the oldest PostgreSQL major supported, which CI runs the gates against |

| Only in CI, under `scripts/` | What it does |
| --- | --- |
| `release/publish.sh` · `release/release.sh <tag>` | on `main` and on a version tag: both images (`images.sh`), refused unless binary, images and chart name the same version (`versions-agree.sh`), then the chart, all three signed (`sign.sh`), their provenance attested (`attest-provenance.sh`) and verified offline (`verify.sh`). A candidate is never promoted. A final version then moves `X.Y`, `X` and `latest` on both images, where it is the newest of that line (`move-tags.sh`), and a release gets its page, with the notes of `releases/` and the chart, signed as a file (`sign-file.sh`) |
| `release/prune-builds.sh [true]` | every three hours: `main`'s builds more than two days old and not among the ten newest, with their signatures, counted, then deleted, 600 versions a run, where the repository variable `VAUBAN_PRUNE_ENABLED` is `true`. A release and the tags that follow it stay |
| `ci/prune-build.sh` | on `main`: every build output the gates no longer use, dropped before the Rust cache is saved |

`web/` is a pnpm workspace of its own: [web/README.md](./web/README.md) has its commands.

## Layout

The tree carries the architecture twice. Read it from the top and it is the **system**: one
image, four entry points by subcommand — `serve` (registry protocols and the API; the SPA has an
image of its own), `work` (outbox consumer — extraction, verification, matching), `maintain` (feed
sync, GC, retention, lapsed waivers, sessions and audit partitions), `migrate` (forward-only, N-1 compatible, run as a Helm hook). Descend into a
context and it is the **software**: four modules, one hexagon, no exceptions. A directory that
does not answer to one of those two readings does not belong.

```
crates/
├─ contexts/             registry · storage · composition · provenance · intel · policy · ecosystem · identity
│  └─ <ctx>/vauban-<ctx>/src/   beside it, for some, vauban-<ctx>-contract: the contract as a crate
│     ├─ contract/       all another context may import — types and events, and nothing else
│     ├─ domain/         entities, value objects, domain services. No I/O, no framework
│     ├─ application/    use cases, in-ports and out-ports
│     └─ infrastructure/ out-port implementations: sqlx, object storage, HTTP clients
├─ shared/               crosscutting, and not contexts: outbox, telemetry, TLS, the install's preflight …
├─ adapters/             vauban-api (axum + utoipa) · vauban-federation.
│                        Only the binary may depend on either
├─ architecture/         the rules below, as tests
└─ vauban/src/           the binary and the composition root, the only crate that chooses an
                         adapter: one file per subcommand, one module per context
contract/                openapi.json generated from the axum handlers, plus the generated
                         TypeScript client. Committed, diff-checked, never hand-edited
migrations/              sqlx, forward-only, N-1 compatible. Embedded in the binary
web/                     the SPA — its own pnpm workspace and its own image
├─ src/styles.css        the design tokens, light and dark. The only place they are defined
├─ libs/ui/              vendored spartan primitives — never edited, regenerable
└─ e2e/                  journeys, scenarios, and AXE over every route. Mandatory
tests/                   the suites that drive Vauban, or a recipe or script, from outside: one directory
                         each, and support/, which serves the binary for them
fuzz/                    the targets of `just fuzz`, one file each: a workspace of its own
deploy/
├─ chart/vauban/         own chart, own release, own namespace: serve, web, work, maintain, the migrate hook, ingress or gateway
├─ ci/compose.yaml       the images the gates and the release run, pinned where Dependabot bumps them
├─ local/                compose: PostgreSQL + Garage (S3), and the three database roles
├─ minikube/             the chart installed from this tree on a minikube of your machine
└─ try/                  compose: Vauban built and started on one machine, to try it
justfile                 every gate, and what you run while you work. CI invokes the same recipes
scripts/                 what only CI runs, called by its workflows: ci/ for its caches and summaries,
                         release/ for what is published, signed and pruned. A script's test is beside it, as
                         <script>.test.sh, run by `scripts-test`
releases/                the notes of each release, written before its tag
deny.toml                the licence boundary, as cargo-deny reads it
osv-scanner.toml         the advisories deny.toml accepts, as OSV scanners read them; web/ has its own
SECURITY-ASSESSMENT.md   what could go wrong with Vauban, and what stops it
vauban.openvex.json      the vulnerabilities of what Vauban ships that don't affect it, as OpenVEX
sonar-project.properties what SonarQube Cloud reads as code, reads as tests, and leaves out
.bestpractices.json      the answers proposed for the OpenSSF Best Practices badge, which its site reads
.sqlx/                   offline query metadata, re-prepared and diff-checked by check-sql
rust-toolchain.toml      the pinned toolchain — one version, local and CI
.claude/cloud-setup.sh   the tools a Claude Code cloud session needs, as its environment's setup script
Dockerfile               the backend image: one binary, four entry points
web/Dockerfile           the SPA's image: the static bundle behind an unprivileged nginx
```

A module is a bounded context, and hexagonal is what happens *inside* one: the domain
implements in-ports and calls out-ports, infrastructure implements them, and the composition
root is the only place that picks an implementation. Contexts stay few and coarse; the rules
that keep them honest are checked rather than documented.

Between crates, from `cargo metadata` — `just crate-rules`:

| Bucket | May depend on | May **not** depend on |
| --- | --- | --- |
| `contexts/*` | `contexts/*`, `shared/*` | `adapters/*` |
| `shared/*` | `shared/*` | everything else |
| `adapters/*` | `shared/*`, any `*-contract` | a context's own crate |
| `vauban` (bin) | everything | — |

It also refuses the `rsa` crate outside tests, and TLS on `ring`, which offers no hybrid post-quantum key exchange.

Inside a crate, from the source — `cargo test -p vauban-architecture`:

| Rule | Fails when |
| --- | --- |
| Domain purity | `contract`, `domain` or `application` names `sqlx`, `axum`, `reqwest`, `hyper`, `tower`, `utoipa` — or performs I/O |
| Ports only | the domain imports anything from `application` but `port`, or anything from `infrastructure` |
| Layer direction | the application imports infrastructure |
| Contract purity | a contract imports a domain, an application or an infrastructure |
| Context isolation | a cross-context import resolves past `vauban_<other>::contract` |
| Four layers | a context is missing one of the four modules |
| One place decides | anything but an authorisation adapter makes a decision, or anything but the deciders inspects an action |
| Database | a context queries a table another keeps, a sqlx query joins outward, two advisory locks share a number, or a migration requires a PostgreSQL extension |
| Traces | an instrumented function records its arguments, for want of `skip_all` |
| API documents | anything but `vauban-openapi` merges two |
| Tests | shipped code compiles in a file from under `tests/`, a crate's integration tests link more than one binary, or a latency budget runs with them |

## On a cluster of your machine

`just minikube-up` builds both images from your tree and installs the chart from it, with a PostgreSQL and a Garage
beside it, for QA by hand or a load test. It needs Docker, minikube, Helm and jq, and starts a minikube of its own,
`vauban-local`, apart from any other you have. It prints the address and `operator`'s password. Run it again after a
change: what the install holds and its passwords stay.

It is watched too, at `/grafana/`: the dashboard of `observability/`, over VictoriaMetrics, with the logs in Loki and the traces
in Tempo under Explore. Look there during a load test. It keeps nothing once its pods are gone, and takes about
0.7 GB of memory; `VAUBAN_TELEMETRY=off` leaves it out, or takes it away.

```sh
just minikube-up                              # http://localhost:8280, or VAUBAN_PORT's
just minikube-up --set serve.replicas=4       # any setting of the chart
VAUBAN_TELEMETRY=off just minikube-up         # without Grafana and what feeds it
just minikube-soak 600 8                      # ten minutes of pushes and pulls from eight clients
minikube -p vauban-local kubectl -- --context vauban-local -n vauban get pods
minikube -p vauban-local stop                 # until the next `just minikube-up`
just minikube-down                            # that minikube and all it holds, removed
```

For more load, make it larger the first time: `MINIKUBE_CPUS=6 MINIKUBE_MEMORY=8g just minikube-up`. Only your machine
reaches it, over HTTP, so it enrols no passkey.

## A new ecosystem is load tested

An ecosystem Vauban serves has its scenario in `tests/load/scenarios/<ecosystem>.sh`, in the pull
request that lets a client install from it. The load test runs every scenario together, so one
ecosystem's load is seen to take nothing down for the others. A scenario is two functions:

- `<ecosystem>_repositories <step>` prints the repositories it declares, one to a line. Each step has
  a remote of its own, so that it starts with nothing kept.
- `<ecosystem>_job <serve> <step> <job>` is what one CI job asks of that serve: as many requests at once as
  the real client sends, each through `requests`, which tells a request served from one lost. Where
  `is_own <number>` says so, it asks for `<name>-of-<job>`, which no other job asks for.

What it pulls through is made up in `tests/load/upstream.py`, in the sizes real packages have, the
largest included: a load test never asks anything of a public registry.

```bash
just load                              # two jobs at once, every scenario, on two serves
just load "10 20 40" 2 "npm oci"       # until something gives
just load "20 50" 2 "" kept            # every remote filled first, every job asking for the same
just load "20 50" 2 "" 30              # the same, but 30% of what each job asks was never asked before
```

## The gates that are architecture

They defend a property that would otherwise decay into a convention, so none is weakened to get green:
`licence-check` and `web-licence-check` (nothing the EUPL can't be combined with), `crate-rules`, `e2e` (no
accessibility violation on any route, no verdict without its advisory set, no state told by colour alone),
`api-check`, `airgap-test` (nothing reaches the network), `conformance`, the four client suites, and
`enforcement` (a refusal and an outage never look alike).

`e2e` runs AXE for the colour half of WCAG AA, focus order, labels and roles; `screen-reader` checks what is
read aloud, and `theme-check` that every colour pair meets WCAG AA in both modes.

## Dependencies

- **Chosen:** under a licence `deny.toml` or `web/licence-exceptions.json` allows. `just ci` refuses any other,
  a crate with a known vulnerability `deny.toml` doesn't explain, and a crate nothing uses.
- **Obtained:** from crates.io and npm at the versions `Cargo.lock` and `web/pnpm-lock.yaml` hold, with their
  checksums. Images and actions are pinned by digest or commit.
- **Tracked:** Dependabot proposes updates every week, OSV-Scanner reads the lockfiles every night, and each
  release carries an SBOM.

## What a scanner finds

| Found | Refused | Unless |
| --- | --- | --- |
| a known vulnerability in a crate, or a malicious or yanked one | whatever its severity | `deny.toml` says why it doesn't affect Vauban |
| a known vulnerability in an npm package, or a malicious one | high or critical | `web/pnpm-workspace.yaml` accepts it, and `web/osv-scanner.toml` says why |
| a licence the EUPL can't be combined with | always | `deny.toml` or `web/licence-exceptions.json` names the exception |
| a weakness in the code, by clippy, zizmor or SonarQube Cloud | whatever its severity | it is accepted there with its reason |

The `gate` check refuses these on a pull request, and again on a version tag before anything is published, SonarQube
Cloud's apart. SonarQube Cloud can't read a pull request from a fork or from Dependabot either: the maintainer reads
what it says of those on `main`, and fixes it before the next release.

What comes to light later, in the nightly scans of the lockfiles and of the published images, or from CodeQL, is an
alert. The maintainer fixes what is high or critical before the next release, or dismisses it with its reason. A
vulnerability in a component Vauban ships that doesn't affect it is also written in `vauban.openvex.json`.

## Maintainers

| Who | Role | Has access to |
| --- | --- | --- |
| [@noetica-cloud](https://github.com/noetica-cloud) | Maintainer: confirms issues, reviews and merges, releases, answers vulnerability reports | the repository's settings and secrets, the published packages, the private vulnerability reports |

Nobody gets write access, a secret or the right to publish before the maintainer has reviewed who they are and what
they contributed here. They get the least their role needs, with two-factor authentication on, and a line in this table,
by pull request.

## Secrets

- **Stored:** as GitHub Actions secrets, never in Git: gitleaks reads each commit before it's made, each pull
  request, and every branch at night. There are two sorts: SonarQube Cloud's token, and what the nightly soak needs to
  reach its install.
- **Read:** only by the job that needs one, never by a pull request from a fork. Publishing and signing use none:
  GitHub gives each run a token of its own, and signatures are keyless.
- **Replaced:** at once when one may have leaked, and when someone who could read it leaves.

## Releasing

1. Write `releases/vX.Y.Z.md` in a pull request: what the release brings, what to do before and after the
   upgrade, its known limits, and how to verify it. `./scripts/release/check-notes.sh vX.Y.Z` says which section is missing.
2. Run the `upgrade` workflow on `main`, or `just upgrade-rehearsal`: it must lose nothing from the last release to this
   one, nor back.
3. Tag the commit of `main` to release `vX.Y.Z`, or `vX.Y.Z-rc.N` for a candidate. CI runs every gate again,
   publishes the images and the chart, signs them, and creates the release's page with those notes. Before an
   image is built, it refuses a tag without notes, one of another version than `Cargo.toml`,
   `deploy/chart/vauban/Chart.yaml` and `web/package.json` say, and one an image or the chart already carries
   in the registry. A published version is never replaced, so a release that stopped halfway goes out under
   the next number.
4. Copy `contract/openapi.json` as the tag has it to `contract/openapi.base.json`, and after a final version raise
   the three files to the next minor. After a candidate they stay as they are, for the next candidate and the final
   version: `main`'s charts are then `X.Y.Z-rc.N.main.B`, above that candidate. Until this is done,
   `just newer-than-released` fails on every commit after the tag.
