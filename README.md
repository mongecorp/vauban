# Vauban — Supply Chain & Registry

An artefact registry that knows what is inside every artefact, where it came from, and whether it
may pass — and **refuses when it may not**. OCI, npm and Maven; local, remote and virtual
repositories; policy enforced at promotion and on the pull path.

It is EUPL-1.2, free permanently, and the first thing Monge ships.

**One idea carries the design: composition is stored, verdicts are computed.** Vauban never records
"this artefact is clean". It records what the artefact *contains* — components, licences,
signatures, attestations — and derives the verdict against the advisory set as it stands *at the
moment the question is asked*. An advisory published this morning changes the answer for ten
thousand artefacts this morning, with no blob re-read and no rescan queue.

Three properties follow, and each is enforced rather than intended:

- **Verified offline.** Signature and provenance verification completes with egress blocked; feeds
  are a mirror the operator hosts. `just airgap-test` fails if anything reaches the network.
- **Standalone first, federated by configuration.** Identity, authorisation and audit are reached
  through ports with two implementations. Joining a Monge core changes configuration, not code, and
  not the image. `just crate-rules` fails if any crate but the binary names the federation adapter.
- **Unevaluable is a state.** `Verdict` is a three-variant sum type and `NonCompliant` cannot be
  constructed without a `Denial`. An outage never looks like a policy refusal.

> **Status — scaffolded, empty, and gated.** Every gate below runs; almost nothing is
> implemented behind them, which is the intended order. Twelve crates compile as stubs, one
> route (`/health`) generates the contract, the migration engine runs with no migrations yet,
> and the air-gap gate is real.
>
> Each piece arrives with the first change that needs it, not before: the schema with the
> first repository, the chart with the first deployment, the primitives with the first screen.
> Work is sequenced by risk rather than by layer, and two questions gate 1.0 before anything
> else commits to it — whether re-evaluation holds at corpus scale, and whether composition
> extraction is tractable in Rust.

## Getting started

```bash
just up             # PostgreSQL + Garage (S3), then migrate — the same path the chart's hook takes
just serve          # cargo watch on the serve entry point
just                # lint + test — what you run before pushing
just ci             # every gate, exactly as CI runs it
```

Every recipe is in the justfile, and CI invokes these same names:

| Recipe | What it does |
| --- | --- |
| `up` · `down` · `migrate` | the local services, their volumes, and the schema |
| `serve` | `cargo watch` on the `serve` entry point |
| `lint` | `cargo fmt --check`, clippy denying warnings, prettier over `web/src` |
| `test` | `cargo test --workspace`, then the web unit suite |
| `e2e` | Playwright: journeys and AXE. Starts its own dev server |
| `api-spec` · `api-check` | regenerate `contract/`, then fail on drift or a breaking diff |
| `chart-check` | `helm lint --strict` on the chart, every optional branch on |
| `check-sql` | re-prepare `.sqlx/` against the live schema and fail on a diff |
| `licence-check` · `crate-rules` | the EUPL boundary, and the dependency table below |
| `conformance` · `airgap-test` | the OCI suite, and serve with egress blocked |
| `build` · `sbom` · `sign` | release: binary, bundle, image — then CycloneDX and cosign |
| `publish` | CI on `main`: push the image and the chart to GHCR, for Argo CD to roll out |
| `pg-floor` | the oldest PostgreSQL major supported; CI runs the gates against it |

`web/` is its own pnpm workspace: `pnpm start`, `pnpm test`, `pnpm e2e` — see [web/README.md](./web/README.md).

Three roles, not one: `deploy/local/initdb/` creates them, and only `vauban_migration` holds
DDL. `just migrate` runs the binary, not the sqlx CLI, so CI proves the path production takes.

The devcontainer at `../.devcontainer/` serves both repositories.

## Layout

The tree carries the architecture twice. Read it from the top and it is the **system**: one
image, four entry points by subcommand — `serve` (registry protocols, verdict API, static UI),
`work` (outbox consumer — extraction, verification, matching), `maintain` (feed sync, GC,
retention), `migrate` (forward-only, N-1 compatible, run as a Helm hook). Descend into a
context and it is the **software**: four modules, one hexagon, no exceptions. A directory that
does not answer to one of those two readings does not belong.

```
crates/
├─ contexts/             registry · storage · composition · intel · policy · ecosystem · identity
│  └─ <ctx>/vauban-<ctx>/src/
│     ├─ contract/       all another context may import — types and events, and nothing else
│     ├─ domain/         entities, value objects, domain services. No I/O, no framework
│     ├─ application/    use cases, in-ports and out-ports
│     └─ infrastructure/ out-port implementations: sqlx, object storage, HTTP clients
├─ shared/               vauban-outbox · vauban-telemetry — crosscutting, and not contexts
├─ adapters/             vauban-api (axum + utoipa) · vauban-federation (the Monge core).
│                        Only the binary may depend on either
├─ architecture/         the rules below, as tests
└─ vauban/src/main.rs    the binary and the composition root: the four subcommands, and the
                         only file that chooses a local or a federated adapter
contract/                openapi.json generated from the axum handlers, plus the generated
                         TypeScript client. Committed, diff-checked, never hand-edited
migrations/              sqlx, forward-only, N-1 compatible. Embedded in the binary; empty
                         until a repository needs a table
web/                     the SPA — its own pnpm workspace and its own image
├─ src/styles.css        the design tokens, light and dark. The only place they are defined
├─ libs/ui/              vendored spartan primitives — never edited, regenerable
└─ e2e/                  journeys, and AXE over every route. Mandatory
tests/
├─ airgap/run.sh         serve with egress blocked, in a namespace with loopback only
└─ conformance/run.sh    the OCI suite. Turns itself on when /v2/ reaches the contract
deploy/
├─ chart/vauban/         own chart, own release, own namespace: serve, web, the migrate hook, ingress
└─ local/                compose: PostgreSQL + Garage (S3), and the three database roles
justfile                 every gate. CI invokes these recipes and adds no logic of its own
deny.toml                the licence boundary, as cargo-deny reads it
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

Inside a crate, from the source — `cargo test -p vauban-architecture`:

| Rule | Fails when |
| --- | --- |
| Domain purity | `contract`, `domain` or `application` names `sqlx`, `axum`, `reqwest`, `hyper`, `tower`, `utoipa` — or performs I/O |
| Ports only | the domain imports anything from `application` but `port`, or anything from `infrastructure` |
| Layer direction | the application imports infrastructure |
| Contract purity | a contract imports a domain, an application or an infrastructure |
| Context isolation | a cross-context import resolves past `vauban_<other>::contract` |
| Four layers | a context is missing one of the four modules |

## The gates that are architecture, not hygiene

All build logic lives in the justfile, so every gate runs locally exactly as it runs in CI, and
migrating CI rewrites a thin invocation layer only. Six of them defend a property that would
otherwise decay into a convention:

| Gate | Fails when |
| --- | --- |
| `licence-check` | Any `monge-*` crate appears in the resolved Cargo graph, or any `@monge/*` package in the npm tree — the EUPL boundary, checked rather than intended |
| `crate-rules` | Any cross-ring edge appears in the table above |
| `e2e` | An accessibility violation on any route, a broken journey, a verdict rendered without its advisory set, or state signalled by colour alone |
| `api-check` | `contract/` is stale against the handlers, or the diff against the last released spec is breaking |
| `airgap-test` | Anything reaches the network with egress blocked — a font, an icon, a telemetry call |
| `conformance` | An OCI distribution conformance assertion regresses |

AXE covers the colour half of WCAG AA as well as focus order, labels and roles, so `e2e` is the
only gate standing behind the accessibility commitment. A separate contrast check belongs here
once the tokens are a deliberate palette rather than the scaffold's.

Two more are ordinary hygiene with teeth: `check-sql` re-prepares the committed `.sqlx/` metadata and
fails on a diff, so a query that drifts from the schema fails the build rather than the deploy.

## Licence

**EUPL-1.2**, complete — see [LICENSE](./LICENSE). The vendored spartan source under `web/libs/ui`
is MIT and attributed in [NOTICE](./NOTICE); that attribution is only maintainable while the tree
carries no local edits, which is a build-system rule and not a convention.

Vauban is its own repository because the licence tier boundary is a repository boundary.
