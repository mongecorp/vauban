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

> **Status.** Being scaffolded from [GETTING-STARTED-Vauban.md](../docs/GETTING-STARTED-Vauban.md),
> which is the runbook for everything below. `web/` is scaffolded; `crates/`, the migrations, the
> chart and the justfile are not yet. Work is sequenced by risk in that document's §16 — the
> re-evaluation spike (`spikes/reevaluation/`) is step 0 and gates 1.0.

## Getting started

```bash
just up             # PostgreSQL + MinIO, then create the database and migrate
just serve          # cargo watch on the serve entry point
just                # lint + test — what you run before pushing
just ci             # every gate, exactly as CI runs it
```

`web/` is its own pnpm workspace: `pnpm start`, `pnpm test`, `pnpm theme:check`, `pnpm e2e`.

The devcontainer at `../.devcontainer/` serves both repositories. It needs `just` and `k3d` added —
see §3.2 of the runbook.

## Layout

One image, four entry points by subcommand: `serve` (registry protocols, verdict API, static UI),
`work` (outbox consumer — extraction, verification, matching), `maintain` (feed sync, GC, retention),
`migrate` (forward-only, N-1 compatible, run as a Helm hook).

```
crates/core/**            the hexagon: registry · storage · composition · intel · policy ·
                          ecosystem · ports — one crate per bounded context
crates/inbound/**         vauban-api — HTTP. No core crate may depend on it
crates/outbound/**        vauban-federation — the Monge core. Only the binary may depend on it
crates/infra/**           outbox · telemetry — crosscutting, not contexts
crates/vauban/**          the binary and the composition root: the only file that chooses
                          local or federated adapters
contract/**               openapi.json generated from the axum handlers, plus the generated
                          TypeScript client. Committed and diff-checked
web/libs/ui/**            vendored spartan primitives — never edited, regenerable
web/e2e/**                journeys, and AXE over every route. Mandatory
deploy/chart/vauban/**    own chart, own release, own namespace
deploy/local/**           compose: PostgreSQL + MinIO
```

Crates are grouped by hexagonal ring because the ring is visible in `cargo metadata`'s
`manifest_path` — which turns the dependency rules into one path-based check that also governs
crates not yet written. Crate names stay flat: `vauban-policy` is still `vauban-policy`.

| Ring | May depend on | May **not** depend on |
| --- | --- | --- |
| `core/*` | `core/*`, `infra/*` | `inbound/*`, `outbound/*` |
| `inbound/*` | `core/*`, `infra/*` | `outbound/*` |
| `outbound/*` | `core/*`, `infra/*` | `inbound/*` |
| `infra/*` | `infra/*` | everything else |
| `vauban` (bin) | everything | — |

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

`pnpm theme:check` is the seventh and covers the colour half of WCAG AA; a Monge contrast failure is
a build failure. It does not cover focus order, labels or roles — that is `e2e`'s half, which is why
they are two gates.

Two more are ordinary hygiene with teeth: `check-sql` re-prepares the committed `.sqlx/` metadata and
fails on a diff, so a query that drifts from the schema fails the build rather than the deploy.

## Licence

**EUPL-1.2**, complete — see [LICENCE](./LICENCE). The vendored spartan source under `web/libs/ui`
is MIT and attributed in [NOTICE](./NOTICE); that attribution is only maintainable while the tree
carries no local edits, which is a build-system rule and not a convention.

This is its own repository, nested inside `monge/` and excluded from its index, because the licence
tier boundary is a repository boundary. The four documents that specify it — PRD, SAD, UX, DDD —
live one `../` away in [`../docs/`](../docs/), alongside the LikeC4 model. The rules an agent needs
before touching this tree are in [CLAUDE.md](./CLAUDE.md).
