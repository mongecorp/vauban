# Vauban — Supply Chain & Registry

An artefact registry that knows what is inside every artefact, where it came from, and whether it
may pass — and **refuses when it may not**. Container images, npm and Maven; local repositories
for all three, remote and virtual ones for all three; policy enforced at promotion and on the pull
path.

It is EUPL-1.2, free permanently.

**One idea carries the design: composition is stored, verdicts are computed.** Vauban never records
"this artefact is clean". It records what the artefact *contains* — components, licences,
signatures, attestations — and derives the verdict against the advisory set as it stands *at the
moment the question is asked*. An advisory published this morning changes the answer for ten
thousand artefacts this morning, with no blob re-read and no rescan queue.

Two properties follow, and each is enforced rather than intended:

- **Verified offline.** Signature and provenance verification completes against Sigstore's trusted
  root, the one pinned in the release or one the operator gives, with no call out; feeds are a
  mirror the operator hosts.
  `just airgap-test` fails if `serve`, `work` or `maintain` reaches anything but the database and
  the store.
- **Unevaluable is a state.** `Verdict` is a three-variant sum type and `NonCompliant` cannot be
  constructed without a `Denial`. An outage never looks like a policy refusal.

Signatures are read in the two forms cosign writes them: the Sigstore bundle cosign 3 attaches to an
image as a referrer, and the layers cosign 2 stores under the image's tag, `sha256-<digest>.sig`.
A bundle's log entry counts only with its inclusion proof; cosign 2 keeps only the log's signed
promise, and a signature that promise vouches for is kept as vouched for by a promise, not a proof.
In a repository that enforces policy, a manifest holding only signatures or attestations about an
image that repository holds is served beside it, recognised by what it holds: each layer one whole
cosign payload, Sigstore bundle or in-toto envelope, all about that image. Past 64 layers, or 4 MiB
in one, it is judged like an image. So is an SBOM cosign 2 stores under the image's tag,
`sha256-<digest>.sbom`: attach it as a referrer of an image that repository holds, which is served
beside it, recognised by what it holds too: no image's config and at most 64 layers, each one whole
CycloneDX or SPDX JSON document of that media type, 64 MiB at most in all, as
`oras attach --artifact-type application/vnd.cyclonedx+json <image> sbom.json:application/vnd.cyclonedx+json`
pushes it; or attach it as an attestation. What is served so is shown as attached to its image, never as
compliant, and what enforcing a policy would refuse leaves it out.

The signature, provenance and age rules judge every type of artefact: a Helm chart, or any other
OCI artefact, as an image. An image index is judged image by image. What Vauban reads no
composition of is refused, where its repository enforces the default policy, until a signed SBOM that
repository trusts names its components. Where the policy in force allows it, it is served as
unevaluable, as an image whose composition is unknown is: the composition, severity and licence rules
judge nothing of it. Judged on a signed SBOM, it answers to the severity rules on what that SBOM
claims.

Once it has read an image's composition, Vauban attaches it to the image as a CycloneDX SBOM, a
referrer whose layer is named `sbom.cdx.json`, the file `oras pull` writes. An SBOM attached before
Vauban named it has no file name, so `oras pull` skips it and `oras blob fetch` of its layer gets
it; attaching the same SBOM again leaves it as it is rather than adding a named copy.

A signature made with a key is verified against the public keys a repository's trust declares, at
most 16 of them, each an ECDSA P-256, P-384 or P-521, Ed25519 or RSA key in PEM: the kinds sigstore
0.15 verifies. No log entry is read for it, and a key does not expire: removing it from the trust
is what ends it. A key added to a trust has what is held checked against it, a hundred signatures
at a time; until a signature is, its image is refused as a check under way, and judged again once
it is.

> **Status — before the first release candidate.** Vauban installs from its published Helm chart
> and works as a registry today. [Installing](#installing) walks through a first install;
> [Try it on your machine](#try-it-on-your-machine) runs it from this repository.

What it does, by ecosystem:

| | Container images | npm | Maven |
| --- | --- | --- | --- |
| Push or publish to a repository of your own | Yes | Yes | Yes, releases and timestamped SNAPSHOT builds |
| Proxy and cache a public registry | Yes, and serves what it cached when the upstream is down | Yes, and serves what it cached when the upstream is down | Yes, and serves what it holds when the upstream is down |
| One name over several repositories | Yes, your own images first | Yes, your own packages first | Yes, your own artifacts first |
| Read what is inside | OS packages (Debian, Ubuntu, Alpine, Fedora, openSUSE), npm and Java packages, Go and Rust binaries | The package and what it bundles | The jar's coordinates |
| Match against advisories | Debian, Alpine, npm and Maven packages | Yes | Yes |
| Refuse a download that policy refuses | Yes | Yes | Yes |
| Promote from one repository to another | Yes, one image or every platform of a multi-arch one | Not yet | Not yet |

And across them:

- **Policy.** Rules on a finding's severity or score, on a fix being available, on licences, on
  how completely an artefact could be read, on the age of the artefact or of the advisories, on a
  trusted signature, and on the builder and source a trusted SLSA provenance names.
  A draft shows what it would refuse before it is saved. Each repository chooses whether policy is
  enforced on its downloads. A download that cannot be judged yet is refused with a retry, so an
  outage never reads as a refusal. A download policy refuses is audited as denied, naming its
  refusal, the first time each reader meets that refusal.
- **Waivers.** A finding can be waived for one artefact, a repository or a component, with a
  justification and an end date; waivers lapse on their own and every grant and revocation is
  audited. A waiver of a CVE also covers each advisory that comes from it alone, such as
  `DEBIAN-CVE-2026-1234`, even one published after it was granted, until it expires. An advisory that
  concerns other CVEs too, as many a DSA, USN or RHSA does, is waived by its own id.
- **Advisories.** OSV feeds, from a mirror the operator hosts or downloaded by `maintain`. A new
  advisory changes the verdict of every artefact already stored, without reading it again; one its
  feed withdraws or no longer lists stops producing findings. A version that cannot be compared
  with an advisory's range is never spared by it. Find affected answers which artefacts an
  advisory reaches; the findings register lists every advisory found.
- **Sign-in.** Passwords, an OIDC provider, TOTP, passkeys and recovery codes; invitations, sign-up
  requests an administrator approves, and reset links. Access is granted per repository, and
  clients sign in with tokens that expire.
- **Operations.** The chart runs `serve`, `work`, `maintain` and the `migrate` hook, with garbage
  collection, retention, an audit trail, metrics and alerts.

What it does not do yet:

- PyPI, or any ecosystem besides these three.
- Promotion of npm packages and Maven artefacts.
- Provenance of npm and Maven packages: Vauban reads provenance for images only, so a rule
  requiring one refuses every package (see [the provenance rule](#provenance-rule)).
- Advisories for Go modules, Rust crates, RPM-based distributions, and Debian- or Alpine-like
  distributions such as Ubuntu and Wolfi: their packages are read inside images but not compared
  with any advisory. An artefact's findings and its verdict say how many of its components that is.
- Python and Ruby packages inside an image: they are not read, so its composition leaves them out.
- Federation between installs.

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
| `test` | `cargo test --workspace`, then the web unit suite, from an emptied `just up` outbox so no test waits behind what an earlier run left |
| `budget` · `empty-outbox` | the latency budgets alone, one test at a time, after the `just up` database's outbox is emptied; any other database is refused. Among them, an image of a thousand Debian packages, pushed, matched against some 10,000 advisories and judged within a minute at the 95th percentile. Run by `ci` |
| `budget-scale [artefacts]` | re-evaluation's budgets on a generated corpus of 500,000 artefacts, on a database emptied for it; only that size is the budget, and its corpus takes some 22 GB. Outside `ci`: the `scale` workflow runs it by hand on the branch it is dispatched against |
| `ci-static` · `ci-test` · `ci-system` | the three parts `ci` is made of: the gates that check the tree, the test suites and budgets, and the system suites. CI runs each on its own runner, and its `gate` check passes only when all three do; `ci` runs `ci-system` on a `just up` database made afresh, as a runner's is |
| `e2e` | Playwright: journeys and AXE. Starts its own dev server |
| `api-spec` · `api-check` | regenerate `contract/`, then fail on drift or a breaking diff |
| `chart-check` | `helm lint --strict` on the chart, every optional branch on, and on the first-install example; then what it renders read back, and every Secret the example names created by the chart's guide; every `VAUBAN_*` setting the binary reads passed by the chart or left to its default on purpose, nothing passed that the binary does not read; and when `maintain`'s alerts fire and stop, on series played to `promtool` |
| `check-sql` | re-prepare `.sqlx/` against the live schema and fail on a diff |
| `licence-check` · `web-licence-check` · `crate-rules` | the EUPL boundary for the crates and for `web/`, and the dependency table below |
| `conformance` · `oci-clients` · `npm-clients` · `gradle-clients` · `maven-clients` · `enforcement` · `airgap-test` | the OCI suite; podman and Helm pushing and pulling unmodified, podman refused an unsigned image and Helm an unsigned chart; npm, pnpm and yarn, classic and berry, publishing, installing and auditing unmodified; Gradle publishing and resolving through its module metadata; mvn and Gradle deploying and resolving through a virtual repository unmodified; a pull refused by policy and one served through an outage, through docker and crane; and serve with egress blocked |
| `acceptance` | what a team meets, with crane and docker against `serve` and `work`: a released image an advisory flips, its next promotion refused, and none of it read again from the store; a pull refused, answered 503 while it cannot be judged, then served once waived. It serves this checkout on the `just up` database, as `ci-system` runs it; it does not run against an install |
| `s3-compat <implementation>` | the durable store's suite against `rustfs` or `ceph`, or `external`: the endpoint `VAUBAN_TEST_S3_*` names. Outside `ci` |
| `soak <url> <seconds> [namespace]` | push and pull against a registry for that long, as `VAUBAN_SOAK_PRINCIPAL` with a token of theirs in `VAUBAN_SOAK_TOKEN`, every pull checked by digest; given a namespace, fails on a `serve` pod that ended by itself, was evicted or restarted, and not on one the cluster deleted, and asks the cluster for nothing but that namespace's pods. Outside `ci`; nightly for four hours by the `soak` workflow, where the repository variable `VAUBAN_SOAK_ENABLED` is `true`, on the install its environment names |
| `soak-masks <url>` · `soak-test` | what names an install — its hosts, its cluster's API server, their addresses — as the masks GitHub applies to a public log; and what `soak` fails on and never prints, against stubs, run by `ci` |
| `web-check <image>` | a vauban-web image: its cache rules, no shell for an unknown asset, and nothing it ships fetched from another origin. Run by `candidates` and before every promotion |
| `scenarios <web-image> <backend-image> [playwright args]` | what a person does, against the images: serve and work from the backend image, and the SPA's web server, behind an edge split as the Ingress splits them, signed in for real, on a fresh install of their own; arguments go to Playwright, `--shard=1/2` included. After the run it prints what serve and work logged during each attempt that failed, a retried one included, with every setting's value masked. Run by `candidates` |
| `sign <artefact> [source]` · `attest-provenance <artefact>` · `release-verify <artefact>` | sign a published artefact keyless with its CycloneDX SBOM (from `source`, the artefact itself unless named); attest this run's SLSA provenance for it; verify one with egress blocked |
| `release-test` | `sign` and `release-verify` against a local registry and a throwaway key: what `sign` and `attest-provenance` publish verifies offline, and an unsigned, partly attested or foreign-signed artefact is refused, as is a chart without a signed SBOM attached; `release-images` builds what it pushes, with no candidate and no cache a pull request writes. Run by `ci` and before every promotion, with `version-tag`'s refusals |
| `candidates` | CI on a pull request: push the images built from this tree, tagged `tree-<hash>`, then `web-check` the SPA's and walk the `scenarios` against both |
| `version-tag <tag>` | refuse any name but `vX.Y.Z[-pre]`, before `release` puts it in a command |
| `release-images <tag> <version>` | CI on `main` and on a version tag: build this tree's images, told their version and commit, and push them under `tag`, with the Actions cache, which pull requests read but never write |
| `publish` · `release <tag>` | CI on `main` and on a version tag: `release-images` under the commit or the version, refused unless binary, images and chart name the same version (`versions-agree`), the chart pushed to GHCR, then all three signed and verified offline. A pull request's candidate is never promoted. Argo CD rolls out `main`'s. A version's release then gets its page, with the notes of `releases/` |
| `release-notes <tag>` · `newer-than-released` | whether a tag has the notes it needs, asked before a release builds anything; and whether `main` went on above the last release, its charts and the contract compared with, run by `ci`. [Releasing](./CONTRIBUTING.md#releasing) says when to do what |
| `prune-candidates` | nightly: delete candidate images nobody has pushed to for 14 days |
| `secret-check [range]` | the commits in `range` scanned for a secret by gitleaks: every branch's by default, nightly; a pull request's own commits (`origin/main..HEAD`) in `ci` |
| `secret-check-test` | what `secret-check` refuses and passes, against throwaway repositories. Run by `ci` |
| `shell-check` | every shell script and git hook through shellcheck, warnings included. Run by `ci` |
| `workflow-check` | every workflow through actionlint (what breaks it) and zizmor (what makes it unsafe). Run by `ci` |
| `advisory-summary <report> <main-lock>` · `advisory-summary-test` | each advisory or yanked release a cargo deny report flags, and whether `main`'s lock already holds that version: the advisory database's news, not the diff's. `licence-check` writes it to the job summary when it fails. Run by `ci` |
| `web-licences <report> <exceptions>` · `web-licences-test` | each package of a `pnpm licenses list --json` report under a licence `deny.toml` does not allow, unless `exceptions` names it under exactly that licence; `web-licence-check` runs it on `web/` with `web/licence-exceptions.json`. Run by `ci` |
| `hooks-test` | the pre-commit hook refuses a commit when gitleaks is missing, passes a clean one, and `VAUBAN_SKIP_HOOKS` still bypasses it. Run by `ci` |
| `empty-outbox-test` | `empty-outbox` refuses any database but the `just up` one before psql runs, and empties that one's outbox, which `test` starts from. Run by `ci` |
| `image <name>` · `pulled <name>` · `images-test` | an image the gates, the release or the local services run, read from the compose files Dependabot bumps; the same once it is held here, pulled again when the registry cuts the connection, which is how every suite asks for it; every image they pull carries its tag and digest, and none is named elsewhere. Run by `ci` |
| `pg-floor` | the oldest PostgreSQL major supported, read from the same file; CI runs the gates against it |

`web/` is its own pnpm workspace: `pnpm start`, `pnpm test`, `pnpm e2e` — see [web/README.md](./web/README.md).

Three roles, not one: `deploy/local/initdb/` creates them, and only `vauban_migration` holds
DDL. `just migrate` runs the binary, not the sqlx CLI, so CI proves the path production takes.

### Try it on your machine

With Docker and Docker Compose, this builds Vauban from this repository and starts it, with a first
operator and the repository Get started names. Building takes about ten minutes on four cores and
about 5 GB of disk, most of it the build's cache, which `docker builder prune` gives back after:

```bash
docker compose -f deploy/try/compose.yaml up -d --wait
docker compose -f deploy/try/compose.yaml logs secrets
```

The second command prints the address and the password to sign in with as `operator`. Every
password and key is generated at the first start and kept in a volume of its own, so the file holds
none. The password is printed again at every start and stays in that container's log while it
exists; `docker compose -f deploy/try/compose.yaml rm -f secrets` clears it until the next start.
To start from a published image rather than build one, name it with `VAUBAN_IMAGE` and
`VAUBAN_WEB_IMAGE`, after a `docker login ghcr.io` if the pull is refused; `VAUBAN_PORT` moves it
off port 8080.

Then open `http://localhost:8080`; another address that reaches it, such as `127.0.0.1`, works too,
but passkeys, the links Vauban writes and the address it gives docker for tokens name `localhost`.
Sign in, and follow Get started: its `docker login` works as
shown, with a token from Get set up as the password. Push an old Alpine image, 3 MB:

```bash
docker pull alpine:3.18.0
docker tag alpine:3.18.0 localhost:8080/released:3.18.0
docker push localhost:8080/released:3.18.0
```

Docker may note that not all multi-platform content is present: only your platform's image was
pulled, so only that one is pushed. Findings then lists the advisories that affect it, and which
have a fix, once Alpine's are downloaded, a minute or two after the start.

Who may do what is in `deploy/try/access.json`, the [access file](#configuration) that `serve` and
the declaration both read: operator reads, writes and sets the policy of `released` there. Apply it
again after changing it:

```bash
docker compose -f deploy/try/compose.yaml run --rm declare
```

It downloads Alpine's advisories only, about 10 MB, at each start. To compare npm packages and
Maven artefacts too, name the feeds as `maintain` takes them:

```bash
VAUBAN_ADVISORY_FEEDS=Alpine,npm,Maven docker compose -f deploy/try/compose.yaml up -d --wait
```

Name them at every `up`: a start without them downloads Alpine's alone. npm's and Maven's add about
240 MB to each start's download, npm's for the most part, and about 1.2 GB to the database,
and the advisories take about a minute and a half longer to be in place.

It is for trying Vauban, not for running it: one copy of everything, no backups and no TLS, open to
this machine only. [Installing](#installing) covers an install others use, from the chart. To stop
it and remove all it holds:

```bash
docker compose -f deploy/try/compose.yaml down -v
```

Remove its volumes together, as `down -v` does, or not at all: new passwords beside the database
kept from before leave Vauban unable to sign in to it.

Working on the code needs more: `cargo-watch` for `just serve`, `gitleaks` for the commit hook,
and `sqlx-cli`, `cargo-deny`, `oasdiff` and `helm` for the gates. The devcontainer in
`.devcontainer/` has every one of them.

## Installing

The chart's guide, [deploy/chart/vauban/README.md](./deploy/chart/vauban/README.md), walks through a
first install from the published chart, step by step; `helm show readme` prints it too. What
follows is the reference it relies on.

The chart ships no database. Before its first install, the PostgreSQL that `vauban` is pointed at
needs three login roles and one schema, set up once by whoever administers the database. The
migrate hook's preflight refuses to migrate until they are there, naming every gap at once — the
PostgreSQL floor, the schema, the right to create in it, each missing role, with the registry on
the store's settings and bucket, and, given `migrate.databaseStorageBytes`, room for a rebuild:

| Role | Holds | Its URL goes in |
| --- | --- | --- |
| `vauban_migration` | owns the schema: the only role with DDL | `migrate.databaseSecret` |
| `vauban_app` | reads and writes what each migration grants it, nothing more | `serve.databaseSecret` |
| `vauban_audit_writer` | inserts and reads the audit record, and cannot change it | `registry.auditDatabaseSecret`, for invitations, reset links and the registry |

```sql
CREATE ROLE vauban_migration    LOGIN PASSWORD '…';
CREATE ROLE vauban_app          LOGIN PASSWORD '…';
CREATE ROLE vauban_audit_writer LOGIN PASSWORD '…';

CREATE SCHEMA vauban AUTHORIZATION vauban_migration;

-- Vauban never names its schema in a query.
ALTER ROLE vauban_migration    SET search_path = vauban;
ALTER ROLE vauban_app          SET search_path = vauban;
ALTER ROLE vauban_audit_writer SET search_path = vauban;

GRANT USAGE ON SCHEMA vauban TO vauban_app;
```

The audit writer gets its access from the migration that creates the audit record. An operator
that creates roles for you (CloudNativePG's managed roles, for instance) can create the three
with their passwords, but not set their `search_path` or grant on the schema: run those
statements once, as a superuser, after it has.

The URL decides whether the connection is encrypted: `?sslmode=verify-full` checks the server's
certificate against the image's trusted roots, `?sslmode=require` encrypts without checking it.
Every TLS connection Vauban opens offers the hybrid post-quantum key exchange X25519MLKEM768
first, which a PostgreSQL built on OpenSSL 3.5 or later accepts.

Each Secret holds the role's URL under the key `uri`, the chart's default. The operator's
principal is a second Secret, named in `serve.bootstrapSecret`, with keys `name` and `password`;
leave `password` out for a person who has signed in through the identity provider:

```sh
kubectl -n vauban create secret generic vauban-bootstrap \
  --from-literal=name=operator --from-literal=password="$(openssl rand -base64 24)"
```

A principal may enrol a one-time code (TOTP) as a second factor once `serve.totpKeysSecret` names
the keys its secrets are encrypted under (key `keys`):

```sh
kubectl -n vauban create secret generic vauban-totp-keys \
  --from-literal=keys="$(date +%Y-%m)=$(openssl rand -base64 32)"
```

A principal may enrol a passkey once the gateway or the ingress names its host: `serve` is then told its
public URL, `https://<host>`, which passkeys are bound to.

Invitations and reset links need the audit writer's URL, in `registry.auditDatabaseSecret`.
The registry — `/v2` for images, `/npm` and `/maven` — is off until `registry.enabled`, and needs it too, with two more Secrets: the keys
`/v2/token` signs with in `registry.signingKeysSecret` (key `keys`), and the S3 store's
credentials in `registry.store.credentialsSecret` (keys `access-key-id` and
`secret-access-key`):

```sh
kubectl -n vauban create secret generic vauban-token-signing \
  --from-literal=keys="$(date +%Y-%m)=$(openssl rand -base64 32)"
kubectl -n vauban create secret generic vauban-s3 \
  --from-literal=access-key-id=… --from-literal=secret-access-key=…
```

A remote repository whose upstream needs a sign-in takes it from a Docker `config.json`, named in
`registry.upstreamCredentialsSecret` (key `config.json`, or `.dockerconfigjson` for a pull Secret
that already exists):

```sh
kubectl -n vauban create secret generic vauban-upstream --from-file=config.json="$HOME/.docker/config.json"
```

A remote npm repository whose upstream needs a token takes it from an `.npmrc`, named in
`registry.npmUpstreamCredentialsSecret` (key `.npmrc`): each `//host/:_authToken=` line is sent
only to that host, and only over HTTPS:

```sh
kubectl -n vauban create secret generic vauban-npm-upstream --from-file=.npmrc="$HOME/.npmrc"
```

With the registry on, `maintain` runs on `maintain.schedule` as every role it needs: the three
database Secrets, the store's, and the TOTP keys if named. A failed run is not retried, so it can
page, and a run never overlaps the last (`concurrencyPolicy: Forbid`). `maintain.advisories.feeds`
syncs those feeds each run, from the bundle on `maintain.advisories.mirrorClaim`, mounted
read-only, or from `maintain.advisories.source`, downloaded into scratch space; the chart's README
says how much room each feed needs, how long its first import takes, and how old its advisories
count as. `npm audit` is answered from every feed synced, to anyone who may read an npm repository, so a private feed
mirrored here is readable through it. Vauban answers the audits of npm 10, pnpm 11 and later, and
yarn 4; pnpm 10's is refused, and yarn 1 sends its audit to registry.yarnpkg.com whatever registry
it is set to, so it never reaches Vauban. An advisory its source does not rate is answered as
`high`, as npm itself would show it, and its title says so; Vauban's own findings keep its severity
unknown. `registry.cacheDiskSize` gives `serve` a disk cache of that many bytes, and sizes its volume
and its `ephemeral-storage` request and limit to fit. `serve.autoscaling` scales `serve` on the
bytes each pod sends, never on CPU, from a per-pod metric the cluster's custom metrics API must
serve. `work` runs once `serve.databaseSecret` is named; `work.autoscaling` scales it on
`vauban_outbox_depth` and `vauban_outbox_oldest_age_seconds`, which the cluster's external
metrics API must serve.

Layers are pushed in a single request as large as the layer: the edge in front of `serve` must let one
through.

### How much disk PostgreSQL needs

A full rebuild of the findings holds two `finding` tables side by side until the new one takes the
place of the old. Each takes about 0.4 GiB per million findings, so count the findings to expect:
artefacts times findings each.

| Artefacts, at 300 findings each | One `finding` table | Whole database | During a rebuild |
| --- | --- | --- | --- |
| 50,000, measured | 6.2 GiB | 12 GiB | 18 GiB |
| 500,000, ten times that and not measured | 62 GiB | 120 GiB | 180 GiB |

Leave room beyond that for the sort that counts the new table, about 0.2 GiB per million findings, and
for the write-ahead log, about PostgreSQL's `max_wal_size`, 1 GiB by default. Give
`migrate.databaseStorageBytes` the size of the volume, in bytes; where the log has a volume of its own,
add 1.25 times `max_wal_size` to it, since the check counts the log with the rest. `migrate` then checks
the room at each upgrade, for the findings held that day, and `maintain` before each rebuild. Without
the room, `maintain` starts no rebuild and says how much it lacks, runs its other steps, and tries again
on its next run: the findings in use stay, and new advisories are still matched into them.

If a rebuild fills the disk all the same, the findings in use are kept, the unfinished table is removed,
and the next `maintain` run starts the rebuild again. PostgreSQL itself stops if its write-ahead log is on
that volume: grow the volume, and once it is back that next run completes the rebuild.

### Backing up and restoring

A backup is the database, the bucket, the Secrets and the chart's values. **Keep `vauban-totp-keys`
with every backup, as it was that day: it cannot be replaced.** Under the chart guide's names, a
restore without one of these Secrets means:

| Secret lost | What it costs |
| --- | --- |
| `vauban-totp-keys` | every one-time code is refused, until its owner enrols a new one |
| `vauban-token-signing` | nothing: create new keys, and clients fetch a new token by themselves |
| `vauban-bootstrap` | nothing: the operator's password is in the database, so create it again with any |
| the database's, the store's, an upstream's or the identity provider's | set the credential again where it is issued, then create the Secret |

Vauban keeps serving while the backup is taken, pushes included: a file is in the bucket before the
database names it, so a bucket copied after the dump holds everything the dump names. Only `maintain`
must not run in between, since it deletes files. If a tool such as Argo CD keeps the cluster to what Git
says, pause its sync first, for a backup and for a restore alike: it would undo the `suspend`, or start
Vauban on a half-restored database.

```sh
kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":true}}'
kubectl -n vauban get jobs   # wait for a maintain Job still running to end

# As vauban_migration, which owns the schema, with a pg_dump no older than the server.
pg_dump --schema=vauban --format=custom --file=vauban.dump "$VAUBAN_MIGRATION_DATABASE_URL"
# Once the dump has ended. `store` is the S3 store and `vauban` its bucket, as the values name them.
rclone sync store:vauban backup/bucket

kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":false}}'
```

Keep each dump with the copy of the bucket taken after it: a later copy may lack files that dump names.
What is pushed once the dump has started is not in the backup. Rehearse a restore now and then: until it
has been restored once, a backup is only a hope.

To restore, start from an empty database, an empty bucket and no Vauban running. Create the roles and the
schema as [above](#installing), and then:

```sh
pg_restore --schema=vauban --exit-on-error --dbname="$VAUBAN_MIGRATION_DATABASE_URL" vauban.dump
psql "$VAUBAN_MIGRATION_DATABASE_URL" -c ANALYZE   # its warnings on system tables are expected
rclone sync backup/bucket store:vauban
```

Create the Secrets again and install the same chart version with the same values; upgrade only after
that. Sign-ins, tokens, policy, waivers, verdicts and the audit record are as they were. Passkeys are
bound to the host name, so they need Vauban to answer at the same one.

**A database run by an operator,** such as CloudNativePG, is backed up and recovered its own way, in place
of the dump, the roles and `pg_restore`. Suspend `maintain` before the moment you would recover to, and
copy the bucket after it, before `maintain` runs again. CloudNativePG recovers into a new cluster: point
the database Secrets at it, and check that the three roles' passwords there are the ones the Secrets hold.

If a file is missing from the bucket all the same, pulling an image that needs it answers 404,
`BLOB_UNKNOWN`. Push that image again under another tag: some clients send nothing for a tag already
there.

### Signals and alerts

`serve` (with the registry on) and `work` export Prometheus metrics at `/metrics`. Their only
labels take a fixed set of values: `protocol` (`oci`, `npm`, `maven`, `api`) and `status` (`500`,
`502`, `503`, `other`) on the request counters, and `subscriber`, the context an event is delivered
to, on the outbox's gauges, and `outcome` on `vauban_upstream_tag_refreshes_total`, how each refresh
of a remote's tag ended (`unchanged`, `moved`, `waiting`, `gone`, `failed`, `limited`). So no sample
can carry a credential or a principal's name. With the
Prometheus Operator's CRDs installed, `monitoring.podMonitor.enabled` scrapes them and
`monitoring.alerts.enabled` adds the recommended rules — what each means, and what to do:

| Alert | Severity | What it means | What to do |
| --- | --- | --- | --- |
| `VaubanOutboxFallingBehind` | page | The oldest undelivered outbox event has waited over 15 minutes | Check that `work` runs and reaches PostgreSQL; scale it out, or let `work.autoscaling` do so |
| `VaubanOutboxUnreachable` | page | `work` has failed to reach PostgreSQL for ten minutes, backing off between tries; the backlog gauges show their last reading meanwhile | Check PostgreSQL and the network between it and `work`: `work` resumes delivering on its own once it reaches the database |
| `VaubanOutboxParked` | ticket | A subscriber's delivery of an event failed every retry and is parked | Read its `failure` in the `outbox_delivery` table and fix the cause, then set that row's `parked_at` to null and `attempts` to 0 to redeliver it |
| `VaubanMaintainFailed` | page | The last `maintain` run failed, and none has succeeded since: at least one of its steps did, garbage collection or retention for instance; the others ran | Read the last line of the failed Job's log, which names every step that failed and why; the next scheduled run retries them, and stops the page if it succeeds. Where it says the findings are not rebuilt for want of room, grow PostgreSQL's volume and raise `migrate.databaseStorageBytes` with it: until then the findings in use stay, and new advisories are still matched into them. Where it says a blob's content is gone, push the image again to the repositories it names. Needs kube-state-metrics |
| `VaubanMaintainOverdue` | page | No `maintain` run has succeeded for three of its schedule's intervals: runs hang, no longer start, or failed and their Jobs are gone | Look for a run still going (`kubectl get jobs`) and read its log, then the CronJob's events. Quiet while `VaubanMaintainFailed` fires, and for a suspended CronJob. Needs kube-state-metrics |
| `VaubanServeFailing` | page | For over five of the last thirty minutes, `serve` failed requests of the protocol the page names, `oci`, `npm`, `maven` or `api`, and over a tenth of those asked. `/health` does not show it: it answers without the database | Read `serve`'s log for the failure, and check that it reaches PostgreSQL, then the object store. `vauban_requests_failed_total` tells the failures by protocol and status; a pull that policy cannot decide yet is none, nor is a read its upstream limits, and an upstream's failure, 502, does not page. The page stops at most half an hour after the last failure |
| `VaubanReadCacheBypassing` | ticket | Over a tenth of reads bypass `serve`'s read cache for 30 minutes | Read `serve`'s log for the disk tier's errors; check `registry.cacheDiskSize` and the node's disk |
| `VaubanAdvisoryFeedStale` | page | The advisories of a feed are older than `maintain.advisories.staleAfterHours`, a day by default: verdicts judge against them | Read `maintain`'s log for the feed sync; where you carry the bundle in yourself, renew it whole |
| `VaubanPullsUnevaluated` | ticket | Pulls on a repository that enforces policy are served without a verdict, failing open | Read `serve`'s log for why no verdict was readable, and check that `work` computes verdicts |
| `VaubanUpstreamTagsFailing` | ticket | Refreshes of remote tags failed or were limited by their upstream both in the last hour and in the hour before, or over two of `registry.ociTagRefreshSeconds` each where that is longer: those tags stay where they are and no longer follow it. It stops once a window goes by without one | Read `work`'s log for the refreshes that failed: each line names the remote, the tag and the cause. Check the upstream, the sign-in the remote takes, and the proxy. An upstream that asks to wait hours is asked again only then, and alerts nothing meanwhile. A tag waiting for a download or a verdict, or one its upstream no longer has, is none: an image the upstream names but never serves is logged with the remote and the tag, and the tag stays |
| `VaubanPullsUnavailable` | page | For over five of the last thirty minutes, pulls on a repository that enforces policy were refused with a 503 because `serve` could not ask policy; one brief failure does not page | Read `serve`'s log for the cause, most often a right or a migration missing on a table policy reads. The page stops at most half an hour after the last refusal. With PostgreSQL out altogether, pulls fail before policy is asked, and `VaubanServeFailing` pages instead |

Nothing alerts on a full read cache or on its evictions: a full cache is a healthy one.

An outbox event is deleted only once every subscriber has settled it: a pull asks the outbox whether an artefact's matching is still owed, so nothing else may purge it.

Settling a delivery, handled or parked, announces the digest its event names to every `serve`, with PostgreSQL's `LISTEN`/`NOTIFY`. Each `serve` keeps one connection open for it besides its pool, opens it again when it is lost, and then reads the recorded state again. It logs `listening to announcements` each time it connects, which a transaction-mode pooler does not prevent. It needs a direct connection or a pooler in session mode: through one in transaction mode, such as PgBouncer's, no announcement arrives, and a pull held until its artefact is evaluated is held for as long as it may be, then refused.

When policy, waivers, findings or enforcement change, `work` judges again what the change touches. Held artefacts whose composition, findings or other inputs cannot be read at that moment are logged, with the reason for the first, and left in an `artefacts.unjudged` event. It is tried ten times over about an hour and a half, then parked as above; its payload names the artefacts. Where policy is enforced, pulling one judges it too, at any time.

An outbox event on a topic no subscriber takes is parked once it has been due for an hour, with the failure `no subscriber takes its topic`, as is an event on a topic a new release subscribes to if that release's `work` does not run within the hour. No alert counts it. A subscriber added later finds it among its parked deliveries, and releases it as above.

`work` delivers outbox events oldest due first, whatever their topic: a re-judging waits behind every event due before it. Each further `work` replica shares that wait out, which is what `VaubanOutboxFallingBehind` and `work.autoscaling` answer.

Every process tells its events on stdout, at the level `RUST_LOG` names, `info` unless set. Named
a collector in `telemetry.otlp.endpoint`, `serve`, `work`, `maintain` and `migrate` also export
their spans to it over OTLP/HTTP: one per request, named by the route it matched, never the path
it asked for. Unnamed, nothing is exported and nothing leaves the pods. A collector that wants
credentials reads them from a Secret named in `telemetry.otlp.headersSecret` (key `headers`):

```sh
kubectl -n vauban create secret generic vauban-otlp \
  --from-literal=headers="authorization=Bearer …"
```

A read behind a screen that only shows is stopped when PostgreSQL has not answered it after 30
seconds, and its connection serves the next one. The request is answered 503 as
`urn:vauban:problem:read-stopped`, and the screen says so; one made of many reads may take longer in
all. Signing in, tokens, whatever is saved from a screen, the previews, pushes, pulls, `work`,
`maintain` and `migrate` have no such limit.

Each `serve` opens at most 41 connections to PostgreSQL: 20 for pushes and pulls, 7 for the screens
that only show, 13 for everything else the screens do, and one for announcements.

### Routing

One edge sends `serve.pathPrefixes` (`/api`, `/v2`, `/npm`, `/maven`) to `serve` and every other path to the SPA:
the Gateway API (`gateway.*`) or, on a cluster without it, an Ingress (`ingress.*`). With `gateway.className`
the chart brings its own Gateway, terminating TLS with `gateway.tlsSecret`; with
`gateway.parentRef` it attaches an HTTPRoute to an existing Gateway instead, a shared
one, whose listener then owns TLS. Either edge meets
[the edge's prerequisites](#the-edge-in-front-of-vauban); with `gateway.parentRef`, that Gateway's.

**Optional: routing blobs by digest.** Each `serve` replica keeps its own read cache, so a hot
blob is cached on every replica. An edge that hashes on the request path can send each
blob to one replica, and the fleet's cache becomes the sum of theirs: hash
`/v2/<name>/blobs/sha256:<digest>` consistently across the `serve` endpoints, with whatever
consistent-hash load balancing the edge offers on the request path. Vauban neither needs nor
detects it: without it, every replica caches what it serves.

### The edge in front of Vauban

TLS ends at the Gateway or the ingress, not in Vauban, so six things are the edge's to provide. With
[Envoy Gateway](https://gateway.envoyproxy.io), which the chart was tried behind:

| Prerequisite | Why | On Envoy Gateway |
| --- | --- | --- |
| TLS 1.3, offering the hybrid post-quantum key exchange X25519MLKEM768 | traffic recorded today stays unreadable once classical key exchange falls | the exchange is offered as installed; `tls.minVersion: "1.3"` in the `ClientTrafficPolicy` below refuses anything older |
| `Strict-Transport-Security` on every response | the web server behind it cannot know the install is served over TLS | not sent as installed: `headers.lateResponseHeaders` in the same policy |
| The responses' own security headers, passed through | the content security policy is the web image's, written for what it serves | nothing to set: do not add a `Content-Security-Policy` of your own |
| No limit on a request's whole duration, and one on silence longer than a pull may wait for its verdict | a large layer takes minutes to download, and a waiting pull sends nothing until it is answered | nothing to set: the chart's route states `gateway.requestTimeout`, `0s` for none, in place of Envoy's 15 seconds |
| HTTP/1.1 to `serve` | `serve` speaks HTTP/1.1 only, not cleartext HTTP/2 | nothing to set |
| A keep-alive to `serve` shorter than its stalled-connection limit | `serve` closes a connection idle past that limit, so an edge keeping it longer can reuse it just as it closes | an hour as installed, longer than `serve`'s 120 seconds: `connectionIdleTimeout` in the `BackendTrafficPolicy` below |

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: { name: vauban, namespace: vauban }
spec:
  # The Gateway: the release's name for the chart's own, else gateway.parentRef.name, with this policy
  # in that Gateway's namespace.
  targetRefs: [{ group: gateway.networking.k8s.io, kind: Gateway, name: vauban }]
  tls: { minVersion: "1.3" }
  headers:
    lateResponseHeaders:
      set: [{ name: Strict-Transport-Security, value: max-age=31536000 }]
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata: { name: vauban, namespace: vauban }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: vauban }]
  timeout: { http: { connectionIdleTimeout: 60s } }
```

Where a CDN or a proxy ends TLS in front of the Gateway, the first two are that one's to provide: check
them there too.

Another Gateway has settings of its own for these. One that refuses the route's timeout needs
`gateway.requestTimeout` empty, and its limit set in its own way.

**With an Ingress instead,** the same six hold. Do not start on ingress-nginx: its own
[README](https://github.com/kubernetes/ingress-nginx) announces best-effort maintenance until March 2026,
then "no updates to resolve any security vulnerabilities that may be discovered". An install still behind it needs OpenSSL 3.5 or later and
`ssl-ecdh-curve: X25519MLKEM768:X25519` in the controller's ConfigMap for the hybrid exchange, and
`nginx.ingress.kubernetes.io/proxy-body-size: "0"` on the Ingress for large layers; its other defaults
meet the table. It sends `Strict-Transport-Security` with `includeSubDomains`: add it to the policy above
when you move, to keep the header as it was.

An access proxy that asks for its own sign-in must let `/v2`, `/npm` and `/maven` through: Docker, npm,
Maven and the like sign in to Vauban itself, and cannot answer another sign-in page. The same goes for
`/api/verdict` and `/api/promotions` where a pipeline calls them with a token.

HAProxy built on OpenSSL 3.5 takes the same group list in `curves`; Envoy, Traefik and the
others offer the hybrid exchange from their own versions.

Each can be checked from outside the cluster, with OpenSSL 3.5 or later and curl:

```sh
# Completes only if the edge negotiates the hybrid exchange.
openssl s_client -connect vauban.example.com:443 -servername vauban.example.com \
  -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|alert'

# One Strict-Transport-Security, and the web image's two Content-Security-Policy headers.
curl -sI https://vauban.example.com/ | grep -iE '^(strict-transport-security|content-security-policy):'
```

### Running the images without the chart

Two images make an install: `vauban`, one binary whose command says what it runs, and `vauban-web`,
the web interface. Both listen on port 8080 and run as an unprivileged user. Each names its version and
its commit in its `org.opencontainers.image.version` and `org.opencontainers.image.revision` labels;
`vauban --version` answers both.

| Command | Runs | Listens |
| --- | --- | --- |
| `vauban migrate` | once, to its end, before every other command and at each upgrade | nowhere |
| `vauban serve` | always, one or more | `VAUBAN_LISTEN`: the API, the registry, `/health` and `/metrics` |
| `vauban work` | always, one or more | `VAUBAN_LISTEN`: `/metrics` only |
| `vauban maintain` | on a schedule, every hour in the chart, never two at a time | nowhere |
| `vauban maintain --apply-declaration` | once, each time the list of repositories changes | nowhere |
| `vauban-web`, with no command | always, one or more | port 8080: the web interface |

PostgreSQL is prepared as [Installing](#installing) shows, and the store's bucket exists. Every
command reads its settings from the environment, so one file can serve them all. Docker takes each
value as it is written, quotes included. If the registry asks you to sign in, run `docker login ghcr.io` first:

```sh
umask 077
cat > vauban.env <<EOF
DATABASE_URL=postgres://vauban_app:…@db.example.com:5432/vauban?sslmode=verify-full
VAUBAN_MIGRATION_DATABASE_URL=postgres://vauban_migration:…@db.example.com:5432/vauban?sslmode=verify-full
VAUBAN_AUDIT_DATABASE_URL=postgres://vauban_audit_writer:…@db.example.com:5432/vauban?sslmode=verify-full
VAUBAN_S3_ENDPOINT=https://s3.example.com
VAUBAN_S3_REGION=…
VAUBAN_S3_BUCKET=vauban
VAUBAN_S3_ACCESS_KEY_ID=…
VAUBAN_S3_SECRET_ACCESS_KEY=…
VAUBAN_PUBLIC_URL=https://vauban.example
VAUBAN_OCI_ENABLED=true
VAUBAN_TOKEN_SIGNING_KEYS=$(date +%Y-%m)=$(openssl rand -base64 32)
VAUBAN_TOTP_KEYS=$(date +%Y-%m)=$(openssl rand -base64 32)
VAUBAN_BOOTSTRAP_PRINCIPAL=operator
VAUBAN_BOOTSTRAP_PASSWORD=$(openssl rand -base64 24)
EOF
```

`VAUBAN_PUBLIC_URL` is the address people open, the edge's, not `serve`'s. Then, with the version
to install in place of `<version>`:

```sh
docker network create vauban
docker run --rm --network vauban --env-file vauban.env ghcr.io/mongecorp/vauban:<version> migrate
docker run -d --restart unless-stopped --name vauban-serve --network vauban --env-file vauban.env \
  ghcr.io/mongecorp/vauban:<version> serve
docker run -d --restart unless-stopped --name vauban-work --network vauban --env-file vauban.env \
  ghcr.io/mongecorp/vauban:<version> work
docker run -d --restart unless-stopped --name vauban-web --network vauban \
  ghcr.io/mongecorp/vauban-web:<version>
docker run --rm --network vauban --env-file vauban.env \
  --env VAUBAN_REPOSITORIES='released;read=operator;write=operator' \
  ghcr.io/mongecorp/vauban:<version> maintain --apply-declaration
```

An edge in front terminates TLS and sends `/api`, `/v2`, `/npm` and `/maven` to `serve`, and every
other path to `vauban-web`. `/metrics` answers without a sign-in, so neither it nor `/health` is
routed. On nginx, beside what [the edge](#the-edge-in-front-of-vauban) must provide:

```nginx
location ~ ^/(api|v2|npm|maven)(/|$) {
    proxy_pass http://vauban-serve:8080;
    proxy_set_header Host $http_host;
    client_max_body_size 0;
}
location / {
    proxy_pass http://vauban-web:8080;
}
```

nginx looks these names up once, when it starts: reload it (`nginx -s reload`) after an upgrade,
which starts the containers again at addresses that may change.

### Outbound connections

Vauban reaches nothing its settings do not name. Every destination, and what names it:

| Destination | Named by | Reached by |
| --- | --- | --- |
| PostgreSQL | `DATABASE_URL`, `VAUBAN_MIGRATION_DATABASE_URL`, `VAUBAN_AUDIT_DATABASE_URL` | `serve`, `work`, `maintain`, `migrate` |
| The S3 durable store | `VAUBAN_S3_ENDPOINT` | `serve`, `work`, `maintain`, `migrate` |
| Upstream registries | a remote repository's registry in `VAUBAN_REPOSITORIES` | `serve`, when a remote repository is read; `work`, to read a remote npm repository's packages again, and for the signature an image was refused without |
| The OpenID provider | `VAUBAN_OIDC_ISSUER` | `serve`, when someone signs in through it |
| A Pwned Passwords range endpoint | `VAUBAN_BREACHED_PASSWORDS_URL` | `serve`, when someone chooses a password |
| Where OSV serves its data | `VAUBAN_ADVISORY_SOURCE` | `maintain`, to download the feeds before importing them |
| An OpenTelemetry collector | `OTEL_EXPORTER_OTLP_ENDPOINT` | `serve`, `work`, `maintain`, `migrate`, exporting their spans |
| The nameservers in `/etc/resolv.conf` | any of the above given as a host name | every process |

`just airgap-test` runs `migrate`, `serve`, `work` and `maintain` with only the database and the
store named, records every `connect()` each one makes, and fails on any destination outside them.
On the way, `maintain` imports a feed from a mirror bundle, and a pushed image is found affected by
it and meets a verdict. Under a trusted root the suite makes for itself, given by
`VAUBAN_TRUSTED_ROOT`, `work` verifies the signature of an image signed by a signer it knows, and
the SLSA provenance that signer attests for it, and refuses a signature whose log the root does not
name. Under a policy requiring a signature and a provenance from a given builder and source, from
repositories trusting that signer, the signed image is compliant and is promoted, while the one a
stranger signed and an unsigned one are refused, and the unsigned one's promotion with them.

### Through a proxy

On a network that goes out through a proxy, or that signs TLS again with a company's own certificate
authority, the chart takes both:

```sh
kubectl -n vauban create configmap company-ca --from-file=ca.crt=company-ca.pem
```

```yaml
outbound:
  proxy:
    url: http://proxy.example.com:3128
    exceptions: [login.example.com, 10.0.0.0/8]
  certificateAuthorityConfigMap:
    name: company-ca
```

Create the ConfigMap before installing or upgrading: the migrate hook mounts it first. The proxy is
used for everything outside the cluster but the exceptions, each without a port: a host, a domain with
all below it, or a CIDR block, which matches only an address written as one in a setting. Never through it, whatever
the exceptions: names in the cluster, `localhost`, the store, the collector and PostgreSQL. The proxy's
address is kept in clear in the pods, so it holds no password.

A Service in the cluster is reached directly when it is written with its `.svc` name, such as
`http://nexus.tools.svc:8081`, or named in the exceptions: a short name such as `nexus.tools` goes
through the proxy.

The proxy itself must refuse loopback, private, link-local and unique-local destinations, and its
own address.

The authority is trusted beside the public ones, for every TLS connection Vauban opens: PostgreSQL's
with `sslmode=verify-full` and the store's too. Each command reads it when it starts, so restart `serve` and `work` after
a change of the ConfigMap:

```sh
kubectl -n vauban rollout restart deployment/vauban-serve deployment/vauban-work
```

Without the chart, every command but `vauban-web` reads the same from its environment. Name the
store's host in `NO_PROXY` when it is not outside:

```sh
HTTPS_PROXY=http://proxy.example.com:3128
HTTP_PROXY=http://proxy.example.com:3128
NO_PROXY=localhost,127.0.0.1,s3.example.com
SSL_CERT_FILE=/etc/vauban/ca.crt
SSL_CERT_DIR=/etc/ssl/certs
```

`SSL_CERT_FILE` is the authority's PEM file, mounted into the container. Set alone, it replaces the
public authorities; `SSL_CERT_DIR` keeps those of the image.

### Verifying what you install

Every image and chart that `main` or a version tag publishes is signed keyless by this
repository's `ci` workflow, its CycloneDX SBOM and SLSA provenance attached as OCI referrers. The chart comes
with a signed SBOM naming the images it installs, by digest.
Each verifies with egress blocked, as `just release-verify` checks after every publish. Use cosign 3.1.7
or later, which that check runs:

```sh
cosign verify --trusted-root tests/release/trusted_root.json \
  --certificate-identity-regexp '^https://github\.com/mongecorp/vauban/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9].*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/mongecorp/vauban@sha256:…
```

`cosign verify-attestation`, with the same flags and `--type cyclonedx` or
`--type slsaprovenance1`, checks the SBOM and the provenance. Offline, cosign still reads the
referrers from a registry: copy the artefact with them (`oras copy --include-referrers`) into the mirror.

`tests/release/trusted_root.json` is Sigstore's public-good trusted root, as published in
`sigstore/root-signing` (`targets/trusted_root.json`) on 2026-12-06, sha256 `6494e21e…6bc0b66`.
Sigstore rotates it; a rotation is a commit replacing the file.

**SLSA Build Level 1, as built.** Provenance exists for every artefact, generated and signed by
the `publish` or `release` job on a GitHub-hosted runner. Level 2 asks the build platform to
generate it from the build itself: the job builds the images and signs the provenance, but the
provenance is written by the job's own recipe, not by the platform.

### Installing without a way out to the internet

Carry in four things, from a machine that reaches the internet, then install by the
[chart's guide](./deploy/chart/vauban/README.md#installing) from what you carried. With
[oras](https://oras.land) 1.5 or later, [cosign](https://github.com/sigstore/cosign) 3.1.7 or later and curl:

**1. Gather,** signed in to the registry if it asks you to. The two images and the chart with their
signatures, SBOMs and provenances, the root those signatures are checked against, and the advisories:

```sh
VERSION=1.0.0-rc.1
for artefact in vauban:v$VERSION vauban-web:v$VERSION charts/vauban:$VERSION; do
  oras copy --include-referrers "ghcr.io/mongecorp/$artefact" --to-oci-layout "$artefact"
done
curl -fsSO "https://raw.githubusercontent.com/mongecorp/vauban/v$VERSION/tests/release/trusted_root.json"
for feed in Debian Alpine npm Maven; do
  curl -fsS --create-dirs -o "feeds/$feed/all.zip" \
    "https://osv-vulnerabilities.storage.googleapis.com/$feed/all.zip"
done
```

Carry all it made to the other side: `vauban/`, `vauban-web/`, `charts/`, `trusted_root.json` and `feeds/`. The
advisories aren't signed, so compare what `sha256sum feeds/*/all.zip` says on both sides.

**2. Fill your registry,** on the other side, signed in to it if it asks you to, and verify there what you
carried. If that registry is a Vauban, copy into a repository that doesn't enforce policy yet, read its
enforcement preview, then turn enforcement on:

```sh
VERSION=1.0.0-rc.1
REGISTRY=registry.example.com/mongecorp
for artefact in vauban:v$VERSION vauban-web:v$VERSION charts/vauban:$VERSION; do
  oras copy --include-referrers --from-oci-layout "$artefact" "$REGISTRY/$artefact"
  cosign verify --trusted-root trusted_root.json \
    --certificate-identity "https://github.com/mongecorp/vauban/.github/workflows/ci.yml@refs/tags/v$VERSION" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$REGISTRY/$artefact"
done
```

**3. Prepare the namespace** by steps 1 and 2 of the chart's guide. If your registry asks for a sign-in, keep one
there for the cluster; if not, leave `imagePullSecrets` out below:

```sh
kubectl -n vauban create secret docker-registry vauban-pull \
  --docker-server=registry.example.com --docker-username=… --docker-password=…
```

Then give the advisories a volume, larger if you name more feeds than these four. A pod of Vauban's own image
copies them. As `feeds.yaml`:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: vauban-feeds, namespace: vauban }
spec:
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 2Gi } }
---
apiVersion: v1
kind: Pod
metadata: { name: feeds, namespace: vauban }
spec:
  securityContext: { runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532 }
  imagePullSecrets: [{ name: vauban-pull }]
  containers:
    - name: feeds
      image: registry.example.com/mongecorp/vauban:v1.0.0-rc.1
      command: [sleep, infinity]
      volumeMounts: [{ name: feeds, mountPath: /feeds }]
  volumes: [{ name: feeds, persistentVolumeClaim: { claimName: vauban-feeds } }]
```

```sh
kubectl apply -f feeds.yaml
kubectl -n vauban wait --for=condition=Ready pod/feeds --timeout=5m
kubectl -n vauban cp feeds/. feeds:/feeds
kubectl -n vauban delete pod feeds
```

**4. Install** with the guide's example, changed in three places: `image.registry` names your registry, with
its sign-in, `mirrorClaim` takes the place of `source`, and no repository names a registry you can't reach:

```yaml
image:
  registry: registry.example.com/mongecorp
imagePullSecrets: [{ name: vauban-pull }]
maintain:
  advisories:
    feeds: [Debian, Alpine, npm, Maven]
    mirrorClaim: vauban-feeds
```

```sh
helm upgrade --install vauban oci://registry.example.com/mongecorp/charts/vauban --version $VERSION \
  --namespace vauban --values values.yaml
kubectl -n vauban create job first-advisories --from=cronjob/vauban-maintain
kubectl -n vauban wait --for=condition=complete job/first-advisories --timeout=30m &&
  kubectl -n vauban delete job first-advisories
```

Then push an image: its findings are listed seconds later, and its verdict with them.

**Keep it up to date.** Nothing renews by itself what you carried in:

| What | When | How |
| --- | --- | --- |
| The advisories | as often as you want verdicts to follow them | gather every feed again and carry them in, then copy them all as below |
| Vauban | at each release | steps 1, 2 and 4 with its version |
| The trusted root of the signatures on your own images | when Sigstore changes it | [Renewing the trusted root](#renewing-the-trusted-root) |

Copy the advisories while `maintain` is suspended, so that no run reads a file half copied. If a tool such as
Argo CD keeps the cluster to what Git says, pause its sync first, as
[for a backup](#backing-up-and-restoring): it would undo the `suspend`.

```sh
kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":true}}'
kubectl -n vauban get jobs   # wait for a maintain Job still running to end
kubectl apply -f feeds.yaml
kubectl -n vauban wait --for=condition=Ready pod/feeds --timeout=5m
kubectl -n vauban cp feeds/. feeds:/feeds
kubectl -n vauban delete pod feeds
kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":false}}'
```

Vauban counts the age of the advisories from the newest one in your bundle, and warns you past a day. You carry a
bundle in once a week? Set `maintain.advisories.staleAfterHours` to 192, eight days, and as much for
`maximum_age_hours` if your policy has that rule
([Advisory feeds](./deploy/chart/vauban/README.md#advisory-feeds)).

**What doesn't work there:** a remote repository over a registry you can't reach, which still serves what it
already holds; an identity provider outside; signing by identity through the public Sigstore, so sign with a key
that [your repositories trust](#naming-whom-a-repository-trusts); and the check of a new password against known
leaks, unless `serve.breachedPasswordsUrl` names a copy you host.

### Renewing the trusted root

Signatures attached to images are verified offline, against a trusted root built into each release.
When Sigstore starts a new log or authority, what it signs is refused as unknown until Vauban has a
root that names it. Give it one without waiting for a release: on a machine that reaches Sigstore,

```sh
cosign initialize
cp ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json .
```

then, where the cluster is, from a copy of that file if it has no network access:

```sh
kubectl -n vauban create configmap vauban-trusted-root --from-file=trusted_root.json \
  --dry-run=client -o yaml | kubectl apply -f -
helm upgrade … --set registry.trustedRootConfigMap.name=vauban-trusted-root
kubectl -n vauban rollout restart deployment/vauban-work   # after each later change of the file
```

This ConfigMap is what every signature is checked against: whoever may write it can sign as anyone. It
holds no secret, but give write access to it as sparingly as to a Secret.

The next `maintain` run checks again the signatures refused only because their log or authority was
unknown, and the images whose signatures it accepts are judged again. Every other signature stays as
it was judged, one accepted under an earlier root included. The file replaces the root built in, so
renew it, or stop naming it, when a release brings a newer one.

### Writing a policy

The policy is one TOML text, under **Policy as text** on the Policies screen, or through
`/api/policy`. Each rule is a `[[rules]]` table: an `id` of your choosing, the `rule` itself, and
`disabled_for`, the repositories that do not inherit it, if any. Name a repository as it is declared:
nothing reached under it inherits the rule either, so `hub` covers `hub/library/nginx`, while
`hub/library/nginx` covers that image alone. What a virtual repository serves is still judged where a
member enforces policy, unless the rule is disabled for that member too. A name no repository is
declared as changes nothing, and saving accepts it, since the repository may be declared later: the
preview and the Policies screen name each one to whoever may change the policy, but a mistake below
a remote's name can't be told from an image not pulled yet. Whoever saves a changed rule becomes its
author, then; an `author` or `modified_at` written in the text is ignored. Paste a rule below those
in the text and choose **Save…**: what the draft would refuse is shown before it is in force.

A finding of severity `high` or above refuses the artefact. The severities are `low`, `medium`,
`high` and `critical`, and an advisory that states none counts as `critical`:

```toml
[[rules]]
id = "no-high-advisories"
rule = { kind = "severity_threshold", minimum = "high" }
```

Every other kind of rule, each saying in its comment what it refuses:

```toml
# A finding scored 9 or above; one whose advisory states no CVSS score counts as 10 once scored.
[[rules]]
id = "no-high-scores"
rule = { kind = "score_threshold", minimum = 9.0 }

# A finding of severity medium or above whose advisory names a version that fixes it.
[[rules]]
id = "fixed-upstream"
rule = { kind = "fix_available", minimum = "medium" }

# A component whose licence cannot be met by the SPDX licences listed alone.
[[rules]]
id = "permissive-only"
rule = { kind = "licence_allow", licences = ["MIT", "Apache-2.0", "BSD-3-Clause"] }

# A component whose licence cannot be met without one of the SPDX licences listed.
[[rules]]
id = "no-agpl"
rule = { kind = "licence_deny", licences = ["AGPL-3.0-only", "AGPL-3.0-or-later"] }

# A component whose licence cannot be read.
[[rules]]
id = "known-licences"
rule = { kind = "undetermined_licence" }

# An image, a package or a jar whose composition is unknown, and, with refuses_partial, one read
# only in part.
[[rules]]
id = "complete-composition"
rule = { kind = "composition_quality", refuses_partial = true }

# An artefact Vauban reads no components of, a Helm chart or any other OCI artefact that is no image,
# unless a signed SBOM its repository trusts states them.
[[rules]]
id = "known-components"
rule = { kind = "components_known" }

# An artefact no signer or key its repository trusts has signed.
[[rules]]
id = "signed"
disabled_for = ["sandbox"]
rule = { kind = "signature_required" }

# An image with no trusted SLSA provenance naming this builder and this source; either may go.
[[rules]]
id = "built-by-ci"
[rules.rule]
kind = "provenance_required"
builder = "https://github.com/actions/runner/github-hosted"
source = "git+https://github.com/acme/app@refs/heads/main"

# An artefact older than 365 days.
[[rules]]
id = "fresh-artefacts"
rule = { kind = "artefact_staleness", maximum_age_days = 365 }

# Every artefact, while the advisories of the oldest feed are older than 48 hours.
[[rules]]
id = "fresh-advisories"
rule = { kind = "advisory_data_staleness", maximum_age_hours = 48 }
```

With `accepts_signed_supply = true`, whatever `refuses_partial` says, `composition_quality` lets an
SBOM stand in for a composition Vauban could not read: one its publisher pushed as a referrer of the
artefact and signed, by a signer or a key the artefact's repository trusts. Where it has several,
the artefact is judged on what the first such SBOM to be recorded claims. Its page says the
composition was supplied, names that SBOM's signer or key, and leads to the SBOM; beside each
repository's verdict it says whether that repository judged on it, and a denial names it too. A
component it claims that Vauban compares with no advisory counts as read only in part, which
`refuses_partial = true` refuses; an SBOM that claims none Vauban compares stands in for nothing.
The same setting covers what Vauban reads no components of, a Helm chart or any other OCI artefact
that is no image: where a signed SBOM stands in for it, the severity, score and fix rules judge it on
what that SBOM claims, before anybody pulls it. It is judged again once the SBOM is signed or deleted,
and once its repository trusts other signers.
For a Debian, Ubuntu or Alpine package, the purl's `upstream=` names the source package its
advisories are filed under. Where some packages of that kind in the SBOM name theirs, as syft names
those whose source differs, one that names none is its own source; where none of them does, one is
compared under its own name and counts as not compared, so such an SBOM counts for nothing. A
repository where a licence rule is in force judges no artefact on an SBOM, which names no licence.
Turn it on once every `serve` runs this release, which
`kubectl -n vauban rollout status deployment/vauban-serve` reports as rolled out; until then, an
older one answers by what it knows.

An install that never saved a policy has two rules in force: `composition_quality` as `known-composition`,
and `components_known` as `known-components`. `components_known` needs no setting to take an SBOM: one
pushed as a referrer of the artefact, and signed by a signer or a key its repository trusts, satisfies
it by naming at least one component beside the artefact itself. That is a trusted signer's word on what
is inside, compared with the advisories where Vauban can: beside the verdict, the artefact's page says
how many of its components were compared with none. Where a licence rule is in force no SBOM stands in,
so only disabling `components_known` for the repository, with `disabled_for`, lets the artefact pass.
A waiver is about an advisory, and lifts no such refusal.
[Pushing a chart with Helm](#pushing-a-chart-with-helm) gives the steps.

Through the API, a session is signed in at `/api/session`, with its second factor at
`/api/session/totp` when the first answer is 202. A request that changes anything names Vauban's
address as its `Origin`, and a save names the version it was read at by its `ETag`:

```sh
umask 077
VAUBAN=https://vauban.example.com

# Sign in; the password is asked for, and the session is kept in a file until the end.
printf 'Password: '; read -rs PASSWORD; export PASSWORD
jq -n '{name: "operator", password: env.PASSWORD}' \
  | curl --fail-with-body --cookie-jar session -H "Origin: $VAUBAN" --json @- "$VAUBAN/api/session"
unset PASSWORD
# Only when the sign-in answered 202, for the second factor:
printf 'Code: '; read -r CODE
curl --fail-with-body --cookie session --cookie-jar session -H "Origin: $VAUBAN" \
  --json "{\"code\": \"$CODE\"}" "$VAUBAN/api/session/totp"

curl --fail-with-body --cookie session -o policy.json -w '%header{etag}' "$VAUBAN/api/policy" > etag
jq -r .text policy.json > policy.toml
# Edit policy.toml, then:
curl --fail-with-body --cookie session -X PUT -H "Origin: $VAUBAN" -H 'Content-Type: text/plain' \
  -H "If-Match: $(cat etag)" \
  --data-binary @policy.toml "$VAUBAN/api/policy"
```

A 204 puts it in force; a 422 says on which line the text cannot be read.

### Naming whom a repository trusts

Each repository names whom it trusts to sign what it holds: signers, each with the issuer that
vouches for it, and up to 16 PEM public keys. A signer is either an `identity`, matched exactly with
the one its keyless certificate names, or a `workflow`, trusted when it runs for a version tag,
`v1.4.0` or `1.4.0`, and for no branch and no other tag; a pre-release tag, `v1.4.0-rc.1`, isn't one,
and its exact identity is declared. So a release workflow is declared once, not again for each
version: name it by its address, without the `@` and the ref that follow it.

Trusting a workflow trusts whoever can have it run for a version tag, so on GitHub:

- **Name a workflow that only your own repository runs.** The certificate names the workflow that ran,
  not the repository that called it: a reusable workflow that others may call signs for them too.
- **Protect the repository's version tags** with a tag ruleset, as the branch you release from. Whoever
  may push such a tag may sign as the workflow.

A repository that names nobody trusts nobody, so a rule requiring a signature or a provenance refuses
all it holds. The repository's page shows whom it trusts, but no screen declares it: whoever may set
the repository's policy does, through `/api/repository-trust/<repository>`, with a session signed in
as
[for the policy](#writing-a-policy). A declaration replaces the one before, whole:

```json
{
  "signers": [
    {
      "identity": "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main",
      "issuer": "https://token.actions.githubusercontent.com"
    },
    {
      "workflow": "https://github.com/acme/app/.github/workflows/release.yml",
      "issuer": "https://token.actions.githubusercontent.com"
    }
  ],
  "keys": [
    "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n"
  ]
}
```

Saved as `trust.json`, it is declared over the version read, here for `released`:

```sh
curl --fail-with-body --cookie session -o trusted.json -w '%header{etag}' \
  "$VAUBAN/api/repository-trust/released" > etag
curl --fail-with-body --cookie session -X PUT -H "Origin: $VAUBAN" \
  -H "If-Match: $(cat etag)" \
  --json @trust.json "$VAUBAN/api/repository-trust/released"
rm session etag trusted.json
```

Beside `signers` and `keys`, `algorithms` names the only signature algorithms the repository accepts:

```text
"algorithms": ["ecdsa-p384", "ed25519"]
```

- **It may only narrow** what Vauban verifies: `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519` and
  `rsa`. Left out, all five are accepted.
- **It holds for the key that signed and, for a keyless signature, for the transparency log that
  vouched for it.** Sigstore's public log signs with ECDSA P-256, as `cosign` does by default: a list
  without `ecdsa-p256` accepts no signature made through it.
- **An algorithm left out of a new declaration is withdrawn at once.** What the repository holds is
  judged again, and a rule requiring a signature or a provenance refuses what rests on that algorithm
  alone, naming it. Signing the artefact again with accepted algorithms clears it; a second trusted
  signature with one keeps it accepted all along.
- **A trusted key of an algorithm left out stays declared.** The declaration is taken, so an old key
  never holds a withdrawal back, and nothing signed with that key is accepted.
- **After an upgrade from a release that kept no algorithm,** a repository with such a list refuses a
  signature until `maintain` has read its algorithm: on its first run after the upgrade, or a day
  later for what an older `work` still kept meanwhile.

Vauban itself stops verifying an algorithm when Sigstore no longer issues or logs with it, when a
published, practical attack breaks what it gives a signature, or when national guidance deprecates it
for new signatures. That comes in a release whose notes name it, never silently in a patch. From that
upgrade a signature made with it no longer counts anywhere, in a repository whose own list still names
it too; a declared list is never changed otherwise.

A 204 puts it in force, and what the repository holds is judged again under it. The key of a
`cosign.pub` goes in a string with its line breaks written `\n`: `jq -Rs . cosign.pub` writes it
so. The answer to a read gives each key's algorithm and fingerprint.

### Signing for a repository that requires signatures

`cosign sign` reads the image's manifest before it pushes a signature, and a repository whose policy
requires a signature refuses that read to an image no signer it trusts has signed. So an image is
signed before it gets there, by a signer the repository's trust policy names, or with a key it declares:

- **A new image:** push it to a repository that does not require a signature, sign it there, then
  promote it. The promotion takes its signatures with it, and promoting again takes those added
  since.
- **Images already held, before the rule is turned on:** save the rule as a draft first. It shows
  what it would refuse. Sign each of those where it is, while nothing refuses it yet, then turn the
  rule on.
- **Images already held, once the rule is on:** sign each in the repository it was promoted from,
  then promote it again.
- **An image pushed straight to the repository after the rule is on:** push it again to a repository
  that does not require a signature, sign it there, and promote it. A refusal for a missing signature
  cannot be waived: a waiver names a finding, and this refusal has none.
- **A Helm chart, or another artefact Vauban reads no composition of:** the same way. `helm push` it
  to a repository that does not require a signature, `cosign sign` it there by its digest, then
  promote it: it is promoted where the target's rules refuse nothing, and `helm pull` takes it from
  there. Under the default policy, which wants a chart's components known, attach its SBOM and sign
  that too where it is pushed ([Pushing a chart with Helm](#pushing-a-chart-with-helm)): the SBOM
  goes with the chart into the target, as the chart's own signature does. Helm reads a chart back
  as it pushes it, so a chart a rule refuses can't be pushed straight into a repository that enforces
  that rule.
- **A multi-platform image:** sign its index, as `cosign sign` does by default. In a repository
  holding the index, a signature on it by a signer the repository trusts counts for each image the
  index lists, and the verdict names the index. Promoting the index counts its signature the same
  way for the images it brings, before any of them is served there. An image held or promoted
  without that index counts only its own signatures: `cosign sign --recursive` signs each image as
  well.

### S3 compatibility

The durable store is any S3-compatible endpoint, as far as the store's suite has shown
it. Garage runs under `just test` on every commit; the others under `just s3-compat`.

| Implementation | Version | Last run | Result |
| --- | --- | --- | --- |
| Garage | 2.6.0 | every commit | passes |
| RustFS | 1.0.7 | 2026-12-06 | passes, no gap |
| Ceph RGW | 19.2.7, on its dbstore backend | 2026-12-06 | passes, no gap. The S3 front end only: RGW on RADOS, as a Ceph cluster runs it, is not covered |

No cloud provider's S3 is tested, by decision: the three above carry the claim. An operator can
point the same suite at their own endpoint with `just s3-compat external`.
MinIO no longer publishes images; RustFS stands in for it.

## Configuration

Every setting is a flag and an environment variable of the same name; `vauban <command> --help`
lists them. The ones an operator sets:

| Variable | Read by | What it is |
| --- | --- | --- |
| `DATABASE_URL` | `serve` · `work` · `maintain` | PostgreSQL as `vauban_app`. Set, `serve` answers the web session at `/api/session` |
| `VAUBAN_BOOTSTRAP_PRINCIPAL` · `VAUBAN_BOOTSTRAP_PASSWORD` | `serve` | The operator's principal, created at startup with the password unless it exists, and never overwritten: changing the password here later changes nothing. It may name a person who signs in through the identity provider, once they have signed in; the password is then left out. A service account is refused, and `serve` stops. No principal ships otherwise |
| `VAUBAN_SESSION_IDLE_SECONDS` · `VAUBAN_SESSION_ABSOLUTE_SECONDS` | `serve` · `maintain` | How long a web session lives unused, eight hours by default, and at most, seven days by default; `maintain` purges the ones past either |
| `VAUBAN_STALLED_CONNECTION_SECONDS` | `serve` | How long a connection may go without progress, receiving a request, an upload or a download, or between requests, before `serve` closes it, and the most a request's head may take to arrive, at least 1 and 120 by default, longer than ingress-nginx keeps an idle connection to it; a transfer is closed only once nothing has moved for that long, however slow it is. A pod stopping mid-transfer finishes it within `terminationGracePeriodSeconds` only. `serve.stalledConnectionSeconds` in the chart |
| `VAUBAN_TRUSTED_PROXIES` | `serve` | The proxies in front of `serve` whose `X-Forwarded-For` names the client sign-in is throttled by, as addresses or CIDR blocks. Unset, every client behind a gateway counts as one, and fifty failed sign-ins from any of them make all of them wait |
| `VAUBAN_BREACHED_PASSWORDS_URL` | `serve` | A Pwned Passwords range endpoint, such as `https://api.pwnedpasswords.com`. Set, a password a person chooses is also refused when the corpus holds it: only the first five characters of its SHA-1 are sent, padding is asked for, and a corpus down or slower than 2 s decides nothing. Unset, nothing leaves the install |
| `VAUBAN_TOTP_KEYS` | `serve` · `maintain` | The keys TOTP secrets are encrypted under with AES-256-GCM, `id=base64` pairs of 32 bytes comma-separated: the first encrypts, every one decrypts, so a key is rotated by listing a new one first; `maintain` then reseals every secret under it, after which the old key can be dropped. Unset, no one-time code can be enrolled. From a Secret, never in values |
| `VAUBAN_PUBLIC_URL` | `serve` | The URL people reach Vauban at, such as `https://vauban.example`: its host is the passkeys' relying party, and its origin the only one a passkey may answer from. The chart sets it from `ingress.host`. Unset, no passkey can be enrolled |
| `VAUBAN_MIGRATION_DATABASE_URL` | `migrate` · `maintain` | PostgreSQL as `vauban_migration`, the only role holding DDL; `maintain` uses it for the audit record's partitions |
| `VAUBAN_DATABASE_STORAGE_BYTES` | `migrate` · `maintain` | The bytes the PostgreSQL volume holds, as its operator declares them; `migrate.databaseStorageBytes` in the chart. Set, the preflight refuses to migrate, and `maintain` to rebuild the findings, when the database leaves no room for what a full rebuild writes beside it: a second `finding` table, the sort that counts it and the write-ahead log ([how much](#how-much-disk-postgresql-needs)). `maintain` fails that step alone and tries again on its next run; zero or not a number is refused at startup. Unset, no room is checked, since free disk cannot be read over SQL: `maintain` logs what a rebuild may need and starts it |
| `VAUBAN_MIGRATION_PATIENCE_SECONDS` | `migrate` | How long `migrate` waits in all for transactions open on the tables it alters, a database backup for instance, 40 by default: it tries for 2 s at a time and leaves reads 5 s in between, then fails naming the migration. An index built beside pushes waits to the end instead |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `serve` · `work` · `maintain` · `migrate` | The OpenTelemetry collector spans are exported to over OTLP/HTTP, e.g. `https://otel-collector:4318`. Unset, none is exported |
| `OTEL_EXPORTER_OTLP_HEADERS` · `OTEL_SERVICE_NAME` | `serve` · `work` · `maintain` · `migrate` | The collector's credentials as `key=value` pairs, from a Secret; and the name spans are exported under, `vauban-<command>` by default |
| `RUST_LOG` | every command but `dump-openapi` | The level of the events told on stdout, `info` by default |
| `VAUBAN_AUDIT_DATABASE_URL` | `serve` · `work` · `maintain` | PostgreSQL as `vauban_audit_writer`, which may only insert and read the audit record. Unset, `serve` offers no invitations, no reset links and no registry |
| `VAUBAN_AUDIT_RETENTION_MONTHS` | `maintain` | Months of audit record kept before their partitions are dropped, and the refusals readers met with them; `maintain.auditRetentionMonths` in the chart. Unset keeps everything: no period is decided yet |
| `VAUBAN_S3_ENDPOINT` · `_REGION` · `_BUCKET` · `_ACCESS_KEY_ID` · `_SECRET_ACCESS_KEY` | `serve` · `work` · `maintain` · `migrate` | The durable store |
| `VAUBAN_LISTEN` | `serve` · `work` | The address to serve on, `0.0.0.0:8080` by default; `work` serves only its metrics there |
| `VAUBAN_OCI_ENABLED` | `serve` | Turns the registry on — `/v2` for images, `/npm` and `/maven` — off by default. Every request is decided as the principal its bearer token names; requires `DATABASE_URL` and `VAUBAN_TOKEN_SIGNING_KEYS` |
| `VAUBAN_TOKEN_SIGNING_KEYS` | `serve` | The keys `/v2/token` signs bearer tokens with, `id=base64` pairs comma-separated, 32 bytes each at least: the first signs, every one verifies, so a key is rotated by listing a new one first and dropping the old once five minutes have passed. From a Secret, never in values |
| `VAUBAN_REPOSITORIES` | `serve` · `maintain --apply-declaration` | The repositories to declare, comma-separated — see below |
| `VAUBAN_ACCESS_FILE` | `serve` · `maintain --apply-declaration` | A JSON file of who may do what on the repositories declared and on the install, applied with them — see below. `registry.access` in the chart |
| `VAUBAN_PULL_SECRETS` | `serve` · `maintain --apply-declaration` | Where the Secrets service accounts take their tokens from are mounted: a folder for each, named as the Secret and holding its `.dockerconfigjson`. Required once the access file names one. The chart sets it on the declare Job alone |
| `VAUBAN_UPSTREAM_CREDENTIALS` | `serve` · `work` | A Docker `config.json` whose credentials remote repositories sign in to their upstreams with; the chart mounts it from the Secret `registry.upstreamCredentialsSecret` names. Unset, every upstream is pulled from anonymously. An upstream that takes no connection for 10 seconds, or sends nothing for 30, or less than 1 KiB over 30 seconds of waiting for a layer, is given up on; a download that goes on faster has no limit |
| `VAUBAN_UPSTREAM_DOWNLOADS` | `serve` | How many layers each `serve` downloads at once from one upstream registry, 8 by default, shared by every pull and promotion. Several upstreams share these too, but for one place kept for each, so a slow one never holds up another: each upstream beyond the first can add one, up to four in all. Each download takes about 20 MiB of memory on S3, so raise the memory limit with it. `registry.upstreamDownloads` in the chart |
| `VAUBAN_TRUSTED_ROOT` | `work` · `maintain` | The Sigstore `trusted_root.json` signatures are checked against, in place of the one built in; neither command starts on one it cannot use. Unset, the one built in. `registry.trustedRootConfigMap` in the chart — see [Renewing the trusted root](#renewing-the-trusted-root) |
| `VAUBAN_NPM_UPSTREAM_CREDENTIALS` | `serve` · `work` | An `.npmrc` whose `//host/:_authToken=` tokens remote npm repositories send their upstreams, each only to its host and only over HTTPS; the chart mounts it from the Secret `registry.npmUpstreamCredentialsSecret` names. Unset, every npm upstream is read anonymously |
| `VAUBAN_NPM_PACKUMENT_REFRESH_SECONDS` | `serve` · `work` | How long a remote npm repository answers from a package's kept upstream document before `work` reads it again, 600 by default; `serve` answers at once from the kept one meanwhile. `registry.npmPackumentRefreshSeconds` in the chart |
| `VAUBAN_OCI_TAG_REFRESH_SECONDS` | `serve` · `work` | How long a remote OCI repository trusts where a tag points before `work` asks its upstream again, 600 by default; `serve` answers at once from what it holds meanwhile, and `0` never asks. `registry.ociTagRefreshSeconds` in the chart |
| `VAUBAN_CACHE_MEMORY_SIZE` · `VAUBAN_CACHE_DISK_SIZE` · `VAUBAN_CACHE_DIRECTORY` | `serve` | The read cache's two tiers, in bytes, claimed at startup; zero runs without the tier |
| `VAUBAN_PULL_EVALUATION_TIMEOUT_SECONDS` | `serve` | How long a pull from a repository that enforces policy is held while its artefact is still being evaluated, 20 by default, before it is answered 503 with `Retry-After`. Keep it under what every client and proxy in front of `serve` waits for an answer: Docker and containerd give up after 30 seconds, and a proxy that gives up sooner needs its own timeout raised. `registry.pullEvaluationTimeoutSeconds` in the chart |
| `VAUBAN_PULLS_WAITING_AT_ONCE` | `serve` | How many pulls each `serve` holds so at once, 64 by default; one more is answered that 503 at once. `vauban_pulls_waiting` counts those held. `registry.pullsWaitingAtOnce` in the chart |
| `VAUBAN_GC_GRACE_SECONDS` | `maintain` | How long a blob stays unreferenced before collection may take it, and an untagged manifest nothing lists stays out of retention's count, a day by default; `maintain.gcGraceSeconds` in the chart |
| `VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER` · `_PER_IMAGE` · `_ENTRIES` · `_PATH_DEPTH` · `_PACKAGE_DATABASE_BYTES` · `_DURATION_SECONDS` | `work` | The hard limits on reading an image's layers: 8 GiB inflated per layer and 16 GiB per image, a million entries, paths 64 deep, 512 MiB for a package database, 120 s per image by default. Crossing any of them ends the image's traversal. A Java archive, deployed to a Maven repository or found in a layer, and a jar inside it, are read whole up to the package database size or 128 MiB, whichever is smaller. Everything one archive inflates is bounded by four times that, past which nothing of the archive is recorded. A larger jar in a layer leaves the image's composition partial, naming the outermost archive that holds it; a larger deployed jar is recorded unknown, so the default policy's `known-composition` rule refuses it. Not set by the chart |
| `VAUBAN_ADVISORY_FEEDS` | `maintain` | The advisory feeds to sync, as OSV names its ecosystems (`Debian,Alpine,npm,Maven`), comma-separated; unset or empty, none is, and every feed is taken off the list. A feed a run does not name is taken off the list, so a `maintain` run by hand needs the same list as the scheduled one. The packages of an ecosystem left out count as not compared, and what is known from a feed taken off the list still counts in verdicts |
| `VAUBAN_ADVISORY_MIRROR` | `maintain` | A bundle laid out as OSV publishes its data, `<ecosystem>/all.zip`, that each run imports; required with `VAUBAN_ADVISORY_FEEDS` |
| `VAUBAN_ADVISORY_SOURCE` | `maintain` | Where OSV serves its data, `https://osv-vulnerabilities.storage.googleapis.com`: each run first downloads the feeds into `VAUBAN_ADVISORY_MIRROR`. **The one egress feeds need**, and only when set; unset, the install syncs from the bundle alone |
| `VAUBAN_ADVISORY_STALE_AFTER_HOURS` | `serve` | How old, in hours, the advisories of the oldest feed may be before the Overview says so: 24 by default. The chart sets it from `maintain.advisories.staleAfterHours`, which `VaubanAdvisoryFeedStale` also waits for |

The list is applied when `serve` starts, or by `vauban maintain --apply-declaration`, which applies
it and exits: the chart runs that once per install or upgrade and passes `serve` no list. During
an upgrade that brings a new ecosystem, the previous version leaves out a repository of it and
refuses that repository alone; it is served once every pod runs the version that knows it, so
declare one only then. A repository is declared as its name, then what it is, then its rules:

| Declaration | Repository |
| --- | --- |
| `team/app` | local: hosts what is pushed to it, under exactly this name |
| `dockerhub=registry-1.docker.io` | remote: pulls through the whole registry, `dockerhub/library/alpine` from `library/alpine` |
| `nginx=registry-1.docker.io/library/nginx` | remote: pulls through one image, or everything below a path |
| `central=repo.maven.apache.org/maven2;ecosystem=maven` | remote Maven: pulls each file through from Maven Central on its first download |
| `packages;ecosystem=npm` | local npm: hosts the packages published to it |
| `npmjs=registry.npmjs.org;ecosystem=npm` | remote npm: pulls each package through from the npm registry when it is first asked for |
| `docker=[team+dockerhub]` | virtual: `docker/<path>` resolves through `team/<path>` then `dockerhub/<path>` — local members always before remote ones, whatever the declared order |

A virtual npm repository answers for a package from its local members alone once any of them
holds it, whoever asks: a caller who may read none of the members holding it finds no such package.

A virtual Maven repository answers for an artifact the same way, from its local members alone once
any of them holds it. The members are asked in order, and one that can't answer isn't passed over: a
file comes from the first member that holds it or pulls it through, and when a remote member's
upstream fails for a file it never pulled, the download answers 502, or 503 where it limits
requests, rather than reaching a later member. Its `maven-metadata.xml` lists the versions of every
member that answers, each once, and a group's plugin prefixes as the first member to list each maps
it; a member whose upstream is down lists what it kept or holds, and never hides the others'. A file
pulled through a virtual repository is held in the remote member it came through, so that member's
own trust, policy and retention apply to it there.

A remote npm or Maven repository whose upstream limits requests answers a read it cannot serve from
what it holds 503, with the upstream's `Retry-After` where it gave one, saying that the upstream
limits requests. mvn 3.9, Gradle, npm, pnpm and Yarn 4 then wait and ask again; Yarn 1 stops at a
tarball and Maven 4's default transport at once, and running the build again picks up where it
stopped.

Each may end in `;`-separated rules: `anonymous-read` (anyone may pull, without a credential;
off unless declared), `immutable` (a tag never moves once set), `enforce` and `enforce=off`
(whether pulls are refused by policy, applied with the list and audited; declared, the screen
offers no switch for it, and left out, it stays as it is and the screen decides), `keep-days=N` and
`keep-last=N` (`vauban maintain` deletes the images neither rule keeps), and `quota=SIZE` (bytes,
or `KiB`, `MiB`, `GiB`, `TiB`; a write past it is refused). For example,
`releases;immutable,dev;keep-last=20;quota=50GiB`.

Retention counts images, not manifests. An image is a manifest no other one in the repository lists
and that is attached to none: an index, or an image pushed on its own. What it lists, its platforms
and the indexes it holds, and what is attached to it, its signatures, attestations and SBOMs, by
reference or under a tag such as `sha256-….sig`, are kept while it is and deleted with it. So
`keep-last=20` keeps the twenty images pushed last, each whole: one built with Docker's defaults,
signed and given an SBOM, is five manifests or so, all kept. An attachment whose image is not held,
as one pushed before it, counts as no image, and only `keep-days` deletes it. Nor does a manifest
nothing tags or lists yet, as a platform pushed before its index, while it is younger than
`VAUBAN_GC_GRACE_SECONDS`: it is kept as part of a push still under way. Once older, it counts as
an image, but an untagged image never takes a tagged one's place: tagged images are counted first,
and untagged ones, an index `latest` was moved from, an image a remote's tag left or a push that
never finished, keep the places left. An image's age is counted from when it was first pushed, however often it is tagged since. A
manifest an index pushed while `maintain` runs lists, or a tag moved onto then, is kept, with
what is attached to it.

A remote of a whole registry, or of everything below a path, holds each image in a repository of its
own below it, and its `keep-days` and `keep-last` apply to each: `dockerhub=registry-1.docker.io;keep-last=20`
keeps the twenty images fetched last of `dockerhub/library/alpine`, and twenty of `dockerhub/library/nginx`.
Its `quota` counts everything held below it together: once it is reached, an image not held yet is
refused, and what is held is still served. An image `maintain` deletes from a remote is fetched again
when it is next asked for, as long as its upstream still has it.

A path below such a remote may have a line of its own, as
`dockerhub/library/alpine=registry-1.docker.io/library/alpine;keep-last=5`. Everything about it is
then its own, whether or not an image was held there first: who may do what in it is what its line,
or its entry in the access declared apart, says, and whether policy is enforced, its retention and
its quota are what its line says. What they leave out isn't taken from the remote, with two
exceptions, both when the line is added, or at the upgrade for a path an image was held in:

- A line silent on `enforce` takes what the remote's line says of it in the same list, or else what
  the remote has. It never turns enforcement off for a path an image was held in.
- The path trusts [whom the remote trusts](#naming-whom-a-repository-trusts), which the list can't
  say. One no image was held in does so only when it names the upstream the remote's line gives it,
  and trusts nobody otherwise.

A path no image was held in takes neither when the nearest repository above it is a local or a
virtual one, or a remote the list leaves out. Both are the path's own from then on: the remote's may
change later without it. Each time the list is applied, the log names every path that doesn't
enforce policy below a remote that does, unless its line says `enforce=off`.

The path counts in no quota but its own, and is covered by the waivers granted under it, not by the
remote's. Retiring the remote leaves it in service. Taking its own line away retires it, as any other
repository, and doesn't put it back below the remote: add the line again to return it to service.

Where a repository enforces policy, it is enforced on an image's manifest, however it is fetched.
Its layers may be shared with other images, so they're served to anyone who may read a repository
holding them: through a virtual repository, a member they may read.

Where a rule requires a signature or provenance, an image is first judged once the signatures and
attestations held with it have been read, and a pull waits for that as for the rest of its evaluation. One
attached to an image already judged has it judged again, and the image keeps its verdict until then.

A remote repository fetches with an image what its upstream has attached to it, as referrers or under
the tags cosign 2 uses, and holds it before the image: 64 referrers at most, the signatures first. The
first pull of an image waits for that, ten seconds at most. What it cannot have by then is left out, and
the image is held all the same. A rule requiring a signature or provenance then refuses the image saying
that its upstream could not be asked, not that it is unsigned.

A remote repository's tag follows its upstream. A pull by tag more than `VAUBAN_OCI_TAG_REFRESH_SECONDS`
(600 by default) after the remote last asked is answered at once from the image held, and `work` asks
the upstream where the tag points now. Where it moved, `work` fetches the new image, and the tag moves
onto it once it is judged, whatever the verdict: a pull then meets that verdict. While the image is
still downloading or waiting for its verdict, and where Vauban gave up evaluating it, the tag stays,
and the next interval looks again. A chart, a signature or anything else Vauban reads nothing inside is
judged too: `work` asks for its verdict, and the tag moves at a later refresh. For an index, `work`
fetches and waits for the images it lists for each platform the remote held under the index before, and,
where the remote held one listed without a platform, for every one listed so; where none was held, the
tag moves at once. So a pull answers the image before for an interval or more after its upstream moved
the tag. A tag its upstream no longer has stays where it is. An upstream that fails, or limits requests,
is asked again an interval later, or when its `Retry-After` says if that is later; the tag stays
meanwhile. Through a virtual repository, a tag follows the upstream of the member holding it.

The image a tag left stays held and pullable by its digest. Retention counts it as an untagged image,
from when the remote first fetched it: it is out of the count while younger than
`VAUBAN_GC_GRACE_SECONDS`, a day by default, then kept in the places tagged images leave.

To pin an image, pull it by its digest, `alpine@sha256:…`, which never moves. Declared `immutable`, a
remote never asks its upstream, and its tags stay where they were first fetched. `0` in
`VAUBAN_OCI_TAG_REFRESH_SECONDS` stops every remote's tags following their upstream.

An image signed upstream after it was fetched is served without anyone acting. A pull or a promotion
refused for want of a signature or a provenance has `work` ask the upstream again, at most once every
ten minutes for an image; what it finds is read, and the image is judged again. So the image is served
at the latest ten minutes after its signature is upstream, plus the time to the next pull: Kubernetes
waits up to five minutes between two. An upstream that is down changes nothing of what is held.

A refusal concerns what is pulled from then on. A machine that already holds the image keeps it and
can still run it, and an older Docker may answer "Image is up to date" for it rather than show the
refusal.

A policy may refuse a finding by its score (`score_threshold`), at or above its `minimum`. A
finding's score is the CVSS base score its advisory states, as the feed publishes it. When an
advisory states several CVSS versions, v2, v3 or v4, the highest base score counts. A finding whose
advisory states none, or none that can be read, counts as 10.0 once the advisory is scored, so every
score rule refuses it, as a finding without a severity counts as critical under
`severity_threshold`. A refusal names the advisory and its score, and an artefact is judged again
when the score of one of its findings changes.

A score rule acts on an advisory only once it is scored. One imported from now on is scored as it is
kept. One kept by a release that did not score it counts against no score rule, as before, until the
first `maintain` run after the upgrade, on `maintain.schedule`, scores it from the record kept. That
run then rebuilds the findings so they carry their scores, which needs the room
[above](#how-much-disk-postgresql-needs), and every artefact is judged again: from then on a score
rule refuses where it refused nothing before.

An advisory affects a component when the component's version falls in the advisory's range, as the
ecosystem orders versions. A version its ecosystem's rules do not define cannot be ordered: one that
is not SemVer 2.0.0 for npm, does not follow Debian Policy for Debian, fails apk's own validation for
Alpine, holds a character RPM packaging refuses for Red Hat, or holds an expression or a character
Maven's model validator refuses. Neither can a version longer than 256 characters. An npm advisory
bound that states only its major, or its major and minor, is read with the rest at zero: `1.2` as
`1.2.0`. A component whose version cannot be ordered is found by every advisory on its package, and
a range one of whose bounds cannot be ordered spares only what its other bound orders out. Such a
finding names the fix the advisory names and says its version was not compared
(`isVersionCompared` is `false`); policy judges it as any other finding. A component is found once
per advisory: where several of its ranges hold the version, the finding is read from one that
compares it, then from the one with the latest fix. The first `maintain` run after the upgrade
rebuilds the findings, which needs the room [above](#how-much-disk-postgresql-needs), so that a
component no comparison spared before is found.

A policy may limit how old an artefact is (`artefact_staleness`) and how old the advisory data is
(`advisory_data_staleness`). A verdict is kept until such a limit could change it, then the next pull
is judged again. An artefact refused for its age stays refused, unless it is deleted and pushed again:
its age then starts anew. One refused for old advisory data is judged again by the first pull five
minutes later, so pulls resume at most five minutes after the feeds do.

An artefact's age is counted from:

| | In a local repository | In a remote one |
| --- | --- | --- |
| An image | its push | the first time that repository fetched it, since its upstream gives no date |
| An npm version | its publication | its publication upstream |
| A Maven release | its deployment | the time that repository fetched it |

A remote repository that fetches again an image removed from it still counts from the first fetch, unless
the image was removed more than a year before. A promotion is judged by the age in the repository promoted
from. A refusal for age says the date it counts from.

Each run of `vauban maintain`, hourly by default, has verdicts that ended judged again without waiting
for a pull, once `work` is through with those of the run before; until then the artefact shows none. Refusals for old advisory data are left alone while the
data is still too old, then judged again by the first run after the feeds are back.

Verdicts kept by a release that did not record when they end are ended by the first `maintain` run after
an upgrade, if the policy has one of these limits, and judged again. To not wait for it, run
`vauban maintain` once after the upgrade.

Until `work` is through with them, a pull of an artefact not judged again yet judges it there and then,
in about 40 ms. Each `serve` does so for 8 pulls at once; one more is answered 503 with `Retry-After`.
One `work` judges about 20,000 artefacts in 75 s, and more replicas share the rest.

Re-evaluation is measured up to 50,000 artefacts, at 300 findings each, on 4 cores with PostgreSQL 17's
default settings. There, `maintain` takes in 200 changed advisories and judges the released artefacts
they touch in 65 s, and rebuilds all the findings in 80 s. At 500,000 artefacts nothing is measured yet.

Each change to what a verdict is judged on leaves the one before superseded. `maintain` removes it a
day later, so the release before an upgrade can still judge by it. An artefact's latest verdict stays
for as long as nothing supersedes it, as does the last one from before its latest advisory set, which
tells whether it has become non-compliant. A recorded refusal is never removed.

<a id="provenance-rule"></a>A policy may require a SLSA provenance (`provenance_required`), naming the
`builder` an image was built by and the `source` it was built from; each is matched exactly, and with
neither, any provenance that counts will do. What the rule rests on is the signer: a provenance counts
only when its Sigstore bundle verifies against the trusted root, offline, and its signer is one the
trust policy of the repository holding the image names. The signer states the builder and the source,
so that trust policy decides whose word counts. A signature or a provenance is about an image's
digest: attached in one repository, it counts in every repository holding that image whose trust
policy names its signer. A provenance signed with a key never counts, whatever keys the trust policy
declares: they vouch for an image's signature, not its provenance. One with no transparency log
entry is refused as not proved to be in the transparency log. A refusal names the attestation that
came closest and why it did not count: none attached, its signature not holding, its signer not
trusted, or another builder or source than required. Vauban reads provenance for images only, so the
rule refuses every npm and Maven package, saying so: a policy an npm or Maven repository inherits
should not carry it.

In a repository holding an index, a provenance attached to the index that names the required builder
and source counts for every image the index lists, whoever built that image. It counts where none of
the image's own does, and the verdict then names the index. Promoting the index counts its provenance
the same way for the images it brings; an image held or promoted without it counts only its own.

A provenance kept by a release that did not check its signature counts as unverified until it is read
again: the `maintain` runs after the upgrade read again what is attached to images, and check it. To
not wait for them, push the attestation again.

An upstream is declared as a host and a path, without credentials: those go only in the file
`VAUBAN_UPSTREAM_CREDENTIALS` or `VAUBAN_NPM_UPSTREAM_CREDENTIALS` names. A declaration that states
a name or a password in an upstream is refused, and none of it is applied.

The first pull of a multi-arch image through a remote repository keeps its index and answers at once; the
manifest and layers of a platform are downloaded when that platform is asked for. One nobody asked for
before, when the upstream cannot be reached, answers 502 and says it is not held yet: to have every
platform at hand, pull each once.

In a Maven repository, `enforce` judges every file of a release by the release's main archive: its
jar, war, ear or aar without a classifier, read with the jars it holds. A release that holds more
than one is judged by the one its pom's packaging names, and refused when its pom names none of
them. A release with no main archive that holds anything besides its pom, its Gradle module
metadata (`<artifact>-<version>.module`) and their signatures (a zip, a classified jar on its own)
is refused, every file of it; a release of a pom alone, or of a pom and its module metadata such as
a Gradle platform, holds nothing to judge and is served.

A CycloneDX SBOM deployed beside a release's main archive as `<artifact>-<version>-cyclonedx.json`
is recorded as supplied for that archive by whoever deployed it, and compared with what Vauban read
of the archive; it never adds to it. A `-cyclonedx.xml` or an SPDX document beside a release is
held and served, not recorded as supplied, and neither is an SBOM beside a release of several main
archives.

A remote Maven repository pulls a file through on its first download, or its first HEAD or
checksum request, and holds it from then on. The file is read as it streams, never whole in memory,
and held only once it matches the strongest checksum its upstream offers beside it (`.sha512`,
`.sha256`, `.sha1`, then `.md5`); an upstream that offers none, or whose checksum does not match,
answers 502 and nothing is held. A checksum its upstream fails to answer is passed over for the
next; a file none is answered for, after a failure, answers 502. A redirect within the upstream is followed with its sign-in; one to
another origin, as a repository that serves its downloads from object storage sends, is followed
without it, to a public address only, and any other is refused, the upstream and the place it
redirected to logged. Its `maven-metadata.xml` lists the versions its upstream lists, read at most
once every 10 minutes, and the versions it holds; while its upstream is down, or slower than 3
seconds, it answers with the versions it read last, however old, or with those it holds when it never
read them, and 502 only when it holds none. An artifact its upstream does not have is forgotten
after a while. A file it holds is served whether its upstream answers or not.
A group's `maven-metadata.xml`, as `org/apache/maven/plugins/maven-metadata.xml`, lists the plugin
prefixes its upstream maps, kept and read again the same way, so `mvn dependency:tree` resolves its
plugin through the remote.

A refused release stays listed in `maven-metadata.xml`, so `LATEST`, `RELEASE` or a version range can
pick it, and the build then stops at its download. Maven and Gradle print the status, not the reason:
the reason is on the artefact's page and in the body of a plain GET of the file, which names the rule
and, where the install states its public address, the address of the denial's page, as
`curl --user jordan https://vauban.example/maven/maven/com/acme/app/1.0/app-1.0.jar` shows, the token
given as the password.
Pin another version, or ask for a waiver.

Declaring another upstream for a remote, or other members for a virtual repository, applies it with the
list, audited. A
repository kept as one kind and declared as another (local, remote, virtual) fails the apply with
an error naming it, since changing kind would touch what it holds.

A repository left out of the list is retired when the list is applied, never deleted: it keeps what it
holds and still serves pulls, but refuses pushes, deletions and promotions, and retention leaves it
alone. A remote one, and whatever is below it with no line of its own, asks its upstream nothing more:
what it doesn't hold is not found. An image it holds is held with all its layers, but of a
multi-platform one only the platforms somebody pulled: before retiring a remote, pull those you will
need. Declaring it again returns it to service, and it fetches as before. Both are audited.

Only a repository declared `immutable` can be promoted into.
Promoting a multi-arch image judges every image its index lists, for the target: one refused refuses
the whole. Out of a remote repository, the images it does not hold yet are fetched first. An
attestation of a listed image, as buildkit adds, is copied without being judged once it is read as
one. One larger than 256 MiB, or more than 1 GiB of them in one image, refuses the promotion.

What is attached to a promoted image comes with it, for an index and for each image it lists: what
refers to it, and what cosign 2 stores under its tags (`sha256-<digest>.sig`, `.att` and `.sbom`), with
no byte copied. Where the target's tag of that kind already points elsewhere, it stays where it is
when the target is immutable, or when what it points at carries something the source's does not.
Signatures are kept by digest, so the target judges them under its own trust policy. Of what refers
to one manifest, a promotion takes 64: the signatures first, then the attestations and SBOMs, then the
rest, each kind by digest. `serve` logs how many it left behind.

The same list says who may do what: `read=`, `write=`, `promote=`, `waive=`, `set-policy=` and
`administer=`, each naming principals or service accounts joined by `+`, as in
`releases;read=jordan+ci;write=ci;promote=lead`. These are a repository's grants, made exactly
what is declared each time the list is applied: a grant no longer declared is taken back. A name
nobody holds yet is logged, and whoever comes to hold it receives what the list last applied grants
it, without applying it again: once their invitation is accepted, their request approved, at their
first sign-in through the identity provider, or once the service account is created. The name must
be the same, letter for letter. Through the identity provider it comes from the claim
`VAUBAN_OIDC_NAME_CLAIM` names, so that claim must be one the provider assigns and people can't
change themselves. A grant on a remote or virtual repository covers everything reached
below it, except a path with a line of its own. Reading through a virtual repository takes the right to
read both the virtual repository and the member that answers: a grant on the virtual repository alone
reads nothing its members hold.
`set-policy=` on a repository turns its enforcement on and off and declares which signers it
trusts; the policy itself is one text for the whole install, and only whoever sets the install's
policy changes it. `administer=` is kept, and named when a person's access is ended, but opens
nothing in this release: administering is a right on the install.

Who may do what can be declared apart instead, in the file `VAUBAN_ACCESS_FILE` names, by each
repository's name:

```json
{"repositories": {"releases": {"read": ["jordan", "ci"], "write": ["ci"], "promote": ["lead"]}}}
```

It takes `read`, `write`, `promote`, `waive` and `set-policy`, and is applied with the list, as
the list's own grants are. Give the file to `serve` and to `maintain --apply-declaration` alike, as
the chart and the try-it install do: each applies the list with it.

A group of people is declared once there, and named with `@` wherever a principal can be, in the
file or on a repository's line:

```json
{"groups": {"backend": ["ana", "ben"]},
 "repositories": {"web": {"read": ["@backend", "ci"]}, "api": {"write": ["@backend"]}}}
```

Applying gives each member what its groups are granted, and takes back from whoever left a group
what only the group gave them. A group holds names, not groups. A member nobody holds the name of
yet receives what the group is granted once somebody does, as any name the list grants does, and a
member named as no principal could be, or a group named but not declared, refuses the whole
declaration.

The file also names who administers the install and who sets its policy, people or groups of
them, in `install`:

```json
{"groups": {"security": ["sam"]},
 "install": {"administer": ["ana"], "set-policy": ["@security"]}}
```

Only a person whose account is active holds them, and a right on the install never waits for a
name, as a repository's does: a name no active person holds is skipped and said, with the group it
came through. Apply the declaration again once their account is active. A service account named
there, kept or listed in `service-accounts`, refuses the whole declaration. A right the file no
longer gives, or gave to an account since ended, is taken back, unless its holder held it
otherwise: the operator keeps both rights `serve` appoints them to. Applying says each right given
or taken back on the install, by name, and each is audited. A declaration that names no repository
applies nothing, `install` included.

The file can list the install's service accounts too, each by its name:

```json
{"service-accounts": {"ci": {}, "cluster": {}},
 "repositories": {"web": {"read": ["ci", "cluster"], "write": ["ci"]}}}
```

One listed exists once the file is applied, before the rights it is given. One taken off the list is
out of use: its tokens are refused and its rights gone. Listed again, it needs new tokens. Leaving
`service-accounts` out of the file leaves every account as it is, while an empty `{}` takes all those
listed before out of use. An account created by hand is left alone until it is listed: it then keeps
its tokens, and belongs to the list from there on, so taking it off puts it out of use too. A name a
person holds refuses the whole declaration. **Settings › Service accounts** says which accounts are
listed, and which are out of use.

An account can take its token from a Kubernetes Secret, the `kubernetes.io/dockerconfigjson` one a
cluster already pulls with, so nobody has to issue it in Settings and copy it:

```json
{"service-accounts": {"cluster": {"token": {"secret": "vauban-pull"}}},
 "repositories": {"web": {"read": ["cluster"]}}}
```

Vauban reads the entry whose user name is the account's, in the folder `VAUBAN_PULL_SECRETS` names,
and keeps only its hash. The password is a token of your own making, 32 random bytes in URL-safe base64.
A password a vault generates by itself is usually refused, even at 43 characters: make it with this
command, and keep it in the vault:

```sh
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

- **It reaches** everything the account is granted, and ends a year after Vauban first receives it.
  Applying again never extends it, and says each time when it ends; **Settings › Service accounts** says
  so too, and which token comes from the Secret. One already issued to the account in Settings is taken
  as it is, with its scope and its end.
- **To replace it,** change the Secret and apply again. The former token is accepted for 24 hours more,
  unless it ends sooner, so a cluster moves to the new one without a failed pull. Taking the `token`
  line out does the same to the token it declared.
- **A token somebody else may know is revoked, not replaced:** revoke it in Settings, which ends it at
  once, whether you change the Secret or take the line out.
- **What a Secret holds never holds back the rest.** One that is missing or cannot be read, or that holds
  no token for the account, one revoked or ended, or one another account has, is refused by its name
  once the rest is applied: `maintain --apply-declaration` then ends in failure, and the account's
  tokens are left as they are. An account listed again after it was taken off needs a new token in its
  Secret.

A token received, one that ends within a day because it is no longer declared, and a revoked one still
found in a Secret are audited, each with its account.

The four together, for a list declaring `web`:

```json
{"groups": {"backend": ["ana", "ben"], "security": ["sam"]},
 "service-accounts": {"ci": {}},
 "install": {"administer": ["ana"], "set-policy": ["@security"]},
 "repositories": {"web": {"read": ["@backend", "ci"], "write": ["ci"]}}}
```

The list and the file are read whole before anything is written, and nothing is applied when
either is wrong: a key the file does not know or names twice, rights on a repository the list does
not declare, or a repository given rights both on its line and in the file, each refused by name.
`anonymous-read` stays with the repository's rules.

A registry client signs in with a token minted at `/api/tokens` (a person's own) or
`/api/service-accounts/{name}/tokens` (a service account's, by an install administrator), sent as
the password: `docker login vauban.example -u <name> --password-stdin`. The token reaches at most
what its owner holds, and only the repositories and actions its scope names, if it names any.
The tokens' answer names each repository a token reaches with its ecosystem, its kind and, from
`VAUBAN_PUBLIC_URL`, the address its npm or Maven client is pointed at. For a virtual repository it
names the members its owner may read and the token would not, and counts those its owner may not
read without naming them.

### Service accounts and their tokens

A pipeline signs in as a service account, which has no password, only tokens. The account is best
listed in the file `VAUBAN_ACCESS_FILE` names, beside the rights it is given. An install
administrator, such as the operator's principal, can also create it through the API, and creates its
tokens there, from a session: a token does not open these addresses. `Origin` is the install's own
address; a request that changes something is refused without it. These steps are for an administrator
with no second factor:

```sh
umask 077
VAUBAN=https://vauban.example

# Sign in; the password is asked for, and the session is kept in a file until the end.
printf 'Password: '; read -rs PASSWORD; export PASSWORD
jq -n '{name: "operator", password: env.PASSWORD}' \
  | curl -sS --fail-with-body --cookie-jar session -H "Origin: $VAUBAN" --json @- "$VAUBAN/api/session"
unset PASSWORD

# Create the service account: 201, with no body.
curl -sS --fail-with-body --cookie session -H "Origin: $VAUBAN" \
  --json '{"name": "ci-releases"}' "$VAUBAN/api/service-accounts"

# Once a repository grants it something, issue it a token, for 366 days at most.
curl -sS --fail-with-body --cookie session -H "Origin: $VAUBAN" \
  --json '{"name": "pipeline", "expiresInDays": 90, "scope": [
    {"repository": "released", "action": "read"}, {"repository": "released", "action": "write"}]}' \
  "$VAUBAN/api/service-accounts/ci-releases/tokens"

rm session
```

The install's administrator is a person: a service account never administers the install nor sets
its policy, whatever it is granted. The account may do nothing until a repository's declaration
grants it something, such as `released;read=ci-releases;write=ci-releases`. Apply that declaration
before the last step, since a token's scope names declared repositories only; whether the account
exists yet doesn't matter.
The last answer holds the token in `secret`, shown this once, and what is known of it in `token`.
Without `scope`, the token reaches everything its account may do. A push needs both `read` and
`write`: docker asks for the two.

A pipeline asks the API with the bearer token `/v2/token` gives for the secret, never with the
secret itself, which the API answers `token-not-exchanged`. The bearer token lasts five minutes:

```sh
# The account's name and the token's secret as Basic credentials; the answer holds `token`.
TOKEN=$(curl -sS --fail-with-body -u "ci-releases:$VAUBAN_TOKEN" "$VAUBAN/v2/token" | jq -r .token)

# The verdict a pull of staging:1.4 would meet.
curl -sS --fail-with-body -H "Authorization: Bearer $TOKEN" \
  "$VAUBAN/api/verdict?repository=staging&reference=1.4"

# Promote that image into released, which the account may promote into: 201, or why not.
curl -sS --fail-with-body -H "Authorization: Bearer $TOKEN" \
  --json "{\"source\": \"staging\", \"target\": \"released\", \"digest\": \"$DIGEST\", \"tag\": \"1.4\"}" \
  "$VAUBAN/api/promotions"
```

A script asks a promotion again after a 403 `promotion-unevaluable` whose `reason` is
`composition-not-recorded`, `findings-not-matched`, `attachments-not-read`, `being-fetched` or
`too-many-fetches-waiting`: the artefact is still being judged, the third while a signature, an
attestation or an SBOM pushed for it, or that SBOM's signature, is not read yet, even where the
target refused it before, as long as what is still to be read may lift each rule refusing it. A
refusal it cannot lift, such as a finding in an image Vauban read itself, is answered at once. Every
other answer stands until the artefact, what is attached to it or the target's rules change:
`promotion-refused` names its rule in `rule` and what clears it in `explanation`.

### What a pull would meet

`GET /api/verdict?repository=<repository>&reference=<tag or digest>`, with the bearer token
`/v2/token` gives for a token's secret as `Authorization: Bearer`, as above, answers the verdict a
pull of that reference would meet: `compliant`, `non-compliant` with its refusal, `pending` while it
is still being judged, or another state the API names. An index is judged image by image. `images`
lists each image it lists, its attestations left out, with its platform, its verdict and, in
`affordances.read`, where to read that image's verdict whole. Where the index has no verdict of its
own, `verdict` reads `judged-by-image`.

A pipeline shipping a multi-platform image asks again while an image is pending, and fails when one
is refused:

```sh
while :; do
  TOKEN=$(curl -sS --fail-with-body -u "ci-releases:$VAUBAN_TOKEN" "$VAUBAN/v2/token" | jq -r .token)
  state=$(curl -sS --fail-with-body -H "Authorization: Bearer $TOKEN" \
      "$VAUBAN/api/verdict?repository=released&reference=1.4.2" \
    | jq -r '[.verdict, (.images[]?.verdict)] | if index("non-compliant") then "refused"
             elif index("pending") then "pending" else "judged" end')
  [ "$state" = pending ] || break
  sleep 10
done
[ "$state" = judged ]
```

### When someone leaves

Under Settings, Principals, an install administrator ends a person's access with "End access…" in
their row, after proving who they are again. The question says how many sessions and tokens stop and
which repositories the person administers. Their sessions end and their tokens are revoked at once;
a registry client is refused from its next request, two seconds later at most. They can no longer
sign in, by password or through the identity provider, and the reset links and invitations they
issued do not work until it is restored. Nobody ends their own access.

Their name stays taken, and the audit record keeps what they did under it. "Show: Access ended"
lists them, and "Restore access…" lets them back in: with a new password, chosen through a link
shown once to hand over, or through the identity provider. The tokens revoked stay revoked. The
grants a repository declares for them are kept, and count again once their access is restored; take
their name out of the declaration when they leave for good.

The tokens of service accounts are not theirs and keep working: revoke any they could have
copied, and issue new ones. A service account itself has no access to end.

### Pushing a chart with Helm

Helm adds the chart's name to the address it pushes to, so declare a repository whose name ends in it:
with `charts/web` declared, the chart `web` is pushed by

```sh
helm push web-1.0.0.tgz oci://vauban.example/charts
```

Where the repository enforces a policy that wants the chart's components known, as the default one does,
an SBOM of the chart is needed. The repository first trusts whoever signs it: declare the signer or
the key ([Naming whom a repository trusts](#naming-whom-a-repository-trusts)). The rule takes a signed
SBOM without any other setting, unless a licence rule applies there. Then push the chart, attach the
SBOM to the chart's digest, which `helm push` prints, sign the SBOM by the digest `oras attach` prints,
and push the chart again a few seconds later, once Vauban has verified the signature. Helm reads the
chart back as it pushes, so the first push ends refused; the second gives the chart its version:

```sh
helm push web-1.0.0.tgz oci://vauban.example/charts
oras attach --artifact-type application/vnd.cyclonedx+json \
  vauban.example/charts/web@<chart digest> sbom.json:application/vnd.cyclonedx+json
cosign sign vauban.example/charts/web@<SBOM digest>
helm push web-1.0.0.tgz oci://vauban.example/charts
```

An SBOM inside an attestation, as `cosign attest` makes one, does not count here.

A chart can also be pushed, given its SBOM and signed in a repository that enforces no policy, then
promoted where one is: what refers to it, its SBOM included, goes with it.

### Connecting npm, pnpm and Yarn

An npm repository is at `/npm/<repository>/`. With `packages;ecosystem=npm` for what you publish,
`npmjs=registry.npmjs.org;ecosystem=npm` in front of the npm registry, and
`npm=[packages+npmjs];ecosystem=npm` over both, npm, pnpm and Yarn 1 install everything through the
virtual repository with this `~/.npmrc`; pnpm 11 and later ignores a token a project's own `.npmrc`
reads from the environment:

```ini
registry=https://vauban.example/npm/npm/
//vauban.example/npm/npm/:_authToken=${VAUBAN_TOKEN}
//vauban.example/npm/packages/:_authToken=${VAUBAN_TOKEN}
```

The token is read from the environment, under a name of your choosing. Yarn 1 needs one more line,
`always-auth=true`. A package is published to the local repository, which its `package.json` names:

```json
"publishConfig": { "registry": "https://vauban.example/npm/packages/" }
```

Yarn 2 and later reads `.yarnrc.yml` instead, and publishes with `yarn npm publish`:

```yaml
npmRegistryServer: "https://vauban.example/npm/npm"
npmPublishRegistry: "https://vauban.example/npm/packages"
npmAuthToken: "${VAUBAN_TOKEN}"
npmAlwaysAuth: true
```

A package npm already holds in its own cache installs without asking Vauban.

### Connecting Maven and Gradle

A Maven repository is at `/maven/<repository>`. With `team;ecosystem=maven` for what you deploy,
`central=repo.maven.apache.org/maven2;ecosystem=maven` in front of Maven Central, and
`maven=[team+central];ecosystem=maven` over both, Maven reads everything through the virtual
repository with this `~/.m2/settings.xml`, the token as the password:

```xml
<settings>
  <servers>
    <server>
      <id>vauban</id>
      <username>jordan</username>
      <password>the-token</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>vauban</id>
      <mirrorOf>*</mirrorOf>
      <url>https://vauban.example/maven/maven</url>
    </mirror>
  </mirrors>
  <profiles>
    <profile>
      <id>vauban</id>
      <repositories>
        <repository>
          <id>central</id>
          <url>https://central</url>
          <snapshots><enabled>true</enabled></snapshots>
        </repository>
      </repositories>
      <pluginRepositories>
        <pluginRepository>
          <id>central</id>
          <url>https://central</url>
          <snapshots><enabled>true</enabled></snapshots>
        </pluginRepository>
      </pluginRepositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>vauban</activeProfile>
  </activeProfiles>
</settings>
```

The profile only turns snapshots on for the mirrored repository, which Maven's own Central
definition turns off; its URL is never asked. Without the mirror, Maven asks the repositories a
project names after Vauban, and a download Vauban refuses is then asked of Maven Central, coordinates
and all. A project deploys to the local repository, under the same server id:

```xml
<distributionManagement>
  <repository><id>vauban</id><url>https://vauban.example/maven/team</url></repository>
  <snapshotRepository><id>vauban</id><url>https://vauban.example/maven/team</url></snapshotRepository>
</distributionManagement>
```

Gradle reads the same repositories with the credentials in `~/.gradle/gradle.properties`, as
`vaubanUsername=jordan` and `vaubanPassword=the-token`, and this in `settings.gradle`, which leaves
a project's dependencies no other repository to ask; a plugin in a `plugins` block that isn't one of
Gradle's own is still fetched from the Gradle Plugin Portal:

```groovy
dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        maven {
            name = "vauban"
            url = uri("https://vauban.example/maven/maven")
            credentials(PasswordCredentials)
        }
    }
}
```

and publishes with `maven-publish` to the local repository:

```groovy
publishing {
    publications { library(MavenPublication) { from components.java } }
    repositories {
        maven {
            name = "vauban"
            url = uri("https://vauban.example/maven/team")
            credentials(PasswordCredentials)
        }
    }
}
```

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
│  └─ <ctx>/vauban-<ctx>/src/
│     ├─ contract/       all another context may import — types and events, and nothing else
│     ├─ domain/         entities, value objects, domain services. No I/O, no framework
│     ├─ application/    use cases, in-ports and out-ports
│     └─ infrastructure/ out-port implementations: sqlx, object storage, HTTP clients
├─ shared/               vauban-outbox · vauban-telemetry — crosscutting, and not contexts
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
└─ e2e/                  journeys, and AXE over every route. Mandatory
tests/
├─ airgap/run.sh         serve with egress blocked, in a namespace with loopback only
├─ conformance/run.sh    the OCI suite: pull, push, content discovery and content management
├─ enforcement/run.sh    a refused pull and an outage, as docker and crane tell them apart
├─ gradle-clients/run.sh Gradle publishing a library of two variants and resolving the one its module metadata names
├─ maven-clients/run.sh  mvn and Gradle deploying and resolving through a virtual repository, unmodified
├─ npm-clients/run.sh    npm, pnpm and yarn, classic and berry, publishing, installing and auditing unmodified
├─ oci-clients/run.sh    podman and Helm pushing and pulling unmodified, each refused what is unsigned
└─ support/serve.sh      serves the binary for the suites that drive it from outside
deploy/
├─ chart/vauban/         own chart, own release, own namespace: serve, web, work, maintain, the migrate hook, ingress or gateway
├─ ci/compose.yaml       the images the gates and the release run, pinned where Dependabot bumps them
└─ local/                compose: PostgreSQL + Garage (S3), and the three database roles
justfile                 every gate. CI invokes these recipes and adds no logic of its own
releases/                the notes of each release, written before its tag
deny.toml                the licence boundary, as cargo-deny reads it
osv-scanner.toml         the advisories deny.toml accepts, as OSV scanners read them; web/ has its own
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
migrating CI rewrites a thin invocation layer only. These defend a property that would otherwise
decay into a convention:

| Gate | Fails when |
| --- | --- |
| `licence-check` · `web-licence-check` | A dependency's licence, a crate's or a `web/` package's, is not compatible with the EUPL, or a crate carries a known advisory |
| `crate-rules` | Any cross-ring edge appears in the table above |
| `e2e` | An accessibility violation on any route, a broken journey, a verdict rendered without its advisory set, or state signalled by colour alone |
| `api-check` | `contract/` is stale against the handlers, or the diff against the last released spec is breaking |
| `airgap-test` | Anything reaches the network with egress blocked — a font, an icon, a telemetry call |
| `conformance` | An OCI distribution conformance assertion regresses |
| `oci-clients` | podman or Helm cannot sign in with a token, push to Vauban or pull back what it pushed, or either pulls something unsigned where a signature is required, or does not print the reason and the page to open |
| `npm-clients` | npm, pnpm, yarn classic or yarn berry cannot publish a package to Vauban, install it back or audit it, with its own commands and configuration |
| `gradle-clients` | Gradle cannot publish a library of two variants to Vauban, or resolve the variant only its module metadata names |
| `maven-clients` | mvn cannot deploy a release or a SNAPSHOT build to Vauban, or mvn or Gradle cannot resolve them, their plugins or a plugin's prefix through a virtual repository, with the README's settings |
| `enforcement` | docker or crane cannot tell a pull refused by policy from one served through a policy outage, or the outage goes uncounted |

AXE covers the colour half of WCAG AA as well as focus order, labels and roles in `e2e`;
`screen-reader` checks what a screen reader is told on each screen, and `theme-check`, in `lint`,
that every colour pair meets WCAG AA in both modes.

Two more are ordinary hygiene with teeth: `check-sql` re-prepares the committed `.sqlx/` metadata and
fails on a diff, so a query that drifts from the schema fails the build rather than the deploy.

## Contributing

Start from an issue and read [CONTRIBUTING.md](./CONTRIBUTING.md). A vulnerability goes
through [SECURITY.md](./SECURITY.md), never in an issue.

## Licence

**EUPL-1.2**, complete — see [LICENSE](./LICENSE). The vendored spartan source under `web/libs/ui`
is MIT and attributed in [NOTICE](./NOTICE); that attribution is only maintainable while the tree
carries no local edits, which is a build-system rule and not a convention.

Vauban is its own repository because the licence tier boundary is a repository boundary.
