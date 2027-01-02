<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./web/public/favicon-dark.svg">
  <img src="./web/public/favicon.svg" alt="" width="88">
</picture>

# Vauban

**The registry that can say no.**<br>
Container images, npm, Maven and Cargo, on your own servers.

[![Release](https://img.shields.io/github/v/release/mongecorp/vauban?include_prereleases&sort=semver&label=release)](https://github.com/mongecorp/vauban/releases)
[![Quality gate](https://sonarcloud.io/api/project_badges/measure?project=mongecorp_vauban&metric=alert_status)](https://sonarcloud.io/summary/overall?id=mongecorp_vauban)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=mongecorp_vauban&metric=coverage)](https://sonarcloud.io/component_measures?id=mongecorp_vauban&metric=coverage)
[![Security rating](https://sonarcloud.io/api/project_badges/measure?project=mongecorp_vauban&metric=security_rating)](https://sonarcloud.io/component_measures?id=mongecorp_vauban&metric=security_rating)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mongecorp/vauban/badge)](https://scorecard.dev/viewer/?uri=github.com/mongecorp/vauban)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19084/badge)](https://www.bestpractices.dev/projects/19084)
[![CodeQL](https://github.com/mongecorp/vauban/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/mongecorp/vauban/actions/workflows/codeql.yml?query=branch%3Amain)
[![Licence: EUPL-1.2](https://img.shields.io/badge/licence-EUPL--1.2-blue)](./LICENSE)

[Documentation](https://monge.build/vauban/docs) ·
[Try it](#try-it) ·
[Install](#install) ·
[Releases](https://github.com/mongecorp/vauban/releases) ·
[Contributing](./CONTRIBUTING.md)

</div>

A registry for container images, npm packages, Maven artefacts and Rust crates that knows what is
inside every artefact, where it came from, and whether it may pass — and **refuses when it may not**.
You push and pull with the tools you already use; Vauban reads what goes by, compares it with published
advisories, and applies the rules you set.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./.github/readme/refusal-dark.webp">
  <img src="./.github/readme/refusal-light.webp" alt="A refused download in Vauban's web interface: upgrade minimist from 1.2.5 to 1.2.6, then the rule that refused, the advisory, the component, the artefact and the repository.">
</picture>

<p align="center"><em>A refusal says what to do about it, then which rule refused and why.</em></p>

**One idea carries the design: composition is stored, verdicts are computed.** Vauban never records
"this artefact is clean". It records what the artefact *contains* — components, licences, signatures,
attestations — and derives the verdict against the advisories as they stand *at the moment the question
is asked*. An advisory published this morning changes the answer for ten thousand artefacts this
morning, with nothing read again and no rescan queue.

Two properties follow, and each is enforced rather than intended:

- **It works offline.** Signatures and provenance are verified with no call out, and the advisories can
  be a copy you host. Vauban reaches nothing its settings don't name, and a test on every change fails if
  it does.
- **An outage never looks like a refusal.** What can't be judged yet is answered as such, with a retry;
  a refusal always names its rule.

It is EUPL-1.2, free permanently.

> [!NOTE]
> **Before 1.0.** Vauban installs from its published Helm chart and works as a registry today.
> [Releases](https://github.com/mongecorp/vauban/releases) say what each version brings, and its known
> limits.

## What it does

| | Container images | npm | Maven | Cargo |
| --- | --- | --- | --- | --- |
| Push or publish to a repository of your own | Yes | Yes | Yes, releases and timestamped SNAPSHOT builds | Not yet |
| Proxy and cache a public registry, and serve what is cached when it is down | Yes | Yes | Yes | Yes, except when it is down |
| One name over several repositories, your own artefacts first | Yes | Yes | Yes | Not yet |
| Read what is inside | OS packages (Debian, Ubuntu, Alpine, Fedora, openSUSE), npm and Java packages, Go and Rust binaries | The package and what it bundles | The jar's coordinates | The crate's coordinates |
| Match against advisories | Debian, Alpine, npm and Maven packages, Rust crates | Yes | Yes | Yes |
| Refuse a download that policy refuses | Yes | Yes | Yes | Yes |
| Promote from one repository to another | Yes, one image or every platform of a multi-arch one | Not yet | Not yet | Not yet |

Helm charts and other OCI artefacts are stored, signed and judged as images are.

### Across all four

- **Policy.** Rules on severity, score, available fixes, licences, age, signatures and SLSA provenance. A
  draft shows what it would refuse before it is saved, and each repository chooses whether policy is
  enforced on its downloads.
- **Waivers.** For one artefact, a repository or a component, with a justification and an end date.
- **Impact.** Find affected answers which artefacts an advisory reaches; the findings register lists every
  advisory found.
- **Access.** Passwords, an OpenID provider, one-time codes and passkeys; rights by repository; tokens
  that expire.
- **Operations.** A Helm chart, garbage collection, retention, an audit trail, metrics and alerts.

### What it does not do yet

- PyPI, or any ecosystem besides these four.
- Publishing a crate to a repository of your own, and serving the crates held while crates.io is down.
- Promotion of npm packages, Maven artefacts and crates.
- Provenance of npm and Maven packages and of crates: Vauban reads it for images, charts and other OCI
  artefacts, so a rule requiring one refuses every package.
- Advisories for Go modules, RPM-based distributions, and Debian- or Alpine-like ones such as Ubuntu and
  Wolfi: their packages are read inside images, but not compared with any advisory. An
  artefact's findings and its verdict say how many of its components that is.
- Python and Ruby packages inside an image: they are not read, so its composition leaves them out.
- Federation between installs.

## Try it

With Docker and Docker Compose, on your machine. The first start builds Vauban from this repository, which
takes about ten minutes:

```sh
git clone --depth 1 https://github.com/mongecorp/vauban && cd vauban
docker compose -f deploy/try/compose.yaml up -d --wait
docker compose -f deploy/try/compose.yaml logs secrets   # the address, and the password of `operator`
```

Sign in at `http://localhost:8080` and follow **Get started** for a token. Then pull Alpine 3.18.0
from Docker Hub through Vauban, which keeps a copy, and push it to a repository of your own. It dates from
2023 and has known vulnerabilities, so Vauban has something to find:

```sh
docker login localhost:8080 -u operator   # the token is the password
docker pull localhost:8080/dockerhub/library/alpine:3.18.0
docker tag localhost:8080/dockerhub/library/alpine:3.18.0 localhost:8080/released:3.18.0
docker push localhost:8080/released:3.18.0
```

**Artefacts** shows what Vauban found in it, in both repositories.

It is for trying Vauban, not for running it: one copy of everything, no backups and no TLS, open to this
machine only. To stop it and remove all it holds:

```sh
docker compose -f deploy/try/compose.yaml down -v
```

[Try it on your machine](https://monge.build/vauban/docs/get-started/try-it) says more, and
[Push your first image](https://monge.build/vauban/docs/get-started/first-push) goes on from there.

## Connect Cargo

Cargo reads crates.io through a remote Cargo repository once a `.cargo/config.toml` names it. With one
called `crates-io`:

```toml
[registries.vauban]
index = "sparse+https://vauban.example/cargo/crates-io/"
credential-provider = "cargo:token"

[source.crates-io]
replace-with = "vauban"
```

Put a token in `CARGO_REGISTRIES_VAUBAN_TOKEN`. `Cargo.lock` doesn't change. **Get set up** gives these lines
with the address of your own repository.

Private crates belong in a registry of their own name, never in the one that replaces crates.io: Cargo
takes that one for an exact copy of crates.io. Give their repository its own `[registries.…]` entry, and
name it in each dependency that comes from there, with `registry = "…"`.

## Install

For a team, Vauban installs on Kubernetes with Helm. It needs:

- Kubernetes 1.30 or later, on x86-64 nodes
- PostgreSQL 14 or later, taking 200 connections
- an S3-compatible bucket
- a host name with a TLS certificate, behind a Gateway API or ingress controller

Once the database, the secrets and your `values.yaml` are ready, as
[Install](https://monge.build/vauban/docs/get-started/install) walks you through, with a `<version>` from the
[releases](https://github.com/mongecorp/vauban/releases), and after `helm registry login ghcr.io` if the
registry asks you to sign in:

```sh
helm upgrade --install vauban oci://ghcr.io/mongecorp/charts/vauban --version <version> \
  --namespace vauban --values values.yaml
```

The images and the chart are signed, each with its SBOM and its provenance:
[verify them](./deploy/chart/vauban/README.md#verifying-what-you-install) before you install.

## Documentation

All of it is at [monge.build/vauban/docs](https://monge.build/vauban/docs).

| To | Read |
| --- | --- |
| look up a setting of the chart | [the chart's guide](./deploy/chart/vauban/README.md), which comes with every release |
| install it with no way out to the internet | [the chart's guide](./deploy/chart/vauban/README.md#installing-without-a-way-out-to-the-internet) |
| write a policy | [Write a policy](https://monge.build/vauban/docs/policy/writing-policies), from [an example of every rule](./deploy/chart/vauban/examples/policy.toml) |
| operate it | [How it runs](https://monge.build/vauban/docs/operate/how-it-runs) |
| leave another registry | [Plan the move](https://monge.build/vauban/docs/migrate/plan) |

## Contributing

Bugs and ideas start as an [issue](https://github.com/mongecorp/vauban/issues), and
[CONTRIBUTING.md](./CONTRIBUTING.md) says how a change goes from there to `main`.

**A vulnerability never goes in an issue.** Report it privately, as [SECURITY.md](./SECURITY.md) says.

## Licence

**EUPL-1.2**, complete — see [LICENSE](./LICENSE). The vendored spartan source under `web/libs/ui`
is MIT and attributed in [NOTICE](./NOTICE).
