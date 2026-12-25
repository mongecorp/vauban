# Vauban — Supply Chain & Registry

A registry for container images, npm packages and Maven artefacts that knows what is inside every
artefact, where it came from, and whether it may pass — and **refuses when it may not**. You push and
pull with the tools you already use; Vauban reads what goes by, compares it with published advisories,
and applies the rules you set.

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

> **Status — before 1.0.** Vauban installs from its published Helm chart and works as a registry today.
> [Releases](https://github.com/mongecorp/vauban/releases) say what each version brings, and its known
> limits.

**[Read the documentation](https://monge.build/vauban/docs)** to install, use and operate it.

## What it does

| | Container images | npm | Maven |
| --- | --- | --- | --- |
| Push or publish to a repository of your own | Yes | Yes | Yes, releases and timestamped SNAPSHOT builds |
| Proxy and cache a public registry, and serve what is cached when it is down | Yes | Yes | Yes |
| One name over several repositories, your own artefacts first | Yes | Yes | Yes |
| Read what is inside | OS packages (Debian, Ubuntu, Alpine, Fedora, openSUSE), npm and Java packages, Go and Rust binaries | The package and what it bundles | The jar's coordinates |
| Match against advisories | Debian, Alpine, npm and Maven packages | Yes | Yes |
| Refuse a download that policy refuses | Yes | Yes | Yes |
| Promote from one repository to another | Yes, one image or every platform of a multi-arch one | Not yet | Not yet |

Helm charts and other OCI artefacts are stored, signed and judged as images are.

And across them:

- **Policy.** Rules on severity, score, available fixes, licences, age, signatures and SLSA provenance. A
  draft shows what it would refuse before it is saved, and each repository chooses whether policy is
  enforced on its downloads.
- **Waivers.** For one artefact, a repository or a component, with a justification and an end date.
- **Impact.** Find affected answers which artefacts an advisory reaches; the findings register lists every
  advisory found.
- **Access.** Passwords, an OpenID provider, one-time codes and passkeys; rights by repository; tokens
  that expire.
- **Operations.** A Helm chart, garbage collection, retention, an audit trail, metrics and alerts.

What it does not do yet:

- PyPI, or any ecosystem besides these three.
- Promotion of npm packages and Maven artefacts.
- Provenance of npm and Maven packages: Vauban reads it for images, charts and other OCI artefacts, so a
  rule requiring one refuses every package.
- Advisories for Go modules, Rust crates, RPM-based distributions, and Debian- or Alpine-like ones such as
  Ubuntu and Wolfi: their packages are read inside images, but not compared with any advisory. An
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

Sign in at `http://localhost:8080`, follow **Get started** for a token, and push an old image to see what
Vauban finds in it:

```sh
docker login localhost:8080 -u operator   # the token is the password
docker pull alpine:3.18.0
docker tag alpine:3.18.0 localhost:8080/released:3.18.0
docker push localhost:8080/released:3.18.0
```

It is for trying Vauban, not for running it: one copy of everything, no backups and no TLS, open to this
machine only. To stop it and remove all it holds:

```sh
docker compose -f deploy/try/compose.yaml down -v
```

[Try it on your machine](https://monge.build/vauban/docs/get-started/try-it) says more, and
[Push your first image](https://monge.build/vauban/docs/get-started/first-push) goes on from there.

## Go further

| To | Read |
| --- | --- |
| install it for your team | [Install](https://monge.build/vauban/docs/get-started/install), or the [chart's guide](./deploy/chart/vauban/README.md), which comes with every release |
| check that what you install is genuine | [Verifying what you install](./deploy/chart/vauban/README.md#verifying-what-you-install) |
| install it with no way out to the internet | [the chart's guide](./deploy/chart/vauban/README.md#installing-without-a-way-out-to-the-internet) |
| write a policy | [Write a policy](https://monge.build/vauban/docs/policy/writing-policies), from [an example of every rule](./deploy/chart/vauban/examples/policy.toml) |
| operate it | [How it runs](https://monge.build/vauban/docs/operate/how-it-runs) |
| leave another registry | [Plan the move](https://monge.build/vauban/docs/migrate/plan) |
| contribute | [CONTRIBUTING.md](./CONTRIBUTING.md), from an issue |
| report a vulnerability | [SECURITY.md](./SECURITY.md), never an issue |

## Licence

**EUPL-1.2**, complete — see [LICENSE](./LICENSE). The vendored spartan source under `web/libs/ui`
is MIT and attributed in [NOTICE](./NOTICE).
