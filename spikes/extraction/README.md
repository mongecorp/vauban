# Extraction spike — SAD §10.4, VR1, V9

Go/no-go before 1.0 commits: can Vauban read an image's composition in Rust (VADR-002), with
`unknown` and `partial` honest from the first line (VADR-014)?

**Timebox, declared before starting:** 2 person-days of part-time capacity for proofs 1 and 2.

## Run it

```sh
just spike-extraction          # proofs 1 and 4; proofs 2 and 3 are now `just golden-corpus`
```

Anonymous Docker Hub pulls are rate-limited; the fetch skips images already present.

## What it proves, in the order §10.4 sets

| # | Proof | Where | Result |
| --- | --- | --- | --- |
| 1 | `unknown` and `partial` are reachable and correct before any parser is finished, against corrupt databases | `tests/tri_state.rs` — 9 cases | **Pass** |
| 2 | dpkg and apk match the corpus exactly | `vauban-composition`'s `tests/golden_corpus.rs` — Debian, Ubuntu, distroless, Alpine, Wolfi | **Pass** |
| 3 | `rpmdb.sqlite` and `ndb` match the corpus exactly | `vauban-composition`'s `tests/golden_corpus.rs` — Fedora 42, openSUSE Tumbleweed | **Pass** |
| 4 | Layer mechanics and §8.3 T1's limits hold | `tests/layer_mechanics.rs` — 10 cases | **Pass** |

**Gate: Go, pending the maintainer's reading of the timebox** (first open question). All four
proofs pass, so VADR-002 stands and step 3 of the order of work executes it — no ladder step.

The extractor is 719 lines (`src/`), with no dependency beyond `tar`, `flate2`, `zstd` and a
bundled SQLite.

## The corpus and its oracle

`vauban-composition/tests/golden/corpus.lock` pins eight linux/amd64 images by digest: one per row of §10.4's fixture. Each
image's expected set (`expected/*.tsv`) comes from `expected.sh`, which never runs the extractor
and never executes anything an image ships:

| Format | Oracle |
| --- | --- |
| dpkg `status`, distroless `status.d/` | the host's `dpkg-query --admindir` |
| `rpmdb.sqlite`, `ndb` | the host's `rpm --dbpath` (4.18, both backends) |
| apk | the image's signed SPDX attestation — docker-scout for Alpine, apko for Wolfi |

Identity compared: ecosystem, name, version (with epoch) and architecture where the oracle
states one. docker-scout's SBOM omits apk architectures.

## What the corpus taught, that a happy-path build would not have

- **A directory entry in an upper layer must not hide the lower layer's files.** Distroless
  writes `status.d/` again in each of its twelve layers; the first build lost four of its five
  packages. `layers.rs` now only lets a non-directory entry replace a path.
- **Wolfi is usr-merged**: its database is `usr/lib/apk/db/installed`, and each of its eleven
  layers carries a copy that grows; overlay order makes the top one authoritative.
- **docker-scout's SPDX lists origin packages** (`openssl`, `alpine-base`, …) as packages that
  contain their binaries' files. An oracle taken from it unfiltered reports four packages Alpine
  does not install. `expected.sh` drops a name only when the database names it as an origin
  (`o:`) and never as installed (`P:`).
- **`rpm -qa` reports `gpg-pubkey` pseudo-packages**: they are rows in the database, so the
  extractor reports them too. Whether they belong in an SBOM is a composition-context decision.

## Open questions

- **The timebox is measured in human part-time capacity; this run was an agent's.** What landed
  is the measure available: four proofs, 719 lines, 27 tests. Whether a person reaches the
  same inside 2 person-days is for the maintainer to judge.
- **A scratch image reads as `unknown`**, so the default promotion rule refuses every one.
  §4.5 already says scratch carries "nothing at all"; whether "no package database" should be
  told apart from "unreadable database" is not settled by any document.
- **Language manifests** (`node_modules`, jars) are out of §10.4's scope. An image with an npm
  application and a complete dpkg database is reported `complete` here; the composition context
  decides whether an unread manifest makes it `partial`.
