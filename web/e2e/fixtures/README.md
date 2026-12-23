# e2e/fixtures/

The seeded non-happy states, which are deliverables rather than conveniences:

| State               | Reached by                                                                   |
| ------------------- | ---------------------------------------------------------------------------- |
| `degraded`          | A storage provider unavailable while serving from cache                      |
| `empty`             | A repository with no artefacts; a corpus with no advisories                  |
| `unevaluable`       | Composition quality `unknown` — a corrupt package database, not a mock       |
| `undetermined`      | Provenance unverifiable: an unreachable transparency log with egress blocked |
| `expired reference` | A denial whose rule has since been modified                                  |
| `superseded denial` | A denial replaced by a later evaluation under a new verdict key              |

**Seed them through the API against the local stack** (`just up`), never by mocking the
frontend: a mocked `unevaluable` proves nothing about the path that produces it. These states
are the hardest to reach by hand, so if reaching them is contrived they will silently stop
being tested.

`registry.ts` pushes an image through the registry's own API, as the signed-in principal, with
the packages a journey needs, and pulls a manifest back, answering a refusal's body. `tests/e2e/run.sh` runs `work` beside serve, so what is pushed is
composed and matched, and imports the advisories in `tests/e2e/advisories` as a feed's mirror.
It declares `journeys/jordan` enforcing policy and `journeys/alex` leaving enforcement to its
screen, and sets `tests/e2e/policy.toml` as the policy
in force, through the API, signed in as the bootstrap principal.
Each journey spec takes its state from here.

`pushedMultiPlatformImage()` pushes an image for each architecture named and the index listing
them, as a multi-platform build pushes them, for docker to pull and cosign to sign.

`pushedSigned()` pushes a signed image the way cosign leaves one, with its Sigstore bundle attached
as a referrer. It is one of the images in `tests/scenarios/signatures`:

| Image                  | Its signature                                                      |
| ---------------------- | ------------------------------------------------------------------ |
| `signed`               | by `SCENARIO_SIGNER`, who is trusted once a repository declares so |
| `signed-by-a-stranger` | by a signer the scenarios' trusted root does not know              |

`attachedProvenance()` attaches to one of them a SLSA provenance of the `signed` image, as cosign
attaches an attestation:

| Provenance           | What it is                                                                        |
| -------------------- | --------------------------------------------------------------------------------- |
| `provenance`         | built by `SCENARIO_BUILD`, attested by `SCENARIO_SIGNER`: it verifies on `signed` |
| `altered-provenance` | the same with its builder changed after it was signed: it does not verify         |

Attached to `signed-by-a-stranger`, `provenance` is about another image, and is not counted as its.

The scenarios' `serve`, `work` and `maintain` check signatures against
`tests/scenarios/signatures/trusted_root.json` alone, which `tests/scenarios/run.sh` gives them as
`VAUBAN_TRUSTED_ROOT`; a repository trusts the signer once `/api/repository-trust` declares
`SCENARIO_SIGNER`. `make.sh` there writes it all again offline, with an authority made for that run
and forgotten after it, so no private key is kept.
