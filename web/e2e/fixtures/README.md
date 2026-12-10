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
