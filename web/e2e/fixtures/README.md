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

Nothing here yet — seeding needs the write side of the API. The fixture helper lands with the
first state that becomes reachable, and each journey spec takes its state from here.
