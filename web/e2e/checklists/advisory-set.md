# Manual accessibility pass — Advisory set

> What one committed advisory set changed. Copy to `advisory-set-YYYY-MM-DD.md`, fill it in,
> commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/advisories/{version}`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                                | What the screen shows                                                             | Reached by                                                                                                                       |
| ---------------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Unknown version                                      | "No advisory set was committed under this version."                               | `scenarios/advisory-set-states.spec.ts` › "an advisory set never committed…"                                                     |
| Unavailable                                          | "The advisory set cannot be read for now. Try again in a moment."                 | `scenarios/advisory-set-states.spec.ts` › "an advisory set that cannot be read…"                                                 |
| The first set                                        | "The first advisory set this install committed."                                  | `a11y/routes.spec.ts` › /supply/advisories/1 (opened, state not asserted)                                                        |
| Nothing became non-compliant, or no advisory changed | "No released artefact became non-compliant under it." / "It changed no advisory." | `scenarios/advisory-set-states.spec.ts` › "the first set says no released artefact…"; "a set whose only advisory changed again…" |
| A large set                                          | its first 100 advisories, then "and {n} more advisories, not listed here"         | `advisory-set.spec.ts`; by hand, the first set after a distribution's feed is added                                              |

## Checks

| Check                                                               | Result | Note |
| ------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                   |        |      |
| The version and when it was committed are read with the heading     |        |      |
| Each artefact that became non-compliant is a link naming its digest |        |      |

**Notes**
