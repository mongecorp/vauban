# Manual accessibility pass — Find affected

> The screens Robin's journey walks: `/supply/affected`, `/supply/affected/{id}`, and the
> artefact it leads to. Copy to `find-affected-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what these screens ask beyond it.

- **Screens:** `/supply/affected`, `/supply/affected/CVE-…`, `/supply/artefacts/sha256:…`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                              | What the screen shows                                                                                                            | Reached by                                                                                               |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Read by a reader of one repository | only what that repository holds                                                                                                  | `scenarios/administer-nothing.spec.ts` › "…finds what an advisory affects in the repositories they read" |
| An id no feed knows                | "No feed knows {id}."                                                                                                            | `a11y/routes.spec.ts` › /supply/affected/CVE-2026-0000 (opened, state not asserted)                      |
| Refused                            | the server's words, or "What the advisory affects cannot be read for now…"                                                       | `scenarios/affected-states.spec.ts` › "what an advisory affects that cannot be read…"                    |
| A record withdrawn by its feed     | "withdrawn by its feed"                                                                                                          | `scenarios/affected-states.spec.ts` › "a record its feed withdrew…"                                      |
| A record its feed no longer lists  | "no longer listed by its feed"                                                                                                   | `scenarios/affected-states.spec.ts` › "a record its feed no longer lists…"                               |
| An id that names many records      | every record found in an artefact you read, others up to ten, then "and {n} more advisories, none found in an artefact you read" | `affected.spec.ts`; by hand, a Go or npm CVE with the Wolfi feed                                         |
| Undetermined, with causes          | "Undetermined — cannot tell" and why                                                                                             | `journeys/robin.spec.ts` (count asserted, causes not)                                                    |
| More to show                       | "Show more affected" / "Show more undetermined"                                                                                  | not seeded: a page holds 50, so it needs more than 50 artefacts affected; walked by hand                 |
| Advisory feeds degraded            | a polite banner                                                                                                                  | `scenarios/affected-states.spec.ts` › "with the feeds a day old…"                                        |

## Checks

| Check                                                                                     | Result | Note |
| ----------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, on each of the three screens                                |        |      |
| The advisory id field is labelled, and Enter in it asks the question                      |        |      |
| The answer's heading names the id asked about                                             |        |      |
| Each group is announced with its count; only one that lists artefacts has a heading       |        |      |
| A withdrawn record is announced as withdrawn, in words                                    |        |      |
| A record its feed no longer lists is announced as no longer listed, in words              |        |      |
| The count of records not listed is read as the last of the list, in words                 |        |      |
| A released artefact is announced as released, in words, never by colour or position alone |        |      |
| Each undetermined cause is read as words, its count with it                               |        |      |
| Show more is reachable by keyboard, and the rows it adds are reached next, not focus lost |        |      |
| An id no feed knows is announced as such, not as an empty page                            |        |      |
| A refusal is announced, and says why                                                      |        |      |
| Each artefact link names where it leads (its digest), and opens the artefact's page       |        |      |

**Notes**
