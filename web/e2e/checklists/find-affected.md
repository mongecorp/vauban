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

| State                          | What the screen shows                                                      | Reached by                                                                          |
| ------------------------------ | -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| An id no feed knows            | "No feed knows {id}."                                                      | `a11y/routes.spec.ts` › /supply/affected/CVE-2026-0000 (opened, state not asserted) |
| Refused                        | the server's words, or "What the advisory affects cannot be read for now…" | not seeded yet                                                                      |
| A record withdrawn by its feed | "withdrawn by its feed"                                                    | not seeded yet                                                                      |
| Undetermined, with causes      | "Undetermined — cannot tell" and why                                       | `journeys/robin.spec.ts` (count asserted, causes not)                               |
| More to show                   | "Show more affected" / "Show more undetermined"                            | not seeded yet                                                                      |
| Advisory feeds degraded        | a polite banner                                                            | not seeded yet                                                                      |

## Checks

| Check                                                                                     | Result | Note |
| ----------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, on each of the three screens                                |        |      |
| The advisory id field is labelled, and Enter in it asks the question                      |        |      |
| The answer's heading names the id asked about                                             |        |      |
| Affected, Undetermined and Unaffected are headings, each announced with its count         |        |      |
| A withdrawn record is announced as withdrawn, in words                                    |        |      |
| A released artefact is announced as released, in words, never by colour or position alone |        |      |
| Each undetermined cause is read as words, its count with it                               |        |      |
| Show more is reachable by keyboard, and the rows it adds are reached next, not focus lost |        |      |
| An id no feed knows is announced as such, not as an empty page                            |        |      |
| A refusal (not an administrator) is announced, and says why                               |        |      |
| Each artefact link names where it leads (its digest), and opens the artefact's page       |        |      |

**Notes**
