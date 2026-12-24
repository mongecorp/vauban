# Manual accessibility pass — Findings

> One row per advisory found where something is held, the most released first. Copy to
> `findings-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add what
> this screen asks beyond it.

- **Screen:** `/supply/findings`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                          | What the screen shows                                                                                                                                                   | Reached by                                                                   |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Loading                        | Placeholder rows, hidden from assistive technology                                                                                                                      | By hand, with the network slowed                                             |
| Healthy                        | One row per advisory; severity and fix in words; "{n} waived of {m} released"                                                                                           | `a11y/routes.spec.ts` › /supply/findings (opened, state not asserted)        |
| CVSS base score                | "CVSS base score 7.5" under the severity, "No CVSS base score stated", or nothing until it is read                                                                      | `findings.spec.ts`                                                           |
| New in the advisory set        | "New in advisory set N" outlined under the advisory, or "First found in advisory set N"; "First found in an advisory set not recorded" when found before Vauban kept it | By hand, with an image pushed after a sync                                   |
| Filtered                       | "Showing advisories of high severity, with a fix published, released, the most released first."                                                                         | By hand, choosing each filter and pressing Filter                            |
| Filtered, no match             | "No advisory matches these filters." and one Clear button per filter in force                                                                                           | By hand, choosing filters no advisory passes                                 |
| Total counted                  | "{n} advisories · {m} holdings affected" under the table, across every page                                                                                             | By hand, on an install with findings                                         |
| Total still being counted      | The rows, and "Counting…" on the total's line, hidden from assistive technology                                                                                         | By hand, with the network slowed                                             |
| Total refused                  | The rows, and "The total cannot be counted for now." on the total's line                                                                                                | By hand, with `/api/findings/total` blocked in the browser's developer tools |
| Row expanded                   | Its artefacts, released first, each a link to its page, and where each is held; "Show more affected"                                                                    | `scenarios/findings-states.spec.ts` › "a finding expands to the artefacts…"  |
| Row that does not expand       | The advisory as plain text, with nothing to expand                                                                                                                      | By hand, as a principal who does not administer the install                  |
| Empty, naming the advisory set | "No findings across the repositories you can read, as of advisory set N.", leading to that set                                                                          | By hand, on an install where nothing held is affected                        |
| Empty, before any sync         | The header says "no feed has synced yet"                                                                                                                                | By hand, on an install whose feeds never synced                              |
| Stale feed                     | The "Degraded: advisory feeds" banner above the list                                                                                                                    | By hand, with the feeds unreachable past their threshold                     |
| A sync landed between pages    | "Advisory set N was committed while this list was read…" and "Read from the start, as of advisory set N"                                                                | By hand, with a feed synced between two pages                                |
| Refused                        | "The findings cannot be read for now. Try again in a moment."                                                                                                           | By hand, with `serve` stopped behind the edge                                |

## Checks

| Check                                                                      | Result | Note |
| -------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                          |        |      |
| Each row's advisory is read as the row's header                            |        |      |
| Severity, fix and waived are read in words, never by colour alone          |        |      |
| Pressing Filter announces the filters in force                             |        |      |
| The total is announced once, when counted, and nothing below it moves      |        |      |
| The notice that a sync landed is announced, and its button is reached next |        |      |

**Notes**
