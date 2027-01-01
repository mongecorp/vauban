# Manual accessibility pass — Advisories

> Every advisory the feeds have published, the last modified first. Copy to
> `advisories-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/advisories`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                         | What the screen shows                                                                                                        | Reached by                                                         |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| Healthy                       | One row per advisory; "Found in {n} places" or "Not found"; the total above the table                                        | `a11y/routes.spec.ts` › /advisories (opened, state not asserted)   |
| Filtered                      | "Showing the advisories Debian publishes that “openssl” names, the last modified first."                                     | `advisories.spec.ts` › "opens narrowed to what the address names…" |
| Filtered, no match            | "No advisory matches these filters. A CVE, an id or a package is searched in full." and one Clear button per filter in force | `advisories.spec.ts` › "says nothing matches…"                     |
| Withdrawn or no longer listed | "Withdrawn by its feed" or "No longer listed by its feed", outlined before the summary                                       | `advisories.spec.ts` › "says what a row is…"                       |
| Total refused                 | The rows, and "The total cannot be counted for now."                                                                         | `advisories.spec.ts` › "says the total cannot be counted…"         |
| Empty                         | "No advisory yet: no feed has been synced."                                                                                  | `advisories.spec.ts` › "says no feed has been synced…"             |
| Refused                       | "The advisories cannot be read for now. Try again in a moment."                                                              | `advisories.spec.ts` › "says it cannot be read for now…"           |

## Checks

| Check                                                          | Result | Note |
| -------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above              |        |      |
| Each row's advisory is read as the row's header                |        |      |
| Pressing Filter announces the filters in force, then the total |        |      |

**Notes**
