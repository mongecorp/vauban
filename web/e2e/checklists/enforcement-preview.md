# Manual accessibility pass — Enforcement preview

> The screen Alex's journey decides on: a repository's page, and the preview its "Enforce
> policy…" opens. Copy to `enforcement-preview-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screens:** `/supply/repositories/{name}`, and its enforcement preview
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                            | What the screen shows                                                            | Reached by                                               |
| -------------------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------- |
| Not declared                     | "No repository you may read is declared as {name}."                              | not seeded yet                                           |
| No longer declared               | "No longer declared: kept as it was, read-only…"                                 | not seeded yet                                           |
| May not switch enforcement       | "Turning enforcement on/off needs the set-policy permission on this repository." | not seeded yet                                           |
| Enforcement set by configuration | "Enforced, set by configuration" / "Not enforced, set by configuration"          | not seeded yet                                           |
| Near its quota                   | "X of Y held — pushes are refused at the limit"                                  | not seeded yet                                           |
| Upstream unreachable             | "Unreachable — serving from cache since…"                                        | not seeded yet                                           |
| The preview open                 | "Enforce policy on {repository}?" and what it would refuse                       | `scenarios/enforcement.spec.ts`; `journeys/alex.spec.ts` |
| Pulled count unknown             | "How many were pulled in the last 7 days is unknown"                             | not seeded yet                                           |
| Enforcing, or stopping           | "Stop enforcing…" and its dialog                                                 | `scenarios/enforcement.spec.ts` (button only)            |
| Enforce or stop refused          | the server's words in the dialog                                                 | not seeded yet                                           |

## Checks

| Check                                                                                  | Result | Note |
| -------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, on the page and in the open preview                      |        |      |
| Whether the repository enforces policy is read as words                                |        |      |
| "Enforce policy…" opens the preview, and focus moves into it                           |        |      |
| The preview's title names the repository                                               |        |      |
| How many would be refused, of how many, and against which advisory set, is read as one |        |      |
| Each rule is read with how many it would refuse                                        |        |      |
| What could not be judged, and would still be served, is read                           |        |      |
| Cancel and Escape close the preview, and focus returns to "Enforce policy…"            |        |      |
| "Adjust policy" is read beside "Enforce policy", and leads to the policies             |        |      |
| On the policies, "Back to the enforcement preview" names the repository and reopens it |        |      |
| A refused enforcement is announced in the preview, and says why                        |        |      |

**Notes**
