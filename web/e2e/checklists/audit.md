# Manual accessibility pass — Audit

> The audit record, newest first, narrowed by its filters. Copy to `audit-YYYY-MM-DD.md`, fill it
> in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/audit`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State         | What the screen shows                                             | Reached by                                                                                                           |
| ------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Not served    | "This install serves no audit record."                            | `scenarios/administer-nothing.spec.ts` › "a person who administers nothing is told there is no audit record to read" |
| Refused       | the server's words, or "The audit record is unavailable for now…" | not seeded yet                                                                                                       |
| No match      | "No record matches these filters." and a button per filter        | `journeys/audit.spec.ts` › "a filter that matches nothing says so…"                                                  |
| Older records | "Show older records"                                              | not seeded yet                                                                                                       |

## Checks

| Check                                                                              | Result | Note |
| ---------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                  |        |      |
| The table has headers, and each record is read with who, what and when             |        |      |
| Each filter is labelled, and "Show older records" leaves focus on the rows it adds |        |      |

**Notes**
