# Manual accessibility pass — Storage and cache

> How the read cache in front of object storage is doing. Copy to `storage-YYYY-MM-DD.md`, fill it
> in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/settings/storage`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                             | What the screen shows                                      | Reached by                                                                                                    |
| --------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Not offered                       | "This install offers no storage or cache signals to read." | `scenarios/administer-nothing.spec.ts` › "…told there are no storage or cache signals to read"                |
| Refused                           | the server's words, or "This is unavailable for now…"      | `scenarios/storage-states.spec.ts` › "cache signals that cannot be read…"                                     |
| Reads served around a cache error | "{n} reads served around a cache error"                    | `scenarios/storage-states.spec.ts` › "reads served around a cache error…" (the hour seeded in the signal log) |

## Checks

| Check                                                 | Result | Note |
| ----------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above     |        |      |
| Each signal is read with its value and unit, in words |        |      |

**Notes**
