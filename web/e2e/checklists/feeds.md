# Manual accessibility pass — Feeds and destinations

> Where this install reads advisories from, and where it connects. Copy to `feeds-YYYY-MM-DD.md`,
> fill it in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond
> it.

- **Screen:** `/supply/settings/feeds`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                 | What the screen shows                                   | Reached by                                                                                  |
| --------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| Not offered           | "This install offers no feeds or destinations to read." | `scenarios/administer-nothing.spec.ts` › "…told there are no feeds or destinations to read" |
| Refused               | the server's words, or "This is unavailable for now…"   | `scenarios/feeds-states.spec.ts` › "feeds that cannot be read…"                             |
| No feed synced yet    | "No feed has synced yet."                               | `scenarios/feeds-states.spec.ts` › "an install whose feeds never synced…"                   |
| A destination not set | "Not set"                                               | `scenarios/feeds-states.spec.ts` › "a destination this server was not told about…"          |

## Checks

| Check                                                                    | Result | Note |
| ------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                        |        |      |
| Both tables have headers, and each feed is read with when it last synced |        |      |
| A destination not set is read as words, not as an empty cell             |        |      |

**Notes**
