# Manual accessibility pass — Repositories

> The repositories this install declares, narrowed by name. Copy to `repositories-YYYY-MM-DD.md`,
> fill it in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond
> it.

- **Screen:** `/supply/repositories`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State              | What the screen shows                                              | Reached by                                                       |
| ------------------ | ------------------------------------------------------------------ | ---------------------------------------------------------------- |
| Not served         | "This install serves no repositories."                             | not seeded yet                                                   |
| Refused            | the server's words, or "The repositories are unavailable for now…" | not seeded yet                                                   |
| No match           | "No repository matches."                                           | not seeded yet                                                   |
| Narrowed           | "Showing repositories whose name starts with “…”."                 | `journeys/repositories.spec.ts` › "a person finds a repository…" |
| No longer declared | "No longer declared"                                               | not seeded yet                                                   |

## Checks

| Check                                                                                       | Result | Note |
| ------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                           |        |      |
| The name filter is labelled, and what the list shows is read after typing                   |        |      |
| Whether each repository enforces policy, and whether it is still declared, is read as words |        |      |

**Notes**
