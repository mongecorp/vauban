# Manual accessibility pass — Get started

> Five steps from a fresh install, each ticked by the install's state. Copy to
> `get-started-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/start`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State             | What the screen shows                                         | Reached by                                                                                          |
| ----------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Nothing to set up | "There is nothing for you to set up."                         | not seeded yet                                                                                      |
| Loading           | skeletons, hidden from assistive technology                   | every visit (not asserted)                                                                          |
| Refused           | the server's words, or "Get started is unavailable for now…"  | `journeys/get-started.spec.ts` › "Get started shows a refused read…" (API answer faked)             |
| Fresh install     | "0 of 5", every step not done                                 | `scenarios/push-and-pull.spec.ts`                                                                   |
| Delivery behind   | "Composition is behind: the outbox is … behind…"              | `journeys/get-started.spec.ts` › "Get started names how far behind delivery is…" (API answer faked) |
| No token yet      | "No token yet? Get set up" absent when tokens are not offered | not seeded yet                                                                                      |

## Checks

| Check                                                                                    | Result | Note |
| ---------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                        |        |      |
| The progress is read as "N of 5", and the rail entry says the same                       |        |      |
| Each step is a heading, and whether it is done is read as words, never by its sign alone |        |      |
| Each command can be copied by keyboard, and copying is announced                         |        |      |

**Notes**
