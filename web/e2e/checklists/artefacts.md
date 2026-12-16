# Manual accessibility pass — Artefacts

> What the install holds, newest push first, narrowed by its filters. Copy to
> `artefacts-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/artefacts`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                              | What the screen shows                                                   | Reached by                                                             |
| ---------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Not served                         | "This install serves no artefacts."                                     | not seeded yet                                                         |
| Loading                            | skeleton rows, hidden from assistive technology                         | every visit (not asserted)                                             |
| Refused                            | the server's words, or "Artefacts cannot be read for now…"              | not seeded yet                                                         |
| Nothing pushed yet                 | "Nothing you may read has been pushed yet. Log in, then push an image:" | not seeded yet                                                         |
| Nothing in this page, more to come | "None found in what was read so far; more may follow."                  | not seeded yet                                                         |
| No match                           | "No artefact matches these filters." and a button per filter            | `journeys/artefacts.spec.ts` › "a person whose filters match nothing…" |
| Narrowed                           | "Showing artefacts pending, newest push first."                         | `journeys/artefacts.spec.ts` › "a person narrows the list…"            |
| Each verdict in a row              | Compliant / Non-compliant / Not evaluated / Pending                     | not seeded yet                                                         |

## Checks

| Check                                                                           | Result | Note |
| ------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                               |        |      |
| Each filter is labelled, and what the list now shows is read after a change     |        |      |
| Each row's verdict is read as words, never by colour alone                      |        |      |
| "Show more" is reachable, and the rows it adds are reached next, focus not lost |        |      |

**Notes**
