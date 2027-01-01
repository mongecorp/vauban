# Manual accessibility pass — Waivers

> The waiver register: expiring, in force, and ended. Copy to `waivers-YYYY-MM-DD.md`, fill it in,
> commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/waivers`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                         | What the screen shows                                                                       | Reached by                                                                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| No register                   | "This install keeps no waiver register."                                                    | not reachable, by design: the home offers it to every signed-in principal                                                      |
| Refused                       | the server's words, or "The waiver register is unavailable for now…"                        | `scenarios/waiver-states.spec.ts` › "a register that cannot be read…"                                                          |
| None expiring                 | "None expires within 7 days."                                                               | `journeys/waivers.spec.ts` › "the waiver register opens from the rail…" (not asserted)                                         |
| Expiring                      | "expires YYYY-MM-DD" under "Expiring within 7 days"                                         | `scenarios/waiver-states.spec.ts` › "a waiver expiring within seven days…"                                                     |
| Revoked                       | "revoked YYYY-MM-DD · kept for audit"                                                       | `scenarios/waivers.spec.ts`; `journeys/waivers.spec.ts`                                                                        |
| Asked before revoking         | "Revoke the waiver of {advisory} for {scope}?"                                              | `scenarios/waivers.spec.ts`                                                                                                    |
| Just revoked                  | toast: "The waiver of {advisory} is revoked."                                               | `scenarios/waivers.spec.ts`                                                                                                    |
| Expired, or lapsed            | "expired … · kept for audit" / "lapsed … · kept for audit"                                  | `scenarios/waiver-states.spec.ts` › "a waiver past its expiry reads expired, then lapsed…"                                     |
| Repository no longer declared | "a repository no longer declared"                                                           | not reachable: a retired repository keeps its name, so a waiver always names its repository                                    |
| May grant nowhere             | "You may grant a waiver in no repository."                                                  | `scenarios/waiver-states.spec.ts` › "a person who may waive nowhere…"                                                          |
| Grant or revoke refused       | the server's words in the form; toast: "Could not revoke the waiver of {advisory}." and why | `scenarios/waiver-states.spec.ts` › "an expiry the server refuses at Grant…"; "revoking a waiver another tab already revoked…" |

## Checks

| Check                                                                                                             | Result | Note |
| ----------------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                 |        |      |
| Each waiver's standing is read as words with its date                                                             |        |      |
| The grant form's fields are labelled and say they are required; what a waiver suppresses is read before granting  |        |      |
| The latest day a waiver may last to is read with "Expires on", and a later one is refused at Review by its field  |        |      |
| What a waiver would suppress, then "Waiver granted.", are each announced once, and focus is never lost on the way |        |      |
| The advisory a waiver leaves out is named with why, and read before granting                                      |        |      |
| Several left out are read as one list, "A, B, or C", each id whole                                                |        |      |
| Revoking asks first, and the row that remains is reached next                                                     |        |      |

**Notes**
