# Manual accessibility pass — Waivers

> The waiver register: in force, and ended. Copy to `waivers-YYYY-MM-DD.md`, fill it in,
> commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/waivers`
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
| None in force                 | "No waiver is in force."                                                                    | `waivers.spec.ts`                                                                                                              |
| Expiring                      | its day, and "within 7 days" under it                                                       | `scenarios/waiver-states.spec.ts` › "a waiver expiring within seven days…"                                                     |
| More than a page              | "Show more" under the waivers                                                               | `waivers.spec.ts`                                                                                                              |
| Revoked                       | "revoked YYYY-MM-DD" under "Ended"                                                          | `scenarios/waivers.spec.ts`; `journeys/waivers.spec.ts`                                                                        |
| Asked before revoking         | "Revoke the waiver of {advisory} for {scope}?"                                              | `scenarios/waivers.spec.ts`                                                                                                    |
| Just revoked                  | toast: "The waiver of {advisory} is revoked."                                               | `scenarios/waivers.spec.ts`                                                                                                    |
| Expired, or lapsed            | "expired …" / "lapsed …" under "Ended"                                                      | `scenarios/waiver-states.spec.ts` › "a waiver past its expiry reads expired, then lapsed…"                                     |
| Repository no longer declared | "no longer declared"                                                                        | not reachable: a retired repository keeps its name, so a waiver always names its repository                                    |
| May grant nowhere             | "You may grant a waiver in no repository."                                                  | `scenarios/waiver-states.spec.ts` › "a person who may waive nowhere…"                                                          |
| Grant or revoke refused       | the server's words in the form; toast: "Could not revoke the waiver of {advisory}." and why | `scenarios/waiver-states.spec.ts` › "an expiry the server refuses at Grant…"; "revoking a waiver another tab already revoked…" |

## Checks

| Check                                                                                                                                                                                     | Result | Note |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                                                                                         |        |      |
| Each waiver's standing is read as words with its date                                                                                                                                     |        |      |
| The grant form opens over the page with focus in it, and Escape gives the focus back; its fields are labelled and say they are required; what a waiver suppresses is read before granting |        |      |
| The latest day a waiver may last to is read with "Expires on", and a later one is refused at Review by its field                                                                          |        |      |
| What a waiver would suppress, then "Waiver granted.", are each announced once, and focus is never lost on the way                                                                         |        |      |
| The advisory a waiver leaves out is named with why, and read before granting                                                                                                              |        |      |
| A waiver unfolds under its advisory, said expanded or not, to its whole digest and justification                                                                                          |        |      |
| Several left out are read as one list, "A, B, or C", each id whole                                                                                                                        |        |      |
| Revoke, an icon, is read by name with what it revokes; it asks first, and the row that remains is reached next                                                                            |        |      |

**Notes**
