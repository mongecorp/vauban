# Manual accessibility pass — Your second factors

> The authenticator apps, passkeys and recovery codes that finish a sign-in. Copy to
> `second-factors-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below
> add what this screen asks beyond it.

- **Screen:** `/settings/second-factors`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                            | What the screen shows                                                          | Reached by                                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| Refused                          | the server's words, or "Your second factors are unavailable for now…"          | `scenarios/second-factor-states.spec.ts` › "second factors that cannot be read…"                                 |
| None enrolled                    | "No authenticator app enrolled." / "No passkey enrolled."                      | `a11y/routes.spec.ts` › /settings/second-factors (opened, state not asserted)                                    |
| A passkey added                  | toast: "Passkey “{name}” added."; the passkey listed by its name               | `scenarios/passkey-sign-in.spec.ts`                                                                              |
| Proof asked                      | "Prove it is you"                                                              | `scenarios/second-factor-states.spec.ts` › "issuing new recovery codes more than five minutes after signing in…" |
| A wrong first code               | the server's words beside the code field, without an error code                | `scenarios/second-factor-states.spec.ts` › "a wrong first code is refused beside its field…"                     |
| Enrolment or rename refused      | the server's words, or "The passkey did not answer. Try again."                | `scenarios/second-factor-states.spec.ts` › "a passkey the person declines to create…"                            |
| Asked before removing a factor   | "Remove {factor}?", and that it is the last one when it is                     | `second-factors.spec.ts`                                                                                         |
| Removal refused                  | toast: "Could not remove {factor}." and why                                    | `second-factors.spec.ts`                                                                                         |
| First recovery codes shown once  | "Your recovery codes — shown once, here, now"                                  | `journeys/second-factors.spec.ts` › "a principal’s first factor shows its ten recovery codes, once"              |
| Asked before replacing the codes | "Replace your recovery codes?", "The codes you hold now stop working at once." | `scenarios/second-factor-states.spec.ts` › "new recovery codes are shown once…"                                  |
| New recovery codes shown once    | "New recovery codes issued — shown once, here, now"                            | `scenarios/second-factor-states.spec.ts` › "new recovery codes are shown once…"                                  |

## Checks

| Check                                                                                                  | Result | Note |
| ------------------------------------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                      |        |      |
| Each factor is read with its kind and its name                                                         |        |      |
| Removing a factor asks first, and focus is not lost when its row leaves                                |        |      |
| Adding an authenticator app puts focus in its name field                                               |        |      |
| Renaming a factor asks in a dialog, and focus comes back to its Rename button                          |        |      |
| Cancelling it puts focus back on "Add an authenticator app"                                            |        |      |
| Adding a passkey puts focus in its name field, and cancelling puts it back on "Add a passkey"          |        |      |
| A factor added is said once, after focus is back on adding another, or on the recovery codes it brings |        |      |
| A wrong first code is read with its field, which is said to be invalid                                 |        |      |
| Recovery codes shown once are read one by one, and leaving is said to lose them                        |        |      |

**Notes**
