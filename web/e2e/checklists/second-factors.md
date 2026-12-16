# Manual accessibility pass — Your second factors

> The authenticator apps, passkeys and recovery codes that finish a sign-in. Copy to
> `second-factors-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below
> add what this screen asks beyond it.

- **Screen:** `/supply/settings/second-factors`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                | What the screen shows                                                 | Reached by                                                                           |
| ------------------------------------ | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Refused                              | the server's words, or "Your second factors are unavailable for now…" | not seeded yet                                                                       |
| None enrolled                        | "No authenticator app enrolled." / "No passkey enrolled."             | `a11y/routes.spec.ts` › /supply/settings/second-factors (opened, state not asserted) |
| A passkey added                      | the passkey listed by its name                                        | `scenarios/passkey-sign-in.spec.ts`                                                  |
| Proof asked                          | "Prove it is you"                                                     | not seeded yet                                                                       |
| Enrolment, rename or removal refused | the server's words, or "The passkey did not answer. Try again."       | not seeded yet                                                                       |
| New recovery codes shown once        | "New recovery codes issued — shown once, here, now"                   | not seeded yet                                                                       |

## Checks

| Check                                                                           | Result | Note |
| ------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                               |        |      |
| Each factor is read with its kind and its name                                  |        |      |
| Removing a factor asks first, and focus is not lost when its row leaves         |        |      |
| Recovery codes shown once are read one by one, and leaving is said to lose them |        |      |

**Notes**
