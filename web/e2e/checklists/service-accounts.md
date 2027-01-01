# Manual accessibility pass — Service accounts

> The principals automation pulls and pushes as, and their tokens. Copy to
> `service-accounts-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below
> add what this screen asks beyond it.

- **Screen:** `/settings/service-accounts`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                 | What the screen shows                                                                 | Reached by                                                                                        |
| --------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| None yet              | "No service account yet…"                                                             | `a11y/routes.spec.ts` (opened, state not asserted)                                                |
| Issuing a token       | "Narrow it to (optional)"                                                             | `scenarios/service-account-states.spec.ts` › "an administrator creates a service account…"        |
| Secret shown once     | "{account} / {token} — shown once, here, now"                                         | the same                                                                                          |
| Asked before revoking | "Revoke the token {token}?"                                                           | `scenarios/service-account-states.spec.ts`                                                        |
| Token revoked         | toast: "The token {token} is revoked."; in its row, "revoked {day}", "kept for audit" | the same                                                                                          |
| Granted nothing       | "{account} is granted nothing yet, so a token would reach nothing."                   | `scenarios/service-account-granted-nothing.spec.ts` › "a token for a service account…"            |
| Declared              | "in the access declaration"                                                           | `scenarios/service-account-states.spec.ts` › "an account the access declaration lists…"           |
| Out of use            | "out of use", and "The access declaration no longer lists it…"                        | the same                                                                                          |
| Declared token        | "from the declared Secret", under its name                                            | `service-accounts.spec.ts`                                                                        |
| Name taken            | "That name is taken."                                                                 | `scenarios/service-account-states.spec.ts` › "a service account’s name already held…"             |
| Token's name taken    | the server's words beside the name, which holds the focus                             | `service-accounts.spec.ts`                                                                        |
| Proof asked           | "Prove it is you"                                                                     | `scenarios/service-account-states.spec.ts` › "creating a service account more than five minutes…" |
| Unavailable           | "The service accounts cannot be read for now…"                                        | `scenarios/service-account-states.spec.ts` › "service accounts that cannot be read…"              |
| Not offered           | "There are no service accounts for you to administer."                                | `scenarios/administer-nothing.spec.ts` › "…no service accounts to administer"                     |

## Checks

| Check                                                                                                                          | Result | Note |
| ------------------------------------------------------------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                              |        |      |
| Each account is the header of its tokens' rows, and each token the header of its own                                           |        |      |
| A refused name is announced, read with its field, and stays as typed                                                           |        |      |
| "Issue a token" and Revoke, icons, are read by name; focus goes to the token's name, back when cancelled, then to its sentence |        |      |
| Whether an account is declared, or out of use, is read under its name                                                          |        |      |
| The secret shown once can be copied by keyboard, and copying is announced                                                      |        |      |
| Revoking is announced, and focus is not lost when the button leaves                                                            |        |      |

**Notes**
