# Manual accessibility pass — Join

> A person invited, setting their password from the link they were sent. Copy to
> `join-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add what
> this screen asks beyond it.

- **Screen:** `/join`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                        | What the screen shows                                                                                      | Reached by                                                                                         |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| No invitation in the link                    | "This link holds no invitation." and Sign in, no password field                                            | `a11y/routes.spec.ts` › /join (opened, state not asserted)                                         |
| An invitation expired, or a password refused | the server's words and suggestions; Sign in, and no password field, for an invitation that no longer opens | `scenarios/join-states.spec.ts` › "a password the rule refuses…"; "an invitation past its expiry…" |
| Joining unavailable                          | "Joining is unavailable for now. Try again in a moment."                                                   | `scenarios/join-states.spec.ts` › "joining while the server cannot answer…"                        |
| Joined                                       | the overview, signed in                                                                                    | `journeys/principals.spec.ts` › "a person invited joins by the link…"                              |

## Checks

| Check                                                                                  | Result | Note |
| -------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                      |        |      |
| The password field is labelled, says it is required, and states the rule before typing |        |      |
| A refusal is announced, and says what to do next                                       |        |      |

**Notes**
