# Manual accessibility pass — Sign in

> The first screen a person meets, and the second step and enrolment it leads to. Copy to
> `sign-in-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add what
> this screen asks beyond it.

- **Screen:** `/login`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                              | What the screen shows                                                          | Reached by                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| Refused credentials                | the server's words, as an alert                                                | `a11y/refusal.spec.ts` › "a refusal reads at full contrast…"                                              |
| Signing in unavailable             | "Signing in is unavailable for now. Try again in a moment."                    | not seeded yet                                                                                            |
| Refused by the identity provider   | one of the provider refusals, or "Signing in did not complete. Sign in again." | not seeded yet                                                                                            |
| Session ended                      | "Your session ended. Sign in again to return where you were."                  | not seeded yet                                                                                            |
| A field left empty                 | "Name is required." / "Password is required."                                  | not seeded yet                                                                                            |
| Second step due                    | "Finish signing in"                                                            | `scenarios/passkey-sign-in.spec.ts`; `journeys/second-step.spec.ts` › "a principal with a code signs in…" |
| A wrong code                       | the server's words beside the code field                                       | `journeys/second-step.spec.ts` › "a wrong code is refused beside the field…"                              |
| A recovery code refused            | the server's words beside the recovery code field                              | not seeded yet                                                                                            |
| The passkey did not answer         | "The passkey did not answer. Try again, or use another way to sign in."        | not seeded yet                                                                                            |
| Pending session ended or throttled | a refusal above the form                                                       | not seeded yet                                                                                            |
| Enrolment required                 | "Set up a second factor", then "Save your recovery codes"                      | `required/enrolment.spec.ts` › "a principal enrols a code…"                                               |
| An enrolment code refused          | the server's words beside the field                                            | not seeded yet                                                                                            |
| A provider offered                 | "Sign in with your identity provider"                                          | `scenarios/provider-sign-in.spec.ts`                                                                      |

## Checks

| Check                                                                                                      | Result | Note |
| ---------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                          |        |      |
| The name and password fields are labelled, and say they are required                                       |        |      |
| The password reveal is one button, announced as pressed or not, and keeps focus                            |        |      |
| A refusal is announced once, and focus stays where the person was                                          |        |      |
| On "Finish signing in", each way to finish is reachable in turn, and a refused code is read with its field |        |      |
| Recovery codes are read one by one, and "Copy the 10 recovery codes" says it copied                        |        |      |

**Notes**
