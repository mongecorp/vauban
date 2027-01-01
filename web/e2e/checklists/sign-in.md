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

| State                              | What the screen shows                                                                                                                                                       | Reached by                                                                                                |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Refused credentials                | the server's words, as an alert                                                                                                                                             | `a11y/refusal.spec.ts` › "a refusal reads at full contrast…"                                              |
| Signing in unavailable             | "Signing in is unavailable for now. Try again in a moment."                                                                                                                 | `scenarios/sign-in-states.spec.ts` › "signing in while the server cannot answer…"                         |
| Refused by the identity provider   | one of the provider refusals, or "Signing in did not complete. Sign in again."                                                                                              | `scenarios/sign-in-states.spec.ts` › "a sign-in the identity provider returns unstarted…"                 |
| Session ended                      | "Your session ended. Sign in again to return where you were."                                                                                                               | `scenarios/sign-in-states.spec.ts` › "a session that ends under a person…"                                |
| A field left empty                 | "Name is required." / "Password is required."                                                                                                                               | `scenarios/sign-in-states.spec.ts` › "signing in with nothing typed…"                                     |
| Second step due                    | "Finish signing in"                                                                                                                                                         | `scenarios/passkey-sign-in.spec.ts`; `journeys/second-step.spec.ts` › "a principal with a code signs in…" |
| A wrong code                       | the server's words beside the code field                                                                                                                                    | `journeys/second-step.spec.ts` › "a wrong code is refused beside the field…"                              |
| A recovery code refused            | the server's words beside the recovery code field                                                                                                                           | `scenarios/sign-in-states.spec.ts` › "a recovery code that is not one…"                                   |
| The passkey did not answer         | "The passkey did not answer. It works only at the address where it was added. Try again, use another way to sign in, or ask an administrator to reset your second factors." | `scenarios/sign-in-states.spec.ts` › "a passkey that does not answer…"                                    |
| Pending session ended or throttled | a refusal above the form                                                                                                                                                    | `scenarios/sign-in-states.spec.ts` › "a pending sign-in that ended under a step…"                         |
| Enrolment required                 | "Set up a second factor", then "Save your recovery codes"                                                                                                                   | `required/enrolment.spec.ts` › "a principal enrols a code…"                                               |
| An enrolment code refused          | the server's words beside the field                                                                                                                                         | `scenarios/sign-in-states.spec.ts` › "a code that does not match the setup key…"                          |
| A provider offered                 | "Sign in with your identity provider"                                                                                                                                       | `scenarios/provider-sign-in.spec.ts`                                                                      |

## Checks

| Check                                                                                                      | Result | Note |
| ---------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                          |        |      |
| The name and password fields are labelled, and say they are required                                       |        |      |
| The password reveal is one button, announced as pressed or not, and keeps focus                            |        |      |
| A refusal is announced once, and focus stays where the person was                                          |        |      |
| Focus starts in the name field, and in the code field once "Finish signing in" asks for it                 |        |      |
| On "Set up a second factor", focus starts on the first choice, then the code, then the codes' heading      |        |      |
| On "Finish signing in", each way to finish is reachable in turn, and a refused code is read with its field |        |      |
| Recovery codes are read one by one, and "Copy the 10 recovery codes" says it copied                        |        |      |

**Notes**
