# Manual accessibility pass — Password reset

> A person handed a reset link by an install administrator, choosing a new password from it. Copy
> to `reset-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add what
> this screen asks beyond it.

- **Screen:** `/reset`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                              | What the screen shows                                                                   | Reached by                                                                          |
| ---------------------------------- | --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| No reset in the link               | "Password reset", "This link holds no password reset." and Sign in, no password field   | `a11y/routes.spec.ts` › /reset (opened, state not asserted)                         |
| A link that no longer works        | "Password reset", the server's words and Sign in, no password field                     | `reset-form.spec.ts`; by hand, with a link already used or withdrawn                |
| Choosing a new password            | "Choose a new password", "For {name}.", and the rule under the field                    | `journeys/principals.spec.ts` › "a person handed a reset link sets a new password…" |
| A password refused                 | the server's words and what the estimator suggests, under the field                     | `reset-form.spec.ts`; by hand, with a short or common password                      |
| Setting                            | "Setting…" on the button, which keeps the focus                                         | `reset-form.spec.ts`                                                                |
| The link found spent on setting it | the server's words, and Sign in, which takes the focus                                  | `reset-form.spec.ts`                                                                |
| Set                                | "Your password is set", that other sessions are signed out and second factors unchanged | `journeys/principals.spec.ts` › "a person handed a reset link sets a new password…" |

## Checks

| Check                                                                                  | Result | Note |
| -------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                      |        |      |
| The password field is labelled, says it is required, and states the rule before typing |        |      |
| A password manager offers to save the new password for the person the link names       |        |      |
| A refusal is announced, and says what to do next                                       |        |      |
| A link that no longer works offers Sign in, and no field to type into                  |        |      |
