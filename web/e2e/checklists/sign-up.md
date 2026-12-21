# Manual accessibility pass — Sign up

> A person asking for an account, while sign-up is open. Copy to `sign-up-YYYY-MM-DD.md`, fill it
> in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/signup`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                  | What the screen shows                                                         | Reached by                                                                                   |
| ---------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Sign-up closed         | "Sign-up is not open on this install."                                        | `a11y/routes.spec.ts` › /signup (opened, state not asserted)                                 |
| A name refused         | the rule, marked on the name field                                            | `scenarios/sign-up-fields.spec.ts` › "a refused name is marked on the name field…"           |
| A password refused     | the rule and suggestions, marked on the password field                        | `scenarios/sign-up-fields.spec.ts` › "a refused password is marked…"                         |
| Signing up unavailable | "Signing up is unavailable for now. Try again in a moment."                   | `scenarios/sign-up-states.spec.ts` › "asking for an account while the server cannot answer…" |
| Too many requests      | "Too many requests from here. Try again tomorrow."                            | `scenarios/sign-up-states.spec.ts` › "a request beyond the day’s allowance…"                 |
| Request filed          | "Your request is filed. An administrator approves it before you can sign in." | `scenarios/sign-up.spec.ts`                                                                  |

## Checks

| Check                                                                               | Result | Note |
| ----------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                   |        |      |
| What a name may hold is read with the name field before anything is typed           |        |      |
| A refused field is announced as invalid, and its refusal is read as its description |        |      |
| The filed request is announced once, as a status                                    |        |      |

**Notes**
