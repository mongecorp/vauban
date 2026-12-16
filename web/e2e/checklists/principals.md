# Manual accessibility pass — Principals

> Invitations, sign-up, the second-factor policy and the principals of this install. Copy to
> `principals-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/settings/principals`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                    | What the screen shows                              | Reached by                                                               |
| ---------------------------------------- | -------------------------------------------------- | ------------------------------------------------------------------------ |
| Not offered                              | "This install offers no principals to administer." | not seeded yet                                                           |
| Refused                                  | the server's words                                 | not seeded yet                                                           |
| No invitation pending                    | "No invitation is pending."                        | not seeded yet                                                           |
| Invitation link shown once               | "The link for {name} — shown once, here, now"      | `journeys/principals.spec.ts`                                            |
| Invitation refused                       | the rule, as a sentence                            | `scenarios/refusal-copy.spec.ts` › "an invitation refused for its name…" |
| Sign-up closed, or open                  | "Sign-up is closed." / "Sign-up is open."          | `scenarios/fresh-proof.spec.ts`; `scenarios/sign-up.spec.ts`             |
| A request waiting                        | "Approve {name}" / "Decline {name}"                | `scenarios/sign-up.spec.ts` (Approve only)                               |
| No request waiting                       | "No request is waiting."                           | not seeded yet                                                           |
| Second factors required, or left to each | "Required of everyone." / "Left to each."          | `scenarios/fresh-proof.spec.ts`                                          |
| Proof asked                              | "Prove it is you"                                  | `scenarios/fresh-proof.spec.ts` (password only)                          |
| Proof refused                            | the server's words in the dialog                   | not seeded yet                                                           |
| A principal's second factors reset       | "The second factors of {name} are reset."          | not seeded yet                                                           |
| A switch or reset refused                | the server's words                                 | not seeded yet                                                           |

## Checks

| Check                                                                                                   | Result | Note |
| ------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                       |        |      |
| Each switch says what it does and its current state in words                                            |        |      |
| The proof dialog takes focus, offers each way to prove, and gives focus back where the change was asked |        |      |
| The invitation link shown once can be copied by keyboard, and says leaving loses it                     |        |      |

**Notes**
