# Manual accessibility pass — Principals

> Invitations, sign-up, the second-factor policy and the principals of this install. Copy to
> `principals-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/settings/principals`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                    | What the screen shows                                                                      | Reached by                                                                                  |
| ---------------------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| Not offered                              | "There are no principals for you to administer."                                           | `scenarios/administer-nothing.spec.ts` › "…told there are no principals to administer"      |
| Refused                                  | the server's words                                                                         | `scenarios/principal-states.spec.ts` › "principals that cannot be read…"                    |
| Everyone, first                          | the "Everyone" tab, and how many wait behind each other one                                | `principals.spec.ts`                                                                        |
| Inviting a person                        | "Invite a person", a dialog asking their name                                              | `journeys/principals.spec.ts`                                                               |
| No invitation pending                    | "No invitation is pending."                                                                | `scenarios/principal-states.spec.ts` › "with no invitation pending and no request waiting…" |
| Invitation link shown once               | "The link for {name} — shown once, here, now"                                              | `journeys/principals.spec.ts`                                                               |
| Invitation refused                       | the rule, as a sentence                                                                    | `scenarios/refusal-copy.spec.ts` › "an invitation refused for its name…"                    |
| Asked before withdrawing an invitation   | "Withdraw {name}’s invitation?"                                                            | `journeys/principals.spec.ts`                                                               |
| An invitation withdrawn                  | toast: "{name}’s invitation is withdrawn."                                                 | `journeys/principals.spec.ts`                                                               |
| Sign-up closed, or open                  | "Sign-up is closed." / "Sign-up is open."                                                  | `scenarios/fresh-proof.spec.ts`; `scenarios/sign-up.spec.ts`                                |
| A request waiting                        | "Approve {name}" / "Decline {name}…"                                                       | `scenarios/sign-up.spec.ts` (Approve only)                                                  |
| A request the declaration grants         | "Approving gives {name} …", and "{n} more repositories, read only"                         | `scenarios/sign-up-grants.spec.ts`                                                          |
| A request approved                       | toast: "{name} is approved.", or "…, with what the repositories’ declaration grants them." | `scenarios/sign-up-grants.spec.ts`                                                          |
| Asked before declining a request         | "Decline {name}’s request?"                                                                | `principals.spec.ts`                                                                        |
| A request declined                       | toast: "{name}’s request is declined."                                                     | `principals.spec.ts`                                                                        |
| No request waiting                       | "No request is waiting."                                                                   | `scenarios/principal-states.spec.ts` › "with no invitation pending and no request waiting…" |
| Second factors required, or left to each | "Required of everyone." / "Left to each."                                                  | `scenarios/fresh-proof.spec.ts`                                                             |
| Proof asked                              | "Prove it is you"                                                                          | `scenarios/fresh-proof.spec.ts` (password only)                                             |
| Proof refused                            | the server's words in the dialog                                                           | `scenarios/principal-states.spec.ts` › "a wrong password asked as proof…"                   |
| Asked before resetting second factors    | "Reset {name}’s second factors?"                                                           | `scenarios/principal-states.spec.ts` › "resetting a person’s second factors…"               |
| A principal's second factors reset       | toast: "The second factors of {name} are reset."                                           | `scenarios/principal-states.spec.ts` › "resetting a person’s second factors…"               |
| Asked before ending access               | "End {name}’s access?"                                                                     | `scenarios/end-access.spec.ts`                                                              |
| Access ended                             | "Access ended" under the name                                                              | `scenarios/end-access.spec.ts`                                                              |
| Only those whose access ended            | the people, or "Nobody’s access has ended."                                                | `scenarios/end-access.spec.ts`                                                              |
| Asked before restoring access            | "Restore {name}’s access?"                                                                 | `scenarios/end-access.spec.ts`                                                              |
| Access restored                          | the reset link, shown once                                                                 | `scenarios/end-access.spec.ts`                                                              |
| Asked before withdrawing a reset link    | "Withdraw {name}’s reset link?"                                                            | `principals.spec.ts`                                                                        |
| A reset link withdrawn                   | toast: "{name}’s reset link is withdrawn."                                                 | `principals.spec.ts`                                                                        |
| A switch or reset refused                | toast: what could not be done, and the server's words                                      | `scenarios/principal-states.spec.ts` › "a switch the server cannot answer…"                 |

## Checks

| Check                                                                                                                                                 | Result | Note |
| ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                                                     |        |      |
| Each switch says what it does and its current state in words                                                                                          |        |      |
| The proof dialog takes focus, offers each way to prove, and gives focus back where the change was asked                                               |        |      |
| Each icon button is read with its action and whose it is, and shows its tooltip on focus                                                              |        |      |
| The invitation dialog takes focus in the name field, and gives it back to "Invite a person", or to the link’s copy button once issued                 |        |      |
| The invitation link shown once can be copied by keyboard, and says leaving loses it                                                                   |        |      |
| After ending access focus is on that person’s row, and after restoring on the link’s copy button                                                      |        |      |
| Approve is described by what approving gives; after it focus is on the next Approve, or the Sign-up heading, and only then is the approval said, once |        |      |

**Notes**
