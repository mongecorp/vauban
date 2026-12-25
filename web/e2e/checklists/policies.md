# Manual accessibility pass — Policies

> The policy in force, a draft of the next one, and what the draft would refuse. Copy to
> `policies-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/policies`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                                 | What the screen shows                                                                               | Reached by                                                                                                                  |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Refused                                               | the server's words, or "The policy is unavailable for now…"                                         | `scenarios/policy-states.spec.ts` › "a policy that cannot be read…"                                                         |
| Read-only                                             | "Read-only: only the install’s administrator can change the policy."                                | `scenarios/policy-states.spec.ts` › "a person who may not set policy…"                                                      |
| No rule                                               | "No rule: every artefact is served."                                                                | `scenarios/policy-states.spec.ts` › "a policy with no rule…"                                                                |
| A draft refused                                       | an alert, and "The rules shown are the version in force. Your text is kept as typed."               | `journeys/policies.spec.ts` › "a draft that cannot be read is refused…"                                                     |
| Preview complete                                      | "This draft would refuse N of the M artefacts held…"                                                | `scenarios/policies.spec.ts`                                                                                                |
| Preview still judging, stalled, superseded or stopped | "So far…", "Still judging…", "These counts have not moved…", "These counts stopped where they are…" | `scenarios/policy-states.spec.ts` › "a draft previewed while work is behind…"; "…in two places…"; "…can no longer be read…" |
| Pulled count unknown                                  | "How many were pulled in the last 7 days is unknown"                                                | not seeded: shown only when the pulls of a judged page cannot be read; walked by hand                                       |
| A rule disabled for a repository not declared         | "No repository is declared as {name}, so disabling rules for it changes nothing yet."               | `scenarios/policy-states.spec.ts` › "a draft disabling a rule for a repository nobody declared…"                            |
| Preview taller than the window, or a long name        | the preview scrolls, "Cancel" and "Save policy" in view; the name wraps                             | `scenarios/policy-states.spec.ts` › "a preview taller than the window…"; "a repository name longer…"                        |
| A draft that changes nothing, such as a comment       | "Comments are not kept…" in the dialog, then "Nothing to save: version N stays in force."           | `scenarios/policy-states.spec.ts` › "a draft that only adds a comment…"                                                     |
| Save refused                                          | the server's words in the save dialog                                                               | `scenarios/policy-states.spec.ts` › "saving a draft after someone else changed the policy…"                                 |
| Came from an enforcement preview                      | "Back to the enforcement preview of {repository}"                                                   | `journeys/alex.spec.ts`                                                                                                     |

## Checks

| Check                                                                                                                              | Result | Note |
| ---------------------------------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                                  |        |      |
| The draft text area is labelled, and keyboard users can leave it (Tab is not trapped)                                              |        |      |
| The preview's counts are read as one sentence, and a refinement is announced politely, not on every read                           |        |      |
| The save dialog takes focus, says what would change, and gives focus back on close                                                 |        |      |
| A save is announced once, "Policy saved: version N in force.", with the focus back on Save…                                        |        |      |
| A draft that changes nothing is announced once as such, "Nothing to save: version N stays in force.", with the focus back on Save… |        |      |

**Notes**
