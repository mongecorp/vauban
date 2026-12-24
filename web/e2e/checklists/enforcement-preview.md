# Manual accessibility pass — Enforcement preview

> The screen Alex's journey decides on: a repository's page, and the preview its "Enforce
> policy…" opens. Copy to `enforcement-preview-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screens:** `/supply/repositories/{name}`, and its enforcement preview
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                            | What the screen shows                                                            | Reached by                                                                                                                        |
| -------------------------------- | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Not declared                     | "No repository you may read is declared as {name}."                              | `scenarios/repository-states.spec.ts` › "a repository no one declared is said not to be declared"                                 |
| No longer declared               | "No longer declared: kept as it was, read-only…"                                 | `scenarios/repository-states.spec.ts` › "a repository its configuration no longer declares is kept read-only"                     |
| May not switch enforcement       | "Turning enforcement on/off needs the set-policy permission on this repository." | `scenarios/repository-states.spec.ts` › "a person who may not set policy is told what switching enforcement needs"                |
| Enforcement set by configuration | "Enforced, set by configuration" / "Not enforced, set by configuration"          | `scenarios/repository-states.spec.ts` › "a repository whose configuration enforces policy says so"                                |
| Near its quota                   | "X of Y held — pushes are refused at the limit"                                  | `scenarios/repository-states.spec.ts` › "a repository near its quota warns that pushes are refused at the limit"                  |
| Upstream unreachable             | "Unreachable — serving from cache since…"                                        | `scenarios/repository-states.spec.ts` › "a remote whose upstream failed says it serves from cache"                                |
| Trusting no signer nor key       | "It trusts no signer, so a rule requiring a signature refuses everything…"       | `scenarios/repository-states.spec.ts` › "a repository that names no signer says it trusts none, and what that means"              |
| Trusting signers                 | each identity or workflow, and "identity issued by {issuer}"                     | `scenarios/repository-states.spec.ts` › "a repository names each signer it trusts, with the issuer that vouches for it"           |
| Public keys trusted              | "{n} public keys trusted.", each by its algorithm and fingerprint, to open       | `repository-trust.spec.ts` › "shows each key by its algorithm…"; not seeded end to end                                            |
| A key it cannot read             | "A key Vauban cannot read, declared before keys were checked."                   | `repository-trust.spec.ts` › "shows a key it cannot read…"; not seeded end to end                                                 |
| Trust policy refused             | the server's words, in its own section; the settings stay                        | `repository-trust.spec.ts` › "refuses in its own section…"; not seeded end to end                                                 |
| The preview open                 | "Enforce policy on {repository}?" and what it would refuse                       | `scenarios/enforcement.spec.ts`; `journeys/alex.spec.ts`                                                                          |
| Pulled count unknown             | "How many were pulled in the last 7 days is unknown"                             | not seeded: shown only when the pulls of the refused artefacts cannot be read; walked by hand                                     |
| Enforcing, or stopping           | "Stop enforcing…" and its dialog                                                 | `scenarios/enforcement.spec.ts` (button only)                                                                                     |
| Enforce or stop refused          | the server's words in the dialog                                                 | `scenarios/repository-states.spec.ts` › "enforcing a repository whose configuration took over meanwhile shows the server’s words" |

## Checks

| Check                                                                                  | Result | Note |
| -------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, on the page and in the open preview                      |        |      |
| Whether the repository enforces policy is read as words                                |        |      |
| "Enforce policy…" opens the preview, and focus moves into it                           |        |      |
| The preview's title names the repository                                               |        |      |
| How many would be refused, of how many, and against which advisory set, is read as one |        |      |
| Each rule is read with how many it would refuse                                        |        |      |
| What could not be judged, and would still be served, is read                           |        |      |
| Cancel and Escape close the preview, and focus returns to "Enforce policy…"            |        |      |
| "Adjust policy" is read beside "Enforce policy", and leads to the policies             |        |      |
| On the policies, "Back to the enforcement preview" names the repository and reopens it |        |      |
| A refused enforcement is announced in the preview, and says why                        |        |      |
| Enforcing, or stopping, is announced once, with focus on the button that switches back |        |      |

**Notes**
