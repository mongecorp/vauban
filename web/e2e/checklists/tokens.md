# Manual accessibility pass — Get set up

> The person's tokens: minted, shown once, revoked. Copy to `tokens-YYYY-MM-DD.md`, fill it in,
> commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/settings/tokens`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                       | What the screen shows                                                     | Reached by                                                                                    |
| ------------------------------------------- | ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Refused                                     | the server's words, or "Your tokens are unavailable for now…"             | `scenarios/token-states.spec.ts` › "tokens that cannot be read…"                              |
| A name refused, or already taken            | the server's words beside the name field, which holds the focus           | `scenarios/token-name.spec.ts`                                                                |
| Secret shown once                           | "{name} — shown once, here, now"                                          | `journeys/get-set-up.spec.ts` › "a person gets set up…"                                       |
| Leaving with a secret shown                 | "Leave? The token {name} is shown only here, and leaving loses it."       | `scenarios/token-screen.spec.ts`; `journeys/get-set-up.spec.ts`                               |
| Proof asked                                 | "Prove it is you"                                                         | `scenarios/token-states.spec.ts` › "minting a token more than five minutes after signing in…" |
| Registry not named                          | "The operator has not named where registry clients log in."               | `scenarios/token-states.spec.ts` › "an install that names no public address…"                 |
| Write alone on an image repository          | "docker push also needs read on this repository."                         | `get-set-up.spec.ts`; by hand, ticking write alone on an image repository                     |
| One virtual npm or Maven repository reached | "npm, pnpm and Yarn read through {name}, the one virtual npm repository…" | `scenarios/npm-journeys.spec.ts` › "npm signs in with the .npmrc lines…"                      |
| Several virtual ones reached, or none       | "npm repository" or "Maven repository", each with its kind                | `scenarios/maven-artefacts.spec.ts` › "Get set up offers the Maven repositories…"             |
| A Cargo repository reached                  | "Cargo repository", each with its kind, and its config.toml               | `get-set-up.spec.ts`; by hand, with a Cargo repository declared                               |
| Expired, or expiring within 7 days          | "expired {day}" / "{day}" above "within 7 days"                           | `scenarios/token-screen.spec.ts`                                                              |
| Asked before revoking                       | "Revoke the token {name}?"                                                | `journeys/get-set-up.spec.ts`                                                                 |
| Revoked                                     | "revoked {day}" above "kept for audit", focus on it                       | `journeys/get-set-up.spec.ts`                                                                 |
| Revocation refused                          | toast: "Could not revoke the token {name}." and why                       | `scenarios/token-states.spec.ts` › "revoking a token already revoked elsewhere…"              |

## Checks

| Check                                                                                            | Result | Note |
| ------------------------------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                |        |      |
| The expiry is a labelled choice, and its hint is read with it                                    |        |      |
| The secret shown once can be copied by keyboard, and copying is announced                        |        |      |
| Once the token is created, also after a proof, focus goes to what is said of it                  |        |      |
| Choosing another repository changes the lines below it, and "Copied" is no longer said of them   |        |      |
| Each token's standing is read as words with its day; expiring soon is not said by its sign alone |        |      |
| Nothing about reach is announced on arrival; ticking a box says once what the token will reach   |        |      |
| At 320 px the copy buttons wrap their labels and the page does not scroll sideways               |        |      |

**Notes**
