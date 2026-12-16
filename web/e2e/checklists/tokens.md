# Manual accessibility pass — Get set up

> The person's tokens: minted, shown once, revoked. Copy to `tokens-YYYY-MM-DD.md`, fill it in,
> commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/settings/tokens`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                              | What the screen shows                                               | Reached by                                                      |
| ---------------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------------- |
| Refused                            | the server's words, or "Your tokens are unavailable for now…"       | not seeded yet                                                  |
| A name refused                     | the rule, beside the name field                                     | `scenarios/token-name.spec.ts`                                  |
| Secret shown once                  | "{name} — shown once, here, now"                                    | `journeys/get-set-up.spec.ts` › "a person gets set up…"         |
| Leaving with a secret shown        | "Leave? The token {name} is shown only here, and leaving loses it." | `scenarios/token-screen.spec.ts`; `journeys/get-set-up.spec.ts` |
| Proof asked                        | "Prove it is you"                                                   | not seeded yet                                                  |
| Registry not named                 | "The operator has not named where registry clients log in."         | not seeded yet                                                  |
| Expired, or expiring within 7 days | "expired {day}" / "expires {day}, within 7 days"                    | `scenarios/token-screen.spec.ts`                                |
| Revoked                            | "revoked {day} · kept for audit"                                    | `journeys/get-set-up.spec.ts`                                   |
| Revocation refused                 | the server's words in the row                                       | not seeded yet                                                  |

## Checks

| Check                                                                                            | Result | Note |
| ------------------------------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                |        |      |
| The expiry is a labelled choice, and its hint is read with it                                    |        |      |
| The secret shown once can be copied by keyboard, and copying is announced                        |        |      |
| Each token's standing is read as words with its day; expiring soon is not said by its sign alone |        |      |

**Notes**
