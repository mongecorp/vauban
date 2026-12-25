# Manual accessibility pass — Overview

> How the platform is working today, and what changed since yesterday. Copy to
> `overview-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                                                | What the screen shows                                                                                             | Reached by                                                                                                                  |
| -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Not an administrator                                                 | the heading only                                                                                                  | not reachable, by design: the overview, health included, is offered to every principal who holds more than read             |
| Overview unavailable                                                 | the server's words, or "How the platform is working cannot be read for now."                                      | `scenarios/overview-states.spec.ts` › "an overview that cannot be read…"                                                    |
| No feed synced                                                       | "No feed keeps the advisories up to date"                                                                         | `journeys/overview.spec.ts` › "an administrator sees how the platform is working…"                                          |
| A feed or the outbox past its threshold                              | "… past its … threshold" and where to look                                                                        | `scenarios/overview-states.spec.ts` › "a feed a day old…"; "delivery behind past its threshold…"                            |
| Deliveries given up on                                               | "Outbox … behind; N deliveries were given up on: release them by the documentation’s steps…"                             | `scenarios/overview-states.spec.ts` › "a delivery given up on…"                                                             |
| Pulls served without a verdict                                       | "N pulls served without a verdict since yesterday"                                                                | not reachable yet: an enforced pull is no longer served without a verdict on the served build (#655)                        |
| Degraded: pull enforcement                                           | a polite banner, "it is not a policy refusal", "Not now"                                                          | not reachable yet: an enforced pull is no longer served without a verdict on the served build (#655)                        |
| Degraded: advisory feeds, or event delivery                          | a polite banner per layer                                                                                         | `scenarios/overview-states.spec.ts` › "a feed a day old…"; "delivery behind past its threshold…"; "a delivery given up on…" |
| Nothing changed                                                      | "Nothing changed since yesterday."                                                                                | `journeys/overview.spec.ts`                                                                                                 |
| Advisories new in the advisory set                                   | "{n} advisories new in advisory set {set}", leading to Findings, only when that set was committed since yesterday | By hand, with an image pushed after a sync                                                                                  |
| Artefacts became non-compliant, promotions refused, waivers expiring | one line per count, each with where to look                                                                       | `scenarios/overview-states.spec.ts` › "a waiver about to expire…" (waivers expiring)                                        |

## Checks

| Check                                                                                 | Result | Note |
| ------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                     |        |      |
| Each health signal is read as words with its value, never as a colour or a sign alone |        |      |
| A degraded banner is announced politely, once, and "Not now" names what it dismisses  |        |      |
| Each "since yesterday" line is read with its count, and its link names where it leads |        |      |

**Notes**
