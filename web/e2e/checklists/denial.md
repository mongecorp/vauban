# Manual accessibility pass — Denial

> The screen Jordan's journey walks: `/supply/denials/{reference}`, reached from the address a
> refused pull answers with. Copy to `denial-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/denials/dn_…`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                 | What the screen shows                                                                                                                                                                              | Reached by                                                                                                                            |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Unknown reference                     | the server's words, and "Look the artefact up in Artefacts…"                                                                                                                                       | `a11y/routes.spec.ts` › /supply/denials/dn_unknown (opened, state not asserted)                                                       |
| The refusal stands                    | "This refusal still stands."                                                                                                                                                                       | `journeys/jordan.spec.ts`; `scenarios/denial-states.spec.ts` › "a refusal says that it still stands though nothing was judged again…" |
| Superseded                            | "Superseded: against advisory set N the artefact is now {verdict}." and "This refusal no longer stands: there is nothing to clear."                                                                | `scenarios/denial-states.spec.ts` › "a refusal the policy no longer makes…"                                                           |
| Composition supplied                  | "Supplied as an SBOM, signed by …" / "…signed with a key, …" under Composition                                                                                                                     | `denial.spec.ts`; `scenarios/supplied-sbom.spec.ts` (with a key)                                                                      |
| No verdict now                        | "No verdict is held for this artefact now."                                                                                                                                                        | `scenarios/denial-states.spec.ts` › "a refusal whose artefact is no longer held…"                                                     |
| Refused by a score                    | "Finding: {advisory} ({severity}, CVSS base score 9.8)", or "(CVSS base score 9.8)" without a severity                                                                                             | `denial.spec.ts`; by hand, a pull refused by a score rule                                                                             |
| Refused on a version not compared     | "The version of {component} could not be compared with {advisory}, so it may be affected." and "That version fixes {advisory}." without "upgrading clears this refusal"                            | `denial.spec.ts`                                                                                                                      |
| A fix known                           | "Upgrade {component} to {fixed}"                                                                                                                                                                   | `journeys/jordan.spec.ts`                                                                                                             |
| No fix known                          | "No fixed version of {component} is known yet."                                                                                                                                                    | `scenarios/denial-states.spec.ts` › "a refusal whose finding no version fixes…"                                                       |
| Composition could not be read         | "Its composition could not be read in full."                                                                                                                                                       | `scenarios/denial-states.spec.ts` › "a refusal because the composition could not be read…"                                            |
| Unsigned                              | "It is unsigned.", "Signing reads the image first, so it cannot be signed here: sign it … then promote it to {repository}.", and "What {repository} trusts"                                        | by hand: a pull refused by a rule requiring a signature, of what nobody signed                                                        |
| Signed by an untrusted signer         | "It is signed only by {identity}, identity issued by {issuer}, …"                                                                                                                                  | by hand: a pull refused by a rule requiring a signature, of what a stranger signed                                                    |
| Refused before keys were verified     | "It was refused when Vauban did not verify signatures made with a key." and "Vauban does now: pull it again."                                                                                      | by hand: a denial kept from before Vauban verified signatures made with a key                                                         |
| Signed with a key not trusted         | "It is signed only with a key {repository} does not trust."                                                                                                                                        | by hand: a pull signed with a key no trust names                                                                                      |
| A key still being checked             | "… has just declared a key, … still under way." and "Retry shortly."                                                                                                                               | by hand: a pull right after a key is declared                                                                                         |
| Signed with an algorithm not accepted | "It is signed with {algorithm}, which {repository} does not accept.", or the same of its log                                                                                                       | by hand: a pull signed with ECDSA P-256 where the trust's `algorithms` leaves it out                                                  |
| Its algorithm not read yet            | "Which algorithm its signature was made with is not read yet."                                                                                                                                     | by hand: such a pull right after an upgrade from a release that kept no algorithm                                                     |
| Provenance refused                    | one of five: never read, none attached, not verified, untrusted signer, built elsewhere                                                                                                            | by hand: a pull refused by a rule requiring provenance                                                                                |
| Licence refused                       | one of three: "… is licensed under {expression}, which … does not allow.", "Vauban could not determine the licence of …", or, for a denial kept before, "… was refused by …’s policy on licences." | by hand: a pull refused by a licence rule                                                                                             |
| Too old                               | "It is older than {repository} allows."                                                                                                                                                            | by hand: a pull refused by an age rule                                                                                                |
| Advisory data too old                 | "It was judged against advisory data older than {repository} allows: …"                                                                                                                            | by hand: a pull judged while the feeds are stale                                                                                      |
| A kind not known                      | "Refused by rule {rule}." alone                                                                                                                                                                    | by hand: a denial kept before its kind was recorded                                                                                   |
| No waiver can clear it                | no waiver route; "Or whoever may set the policy of {repository} can change it."                                                                                                                    | `scenarios/denial-states.spec.ts` › "a refusal no waiver can clear leads only…"                                                       |
| May not waive                         | "A waiver can be granted by anyone who may waive in {repository}."                                                                                                                                 | `scenarios/denial-states.spec.ts` › "a person who may not waive a finding…"                                                           |
| An expiry past the latest day         | "Choose YYYY-MM-DD or earlier." by "Expires on", at Review                                                                                                                                         | `scenarios/denial-states.spec.ts` › "an expiry past the latest day…"                                                                  |
| Waived                                | "Waiver granted."                                                                                                                                                                                  | `journeys/jordan.spec.ts`                                                                                                             |

## Checks

| Check                                                                                    | Result | Note |
| ---------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`                                                             |        |      |
| The heading says the pull was refused by policy, and the reference is read after it      |        |      |
| Whether the refusal still stands is read as words, never by colour alone                 |        |      |
| The rule, its author and when it was set are read together, as one fact                  |        |      |
| The advisory is read with its severity, in words                                         |        |      |
| The component and where it was found are read in full, not cut                           |        |      |
| The waiver form's fields are labelled, and say they are required                         |        |      |
| The latest day a waiver may last to is read with "Expires on", before a date is chosen   |        |      |
| An expiry past that day is refused at Review, read with its field, which takes the focus |        |      |
| A waiver refused (no justification, an expiry already past) is announced, and why        |        |      |
| "Waiver granted." is announced once, and focus is not lost when the form leaves          |        |      |
| A principal who may not waive sees no form, and nothing says it is missing               |        |      |
| A signature refusal names the untrusted signer in full, and its issuer, not cut          |        |      |

**Notes**
