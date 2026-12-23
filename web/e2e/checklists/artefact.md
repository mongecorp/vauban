# Manual accessibility pass — Artefact

> One artefact: its composition, verdicts, findings, waivers and promotion. Copy to
> `artefact-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/artefacts/sha256:…`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                           | What the screen shows                                                                                                                                 | Reached by                                                                                                                            |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Unknown digest                                  | "No artefact you may read is known under this name."                                                                                                  | `a11y/routes.spec.ts` › /supply/artefacts/sha256:000… (opened, state not asserted)                                                    |
| Unavailable                                     | "The artefact cannot be read for now. Try again in a moment."                                                                                         | `scenarios/artefact-states.spec.ts` › "an artefact that cannot be read is said to be unavailable for now"                             |
| Composition unknown                             | "Composition unknown"                                                                                                                                 | `scenarios/judged-before-pull.spec.ts` › "an artefact of unknown composition…" (reached, not asserted)                                |
| Composition partial, or not recorded yet        | "Composition partial · N components read" / "Composition not recorded yet"                                                                            | `scenarios/artefact-states.spec.ts` › "…package database could be read only in part…"; "…composition work has not recorded yet…"      |
| Compliant                                       | "Compliant", as of an advisory set and a policy version                                                                                               | `scenarios/judged-before-pull.spec.ts`; `scenarios/feed-sync.spec.ts`                                                                 |
| Non-compliant                                   | "Non-compliant" and the rule that refuses it                                                                                                          | `scenarios/feed-sync.spec.ts` › "a feed sync that adds a finding…"                                                                    |
| Not evaluated                                   | "Not evaluated because its composition is unknown… This is not a policy refusal."                                                                     | `scenarios/artefact-states.spec.ts` › "an artefact of unknown composition, where no rule asks for a known one…"                       |
| Pending                                         | "Pending"                                                                                                                                             | transient in `scenarios/feed-sync.spec.ts` (not asserted)                                                                             |
| No finding, or no fix known                     | "No known advisory affects it" / "No fixed version is known yet"                                                                                      | `scenarios/artefact-states.spec.ts` › "an artefact no advisory affects…"; "a finding no version fixes yet…"                           |
| No waiver                                       | "No waiver covers it."                                                                                                                                | `scenarios/waivers.spec.ts`                                                                                                           |
| Nowhere to promote, or promotion refused        | "Nowhere you may promote into." / "Promotion into X would be refused by rule …"                                                                       | `scenarios/artefact-states.spec.ts` › "an artefact held where nothing may be promoted into…"; "a promotion that policy would refuse…" |
| Promotable only into repositories not immutable | "Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable." | `scenarios/artefact-states.spec.ts` › "an artefact whose only promotion would go into a repository not declared immutable…"           |
| Signatures not read yet                         | "Signatures are not read yet. Nothing is claimed until they are."                                                                                     | `artefact.spec.ts`; not seeded end to end                                                                                             |
| Signatures never read                           | "Vauban does not read signatures for this kind of artefact."                                                                                          | `scenarios/npm-journeys.spec.ts` › "a published version says Vauban does not read signatures…"                                        |
| Unsigned                                        | "No signature is attached to this digest.", and nothing more under each verdict                                                                       | `artefact.spec.ts`; by hand, on an image pushed unsigned                                                                              |
| Signed, keyless                                 | "Signed by …, identity issued by …", when logged, and with what proof                                                                                 | `artefact.spec.ts`; by hand, on an image signed with cosign                                                                           |
| Signed with a key                               | "Signed with a key, {algorithm} {fingerprint}."                                                                                                       | `artefact.spec.ts`; by hand, on an image signed with a declared key                                                                   |
| A signature not verified                        | "Not verified: {why}"                                                                                                                                 | `artefact.spec.ts`; not seeded end to end                                                                                             |
| Trusted or not, per repository                  | "{repository} trusts its signer, …" / "… trusts none of its signers." under each verdict                                                              | `artefact.spec.ts`; by hand, with a trust policy declared                                                                             |
| Trusted through its index                       | "{repository} trusts the signer of the index sha256:… that lists it, …" / "… the key that signed the index sha256:… that lists it, …"                 | `artefact.spec.ts`; by hand, on a platform image of a multi-arch index signed as a whole                                              |
| Provenance not read yet                         | "Provenance is not read yet. Nothing is claimed until it is."                                                                                         | `artefact.spec.ts`; not seeded end to end                                                                                             |
| Provenance never read                           | "Vauban does not read provenance for this kind of artefact."                                                                                          | `scenarios/npm-journeys.spec.ts` › "a published version says Vauban does not read provenance…"                                        |
| No provenance attached                          | "No provenance attestation is attached to this digest."                                                                                               | `scenarios/provenance-states.spec.ts` › "an image pushed with no provenance says none is attached…"                                   |
| Provenance that verifies                        | "Built by …", "From …", "Its attestation verifies, signed by …"                                                                                       | `scenarios/provenance-states.spec.ts` › "an image whose provenance verifies says who built it…"                                       |
| Provenance not verified                         | "Not verified: {why} What it states is kept as stated until it verifies."                                                                             | `scenarios/provenance-states.spec.ts` › "a provenance changed after it was signed says it is not verified…"                           |
| An npm version                                  | "@acme/ui@2.3.1", "npm package tarball", and no Promotion section                                                                                     | `scenarios/npm-journeys.spec.ts` › "a published version is listed and titled…"                                                        |
| A Maven release                                 | "com.acme:billing-core:2.4.0", "Maven archive", and no Promotion section                                                                              | `scenarios/maven-artefacts.spec.ts` › "a deployed release is listed and titled…"                                                      |
| A Maven release that holds only a pom           | "Maven pom", "It holds only a pom, so there is nothing to judge: …", and no facet                                                                     | `scenarios/maven-artefacts.spec.ts` › "a release that holds only a pom…"                                                              |

## Checks

| Check                                                                                      | Result | Note |
| ------------------------------------------------------------------------------------------ | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                          |        |      |
| Each repository's verdict is read as words with its advisory set and policy version        |        |      |
| Not evaluated is read as not a refusal                                                     |        |      |
| Composition quality is read as words, and what could not be read is listed                 |        |      |
| The promotion dialog takes focus, says what would refuse it, and gives focus back on close |        |      |

**Notes**
