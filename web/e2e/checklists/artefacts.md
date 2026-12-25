# Manual accessibility pass — Artefacts

> What the install holds, newest push first, narrowed by its filters. Copy to
> `artefacts-YYYY-MM-DD.md`, fill it in, commit it, as `TEMPLATE.md` says; the checks below add
> what this screen asks beyond it.

- **Screen:** `/supply/artefacts`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                       | What the screen shows                                                                                                                                              | Reached by                                                                                                                   |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| Not served                                  | "This install serves no artefacts."                                                                                                                                | not reachable, by design: the home offers it to every signed-in principal                                                    |
| Loading                                     | skeleton rows, hidden from assistive technology                                                                                                                    | every visit (not asserted)                                                                                                   |
| Refused                                     | the server's words, or "Artefacts cannot be read for now…"                                                                                                         | `artefacts.spec.ts` › "shows the server’s words for a refusal that names no filter"                                          |
| A filter the list doesn’t have              | "This address asks for a filter the list doesn’t have: verdict “foo”." and "Clear verdict"; no "Showing …"                                                         | `scenarios/artefacts-states.spec.ts` › "an address asking for a filter the list does not have…"                              |
| Nothing pushed yet, Get started offered     | "Nothing you may read has been pushed yet. Log in, then push an image:"                                                                                            | by hand, as an install administrator                                                                                         |
| Nothing pushed yet, Get started not offered | "Nothing you may read has been pushed yet.", no push command, and "Get set up shows how to point Docker, npm and Maven at Vauban." where the session offers tokens | `scenarios/artefacts-states.spec.ts` › "a person who may read nothing…"                                                      |
| Nothing in this page, more to come          | "None found in what was read so far; more may follow."                                                                                                             | not seeded: a narrowed list reads 200 placements before it answers, so it needs more than 200 artefacts held; walked by hand |
| No match                                    | "No artefact matches these filters." and a button per filter                                                                                                       | `journeys/artefacts.spec.ts` › "a person whose filters match nothing…"                                                       |
| Narrowed                                    | "Showing artefacts pending, newest push first."                                                                                                                    | `journeys/artefacts.spec.ts` › "a person narrows the list…"                                                                  |
| Some left out, not judged yet               | "3 artefacts not judged yet are left out of this page. Narrow to Pending to see them."                                                                             | `artefacts.spec.ts`; transient end to end, as reading the page asks for their verdicts                                       |
| Narrowed to npm                             | "Showing artefacts from npm, newest push first.", kept when reloaded                                                                                               | `scenarios/npm-journeys.spec.ts` › "a person narrows the artefacts to npm…"                                                  |
| Narrowed to signed                          | "Showing artefacts with a signature that verifies, newest push first."                                                                                             | `artefacts.spec.ts`; by hand, with an image signed                                                                           |
| Each verdict in a row                       | Compliant / Non-compliant / Not evaluated / Pending                                                                                                                | `scenarios/artefacts-states.spec.ts` › "each row says its verdict in words…" (compliant, non-compliant, pending)             |
| Components not compared                     | "61 not compared" under the row’s verdict                                                                                                                          | `scenarios/components-not-compared.spec.ts` › "the artefacts list says how many components…"                                 |
| An image, a multi-arch image                | "OCI manifest", "OCI index" after the digest                                                                                                                       | `scenarios/artefacts-states.spec.ts` › "each row says what kind of artefact it is…"                                          |
| An npm version                              | "@acme/ui@2.3.1" with its dist-tags, then "npm package tarball · in npm-released"                                                                                  | `scenarios/npm-journeys.spec.ts` › "a published version is listed and titled…"                                               |
| A Maven release                             | "com.acme:billing-core:2.4.0", then "Maven archive · in maven-releases"                                                                                            | `scenarios/maven-artefacts.spec.ts` › "a deployed release is listed and titled…"                                             |
| A Maven release that holds only a pom       | "Nothing to judge — it holds only a pom", never a verdict                                                                                                          | `scenarios/maven-artefacts.spec.ts` › "a release that holds only a pom…"                                                     |
| A referrer listed                           | "Refers to team/app:1.0, as `application/vnd.example.release-notes`", the subject a link to its own page                                                           | `scenarios/artefacts-states.spec.ts` › "a referrer judged on its own is listed…"                                             |

## Checks

| Check                                                                                                             | Result | Note                             |
| ----------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------- |
| Every check in `TEMPLATE.md`, in each state above                                                                 |        |                                  |
| Each filter is labelled, and what the list now shows is read after a change                                       |        |                                  |
| After Narrow to Pending or Clear verdict, the new sentence is read once, focus on it, never at the top            |        |                                  |
| Opening an address with a filter the list doesn’t have, and clearing it, says only the sentence that ends up true |        |                                  |
| Each row's verdict is read as words, never by colour alone                                                        |        |                                  |
| "Show more" is reachable, and the rows it adds are reached next, focus not lost                                   |        |                                  |
| From 320 px wide, a long name wraps in its cell and its link works along it, the date and verdict under it        |        | `scenarios/narrow-lists.spec.ts` |

**Notes**
