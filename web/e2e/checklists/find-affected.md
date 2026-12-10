# Manual accessibility pass — Find affected

> The screens Robin's journey walks: `/supply/affected`, `/supply/affected/{id}`, and the
> artefact it leads to. Copy to `find-affected-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what these screens ask beyond it.

- **Screens:** `/supply/affected`, `/supply/affected/CVE-…`, `/supply/artefacts/sha256:…`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

| Check                                                                                     | Result | Note |
| ----------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, on each of the three screens                                |        |      |
| The advisory id field is labelled, and Enter in it asks the question                      |        |      |
| The answer's heading names the id asked about                                             |        |      |
| Affected, Undetermined and Unaffected are headings, each announced with its count         |        |      |
| A withdrawn record is announced as withdrawn, in words                                    |        |      |
| A released artefact is announced as released, in words, never by colour or position alone |        |      |
| Each undetermined cause is read as words, its count with it                               |        |      |
| Show more is reachable by keyboard, and the rows it adds are reached next, not focus lost |        |      |
| An id no feed knows is announced as such, not as an empty page                            |        |      |
| A refusal (not an administrator) is announced, and says why                               |        |      |
| Each artefact link names where it leads (its digest), and opens the artefact's page       |        |      |

**Notes**
