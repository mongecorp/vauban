# Manual accessibility pass — Enforcement preview

> The screen Alex's journey decides on: a repository's page, and the preview its "Enforce
> policy…" opens. Copy to `enforcement-preview-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screens:** `/supply/repositories/{name}`, and its enforcement preview
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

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

**Notes**
