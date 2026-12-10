# Manual accessibility pass — Denial

> The screen Jordan's journey walks: `/supply/denials/{reference}`, reached from the address a
> refused pull answers with. Copy to `denial-YYYY-MM-DD.md`, fill it in, commit it, as
> `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screen:** `/supply/denials/dn_…`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

| Check                                                                                       | Result | Note |
| ------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`                                                                |        |      |
| The heading says the pull was refused by policy, and the reference is read after it         |        |      |
| Whether the refusal still stands is read as words, never by colour alone                    |        |      |
| The rule, its author and when it was set are read together, as one fact                     |        |      |
| The advisory is read with its severity, in words                                            |        |      |
| The component and where it was found are read in full, not cut                              |        |      |
| The waiver form's fields are labelled, and say they are required                            |        |      |
| A waiver refused (no justification, an expiry past or beyond the cap) is announced, and why |        |      |
| "Waiver granted." is announced once, and focus is not lost when the form leaves             |        |      |
| A principal who may not waive sees no form, and nothing says it is missing                  |        |      |

**Notes**
