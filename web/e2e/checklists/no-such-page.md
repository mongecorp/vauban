# Manual accessibility pass — No such page

> An address the SPA does not know. Copy to `no-such-page-YYYY-MM-DD.md`, fill it in, commit it,
> as `TEMPLATE.md` says; the checks below add what this screen asks beyond it.

- **Screens:** `/supply/no-such-page`, any unknown address
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State      | What the screen shows                            | Reached by                                            |
| ---------- | ------------------------------------------------ | ----------------------------------------------------- |
| Signed in  | "Nothing is at {address}." and a way to Overview | `scenarios/unknown-address.spec.ts` › "signed in, …"  |
| Signed out | the same, with a way to sign in                  | `scenarios/unknown-address.spec.ts` › "signed out, …" |

## Checks

| Check                                                                   | Result | Note |
| ----------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                       |        |      |
| The heading says there is no such page, and the address is read in full |        |      |
| The way on is a link that names where it leads                          |        |      |

**Notes**
