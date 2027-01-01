# Manual accessibility pass — `<screen>`

> Copy to `<screen>-YYYY-MM-DD.md`, fill it in, commit it. AXE covers what a machine can see;
> this covers what it cannot. Conformance under EN 301 549 is a claim that must be evidenced.

- **Screen:** `<route>`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                                | What the screen shows                  | Reached by                                         |
| ------------------------------------ | -------------------------------------- | -------------------------------------------------- |
| `<a state other than the happy one>` | `<what the screen says, in its words>` | `<spec › test that reaches it>`, or not seeded yet |

## Checks

| Check                                                                                                   | Result | Note |
| ------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Tab order follows reading order, no traps                                                               |        |      |
| Every control reachable and operable by keyboard alone                                                  |        |      |
| Focus visible on every control, against both themes                                                     |        |      |
| Every field has a programmatic label, not a placeholder                                                 |        |      |
| A form’s button keeps the focus while sent, and is said to be busy                                      |        |      |
| Errors announced, and associated with their field                                                       |        |      |
| Screen reader announces the verdict state as text, never colour alone                                   |        |      |
| A verdict is announced with its advisory-set version                                                    |        |      |
| A denial announces all five of its fields                                                               |        |      |
| Live regions announce updates once, not on every poll                                                   |        |      |
| What a toast says is seen and announced wherever the page is scrolled, and a refusal stays until closed |        |      |
| Zoom to 200% loses no content or function                                                               |        |      |
| A dialog at 320 × 568 px scrolls, and keeps its buttons in view                                         |        |      |

**Notes**
