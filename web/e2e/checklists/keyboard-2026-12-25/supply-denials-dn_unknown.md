# Keyboard record: `/supply/denials/dn_unknown`

- **Build:** a7f8d96670e37683468ba2e4518a4a4ed39c6b77
- **Date:** 2026-12-25
- **Walked:** in Chromium, by keyboard alone, in the light and the dark theme

| Check                        | Light | Dark |
| ---------------------------- | ----- | ---- |
| Focus order follows the page | pass  | pass |
| Visible focus on every stop  | pass  | pass |
| No focus trap                | pass  | pass |
| Every action reachable       | pass  | pass |

## Focus order

The same in both themes.

```
a “Vauban”
button “Application: Supply”
a “Supply”
button “Jump to”
button “Signed in as operator”
a “Get started 0 of 5 steps done”
a “Overview”
a “Artefacts”
a “Find affected”
a “Findings 0 advisories found”
a “Policies”
a “Waivers 0 expiring soon”
a “Repositories”
a “Audit”
a “Settings”
main “Refused by policydn_unknown No denial you may read is known ”
button “Copy error code”
a “Artefacts”
left the page
```

This route answers an address nothing is held at, so its dialogs and actions were walked on a chart refused because its components are not known: `/supply/denials/dn_01a2ad2987f37013b6da6aff6a0c7a4e`.

The refused chart's denial was also walked by Tab in both themes: `Refused by policy`, its reference, the artefact's digest and its advisory set are reached in that order, focus is shown at each, and no waiver is offered, as the rule names no advisory. A waiver asked from an advisory's denial was not reached.

**Result:** pass
