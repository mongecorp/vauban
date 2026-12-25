# Keyboard record: `/supply/audit`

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
main “Audit Who did what, on whose authority, and how it ended. Ac”
input “audit-actor”
select “Anyreadwritepromoteadministerwaiveset_policy”
select “AnyPermittedDenied”
input “audit-target”
input “audit-from”
input “audit-from”
input “audit-from”
input “audit-from”
input “audit-to”
input “audit-to”
input “audit-to”
input “audit-to”
button “Filter”
button “Clear”
a “Export as CSV”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                      |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator” |

## Inline actions (light theme)

| Result | Action → where focus lands |
| ------ | -------------------------- |
| ok     | Filter → button “Filter”   |
| ok     | Clear → button “Clear”     |

**Result:** pass
