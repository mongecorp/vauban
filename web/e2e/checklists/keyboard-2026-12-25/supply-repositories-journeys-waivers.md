# Keyboard record: `/supply/repositories/journeys/waivers`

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
a “Repositories”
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
main “journeys/waivers No repository you may read is declared as j”
left the page
```

Nothing is reached past the page's chrome: the install walked held nothing for this page to show.

This route answers an address nothing is held at, so its dialogs and actions were walked on a repository held: `/supply/repositories/sr/app`.

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                      |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator” |
| ok     | Enforce policy… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Enforce policy…”          |

**Result:** pass
