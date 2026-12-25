# Keyboard record: `/supply`

- **Build:** a7f8d96670e37683468ba2e4518a4a4ed39c6b77
- **Date:** 2026-12-25
- **Walked:** in Chromium, by keyboard alone, in the light and the dark theme

| Check                         | Light | Dark       |
| ----------------------------- | ----- | ---------- |
| Focus order follows the page  | pass  | pass       |
| Visible focus on every stop   | pass  | pass       |
| No focus trap                 | pass  | pass       |
| Every action reachable        | pass  | pass       |
| Focus kept after every action | pass  | not walked |

## Focus order

Walked on an install where Get started is done, so `/supply` answers with the Overview. On an install with nothing set up, it sends the person to Get started instead; that page is recorded in `supply-start.md`.

The same in both themes.

```
a “Vauban”
button “Application: Supply”
a “Supply”
button “Jump to”
button “Signed in as operator”
a “Overview”
a “Artefacts”
a “Find affected”
a “Findings 0 advisories found”
a “Policies”
a “Waivers 0 expiring soon”
a “Repositories”
a “Audit”
a “Settings”
main “Degraded: advisory feeds, for 13 hPulls and pushes are served, and art”
button “Not now”
a “Check the feeds”
a “See them”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                      |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator” |

The Overview showed a degraded feed with its "Not now", "Check the feeds" and "See them"; every stop past the chrome is one of these.

**Result:** pass
