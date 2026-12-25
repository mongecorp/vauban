# Keyboard record: `/supply/settings/tokens`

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
a “Settings”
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
main “Get set up Create a token, copy the login that uses it, and ”
input “token-name”
select “30 days90 days180 days365 days”
button “Create token”
button “Copy the docker login command”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                                                                                      |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”                                                                         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                                                                                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator”                                                                 |
| ok     | Revoke journeys-207161b2-2db4-47fb-aeaf-2e85ed5283c2… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Revoke journeys-207161b2-2db4-47fb-aeaf-2e85ed5283” |
| ok     | Revoke laptop-my2y3g0z… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Revoke laptop-my2y3g0z…”                                                          |
| ok     | Revoke journeys-495b23b6-0589-435b-854a-4dd9d6b4eb85… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Revoke journeys-495b23b6-0589-435b-854a-4dd9d6b4eb” |
| ok     | Revoke journeys-afd14f86-42ee-4bd5-9930-cd07a3bd672f… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Revoke journeys-afd14f86-42ee-4bd5-9930-cd07a3bd67” |

## Inline actions (light theme)

| Result | Action → where focus lands                                             |
| ------ | ---------------------------------------------------------------------- |
| ok     | Create token → button “Create token”                                   |
| ok     | Copy the docker login command → button “Copy the docker login command” |

**Result:** pass
