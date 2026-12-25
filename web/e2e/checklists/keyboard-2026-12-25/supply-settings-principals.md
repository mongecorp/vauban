# Keyboard record: `/supply/settings/principals`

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
main “PrincipalsWho joins the install, and how everyone signs in. ”
input “invitee”
button “Invite”
button “Open sign-up”
button “Require of everyone”
select “AllAccess ended”
button “Issue a password reset link for operator”
button “Reset second factors of operator”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                         |
| ------ | ----------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”            |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                                  |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator”    |
| ok     | End access for lee… · dialog · first button “Cancel” · left it 0× · Esc closes → button “End access for lee…”     |
| ok     | End access for robin… · dialog · first button “Cancel” · left it 0× · Esc closes → button “End access for robin…” |
| ok     | End access for sam… · dialog · first button “Cancel” · left it 0× · Esc closes → button “End access for sam…”     |

## Inline actions (light theme)

| Result | Action → where focus lands |
| ------ | -------------------------- |
| ok     | Invite → button “Invite”   |

**Result:** pass
