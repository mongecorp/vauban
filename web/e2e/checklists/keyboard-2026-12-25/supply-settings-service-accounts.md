# Keyboard record: `/supply/settings/service-accounts`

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

Walked with one service account, `ci`, holding one token, `deploy`.

The same in both themes.

```
a “Vauban”
button “Application: Supply”
a “Supply”
a “Settings”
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
main “Service accounts Principals that hold grants and tokens for automation”
input “Name (required)”
button “Create service account”
button “Issue a token to ci”
button “Revoke deploy…”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                      |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator” |
| ok     | Revoke deploy… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Revoke deploy…”            |

## Inline actions (light theme)

| Result | Action → where focus lands · what is said                                                                                              |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| ok     | Create service account → button “Create service account”                                                                               |
| ok     | Revoke deploy…, then Revoke → span “revoked 2026-12-25 · kept for audit · everything ci is granted” · said ["status: Revoked deploy."] |

Issuing a token, walked by keyboard: "Issue a token to ci" opens the form with focus in "Token name (required)", then "Expires (required)", "Issue token" and "Cancel". Cancel returns focus to "Issue a token to ci". Issuing moves focus to "ci / deploy — shown once, here, now", with the token and "Copy the token" after it, and leaving the page asks first.

**Result:** pass
