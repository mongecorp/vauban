# Keyboard record: `/supply/settings/principals`

- **Build:** a7f8d96670e37683468ba2e4518a4a4ed39c6b77
- **Date:** 2026-12-25
- **Walked:** in Chromium, by keyboard alone, in the light and the dark theme

| Check                         | Light | Dark       |
| ----------------------------- | ----- | ---------- |
| Focus order follows the page  | pass  | pass       |
| Visible focus on every stop   | pass  | pass       |
| No focus trap                 | pass  | pass       |
| Every action reachable        | pass  | pass       |
| Focus kept after every action | fail  | not walked |

## Focus order

Walked with one of each row waiting: an invitation for `pat`, a reset link for `robin`, a sign-up request from `lee`, and `sam`'s access ended.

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
main “PrincipalsWho joins the install, and how everyone signs in. Invitation”
input “Name of the person to invite”
button “Invite”
button “Withdraw the invitation for pat”
button “Withdraw the reset link for robin”
button “Close sign-up”
button “Approve lee”
button “Decline lee”
button “Require of everyone”
select “Show”
button “Issue a password reset link for operator”
button “Reset second factors of operator”
button “Issue a password reset link for robin”
button “Reset second factors of robin”
button “End access for robin…”
button “Reset second factors of sam”
button “Restore access for sam…”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                             |
| ------ | --------------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”                |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                                      |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator”        |
| ok     | End access for robin… · dialog · first button “Cancel” · left it 0× · Esc closes → button “End access for robin…”     |
| ok     | Restore access for sam… · dialog · first button “Cancel” · left it 0× · Esc closes → button “Restore access for sam…” |

## Inline actions (light theme)

| Result | Action → where focus lands · what is said            |
| ------ | ---------------------------------------------------- |
| ok     | Invite → button “Invite”                             |
| FAIL   | Withdraw the invitation for pat → (page) · said []   |
| FAIL   | Withdraw the reset link for robin → (page) · said [] |
| FAIL   | Decline lee → (page) · said []                       |

"Approve <name>" was walked apart: focus moves to the next request's Approve, or to the "Sign-up" heading when none is left, then "<name> is approved." is said once.

**Failure:** "Withdraw the invitation for pat", "Withdraw the reset link for robin" and "Decline lee" each do what they say and remove their row, and focus falls back to the page itself: the next Tab starts over at the top, and nothing is said.

**Result:** fail
