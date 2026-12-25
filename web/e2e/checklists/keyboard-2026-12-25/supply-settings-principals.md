# Keyboard record: `/supply/settings/principals`

- **Build:** 76cb0369e323d04bc6d4eecf4192079c9ef771fc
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

| Result | Action → where focus lands · what is said                                                                              |
| ------ | ---------------------------------------------------------------------------------------------------------------------- |
| ok     | Invite → button “Invite”                                                                                               |
| ok     | Issue a password reset link for robin → button “Issue a password reset link for robin” · nothing said                  |
| ok     | Withdraw the invitation for pat → h2 “Invitations” · says "pat’s invitation is withdrawn."                             |
| ok     | Withdraw the reset link for robin → h2 “Password resets” · says "robin’s reset link is withdrawn."                     |
| ok     | Decline lee → h2 “Sign-up” · says "lee’s request is declined."                                                         |
| ok     | Reset second factors of robin → button “Reset second factors of robin” · says "The second factors of robin are reset." |
| ok     | Close sign-up → button “Open sign-up” · nothing said                                                                   |
| ok     | Require of everyone → button “Leave to each” · nothing said                                                            |

"Approve <name>" moves focus to the next request's Approve, or to the "Sign-up" heading when none is left, then "<name> is approved." is said once. Issuing a reset link keeps focus on its button, as "Invite" does, and the link is shown under "Password resets" without being said.

On a7f8d966, "Withdraw the invitation", "Withdraw the reset link" and "Decline" left focus on the page itself and said nothing; filed as #1663 and fixed by #1666, walked again here.

**Result:** pass
