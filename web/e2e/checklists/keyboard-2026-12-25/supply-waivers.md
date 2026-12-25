# Keyboard record: `/supply/waivers`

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

Walked on an install holding one waiver in force, on CVE-2023-42363 for every finding in `sr/app`. Its "Revoke the waiver of CVE-2023-42363 for every finding in sr/app" is reached first after the chrome. "Expires on" is typed in four parts, each a stop.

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
main “Waivers The exceptions in force, those about to expire, and those that”
button “Revoke the waiver of CVE-2023-42363 for every finding in sr/app”
select “Repository (required)”
input “Advisory (required)”
input “Artefact digest (required)”
input “This finding only”
input “Component purl (required)”
textarea “Justification (required)”
input “Expires on (required)”
input “Expires on (required)”
input “Expires on (required)”
input “Expires on (required)”
button “Review”
left the page
```

## Dialogs and menus (light theme)

| Result | Opened by · role · first stop · times focus left it · Esc                                                      |
| ------ | -------------------------------------------------------------------------------------------------------------- |
| ok     | Application: Supply · menu · first a “Supply” · left it 0× · Esc closes → button “Application: Supply”         |
| ok     | Jump to · menu · first a “Overview” · left it 0× · Esc closes → button “Jump to”                               |
| ok     | Signed in as operator · menu · first a “Get set up” · left it 0× · Esc closes → button “Signed in as operator” |

## Inline actions (light theme)

| Result | Action → where focus lands · what is said                                                                                         |
| ------ | --------------------------------------------------------------------------------------------------------------------------------- |
| ok     | Review → input “Advisory (required)”                                                                                              |
| ok     | Revoke the waiver of CVE-2023-42363 for every finding in sr/app → h2 “In force” · says "The waiver of CVE-2023-42363 is revoked." |

On a7f8d966, revoking the waiver left focus on the page itself and said nothing; filed as #1663 and fixed by #1666, walked again here.

**Result:** pass
