# The screen-reader pass, for a release

A person walks five screens of the release candidate with two screen readers, and records what
each announces in a copy of `screen-reader-TEMPLATE.md`. AXE and the scenarios check what a
machine can see. This pass checks what a person hears.

## Before you start

- **Install:** the release candidate, served as it ships: the SPA's image behind the edge, with
  `serve` and `work`. The build is what `git describe` names on the candidate's commit.
- **Accounts:** an administrator, and a principal who may push and pull in one repository that
  enforces policy. Neither is the bootstrap principal.
- **Pairs:** NVDA, latest, with Firefox, latest, on Windows; and VoiceOver with Safari, both
  current, on macOS. Walk every screen with both pairs. Each pair gets its own record.
- **Settings:** default verbosity and speech rate. Turn off any browser extension. Leave zoom at
  100% for this pass; the keyboard pass (#628) covers 200%.
- **Record:** copy `screen-reader-TEMPLATE.md` to `screen-reader-<pair>-YYYY-MM-DD.md`, where
  pair is `nvda-firefox` or `voiceover-safari`. Write what you **heard**, word for word where it
  matters, not what you expected.

## Keys

| To                              | NVDA + Firefox                    | VoiceOver + Safari           |
| ------------------------------- | --------------------------------- | ---------------------------- |
| Read from here                  | NVDA+↓                            | VO+A                         |
| Next or previous heading        | H / Shift+H                       | VO+Cmd+H / VO+Cmd+Shift+H    |
| List headings, landmarks, links | NVDA+F7                           | VO+U, then ← → for the rotor |
| Next form field                 | F / Tab                           | VO+Cmd+J / Tab               |
| Activate                        | Enter or Space                    | VO+Space                     |
| Type into a field               | Enter on it (focus mode), Esc out | Tab to it, then type         |
| Read the current element again  | NVDA+Tab                          | VO+F3                        |

VO is Control+Option. NVDA is Insert, or Caps Lock in the laptop layout.

## The walk

For each screen, read its States table in the screen's checklist. Reach each state that table
names, by the way it gives, or by hand on the candidate. Then record four things:

- **Name:** what the page, each heading, landmark, control and field is called when it is
  reached.
- **Role:** what it is said to be: heading level, button, link, checkbox, dialog, table, alert,
  status.
- **State:** pressed, expanded, checked, invalid, required, disabled, current page. Note a
  verdict, a step or a standing that is said only by a colour or a sign.
- **Live updates:** what is announced without moving there, such as a refusal, "Waiver
  granted." or a preview refining. Note whether it is said once, said on every poll, or not
  said at all.

### 1. Sign in (`/login`, then the second step). Checklist: `sign-in.md`

1. Load `/login` signed out. Read the page from the top.
2. Sign in with a wrong password. Listen for the refusal **without moving to it**.
3. Toggle the password reveal by keyboard. Listen for its name and pressed state.
4. Sign in as a principal with a second factor. On "Finish signing in", reach each way to finish
   in turn. Enter a wrong code, and listen for the refusal read with its field.

### 2. Get started (`/supply/start`). Checklist: `get-started.md`

1. As the administrator, on an install with steps left, read the page.
2. Listen for the progress as "N of 5", and the rail's entry saying the same.
3. For each step, listen for whether it is done, in words.
4. Copy a command by keyboard, and listen for the copy being announced.

### 3. An artefact (`/supply/artefacts/sha256:…`). Checklist: `artefact.md`

1. Open an artefact held in the enforcing repository that is compliant, then one that is
   non-compliant, then one whose composition is unknown.
2. For each, listen for the verdict in words, its advisory set and policy version, and, when
   non-compliant, the rule that refuses it.
3. Listen for "Not evaluated" being said as **not** a refusal.
4. Open the promotion dialog, if offered. Listen for focus moving into it and returning on
   close.

### 4. A denial (`/supply/denials/dn_…`). Checklist: `denial.md`

1. Pull a non-compliant artefact from the enforcing repository, and open the address the
   refusal gives.
2. Listen for the heading "Refused by policy", then the reference, then whether the refusal
   still stands.
3. Listen for the rule, its author and when it was set, as one fact; the advisory with its
   severity in words; and the component and where it was found, in full.
4. As a principal who may waive, fill the waiver form by keyboard. Leave the justification
   empty first, and listen for the refusal. Then grant, and listen for "Waiver granted." said
   once.

### 5. Policies (`/supply/policies`). Checklist: `policies.md`

1. As the administrator, read the policy in force.
2. Draft a rule that cannot be read. Listen for the refusal, and for your text being kept.
3. Draft a rule that would refuse some artefacts. Open the save dialog and listen for focus
   moving in, the counts read as one sentence, and any refinement said politely, not on every
   read.
4. Cancel, and listen for focus returning where it was.

## After

- File every failure as an issue, worded as the behaviour heard, with its owner and a link to
  the record. A failure on one pair only names that pair.
- Commit both records in one pull request that refers to the release's issue.
