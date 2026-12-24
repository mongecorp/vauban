# e2e/checklists/

The manual accessibility pass, one checklist per screen, from `TEMPLATE.md`. Each names the
screen's states other than the happy one, and the spec that reaches each; a state no spec
reaches yet says so, and is reached by hand until one does.

| Route (`e2e/routes.ts`)             | Checklist                                       |
| ----------------------------------- | ----------------------------------------------- |
| `/login`                            | `sign-in.md`                                    |
| `/signup`                           | `sign-up.md`                                    |
| `/join`                             | `join.md`                                       |
| `/reset`                            | `reset.md`                                      |
| `/supply`                           | `overview.md`                                   |
| `/supply/start`                     | `get-started.md`                                |
| `/supply/artefacts`                 | `artefacts.md`                                  |
| `/supply/artefacts/sha256:…`        | `artefact.md`, and `find-affected.md` for Robin |
| `/supply/affected`                  | `find-affected.md`                              |
| `/supply/affected/{id}`             | `find-affected.md`                              |
| `/supply/findings`                  | `findings.md`                                   |
| `/supply/policies`                  | `policies.md`                                   |
| `/supply/denials/{reference}`       | `denial.md`                                     |
| `/supply/advisories/{version}`      | `advisory-set.md`                               |
| `/supply/waivers`                   | `waivers.md`                                    |
| `/supply/repositories`              | `repositories.md`                               |
| `/supply/repositories/{name}`       | `enforcement-preview.md`                        |
| `/supply/audit`                     | `audit.md`                                      |
| `/supply/settings`                  | `settings.md`                                   |
| `/supply/settings/feeds`            | `feeds.md`                                      |
| `/supply/settings/principals`       | `principals.md`                                 |
| `/supply/settings/second-factors`   | `second-factors.md`                             |
| `/supply/settings/service-accounts` | `service-accounts.md`                           |
| `/supply/settings/storage`          | `storage.md`                                    |
| `/supply/settings/tokens`           | `tokens.md`                                     |
| `/supply/no-such-page`              | `no-such-page.md`                               |

The screen-reader pass walks five of these screens with two screen readers, as
`screen-reader.md` says, and records what it heard in a copy of `screen-reader-TEMPLATE.md`.
