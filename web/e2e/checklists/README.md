# e2e/checklists/

The manual accessibility pass, one checklist per screen, from `TEMPLATE.md`. Each names the
screen's states other than the happy one, and the spec that reaches each; a state no spec
reaches yet says so, and is reached by hand until one does.

| Route (`e2e/routes.ts`)      | Checklist                                       |
| ---------------------------- | ----------------------------------------------- |
| `/login`                     | `sign-in.md`                                    |
| `/signup`                    | `sign-up.md`                                    |
| `/join`                      | `join.md`                                       |
| `/reset`                     | `reset.md`                                      |
| `/`                          | `overview.md`                                   |
| `/start`                     | `get-started.md`                                |
| `/artefacts`                 | `artefacts.md`                                  |
| `/artefacts/sha256:…`        | `artefact.md`, and `find-affected.md` for Robin |
| `/affected`                  | `find-affected.md`                              |
| `/affected/{id}`             | `find-affected.md`                              |
| `/findings`                  | `findings.md`                                   |
| `/policies`                  | `policies.md`                                   |
| `/denials/{reference}`       | `denial.md`                                     |
| `/advisories`                | `advisories.md`                                 |
| `/advisories/{version}`      | `advisory-set.md`                               |
| `/waivers`                   | `waivers.md`                                    |
| `/repositories`              | `repositories.md`                               |
| `/repositories/{name}`       | `enforcement-preview.md`                        |
| `/audit`                     | `audit.md`                                      |
| `/settings`                  | `settings.md`                                   |
| `/settings/feeds`            | `feeds.md`                                      |
| `/settings/principals`       | `principals.md`                                 |
| `/settings/second-factors`   | `second-factors.md`                             |
| `/settings/service-accounts` | `service-accounts.md`                           |
| `/settings/storage`          | `storage.md`                                    |
| `/settings/tokens`           | `tokens.md`                                     |
| `/no-such-page`              | `no-such-page.md`                               |

The screen-reader pass walks five of these screens with two screen readers, as
`screen-reader.md` says, and records what it heard in a copy of `screen-reader-TEMPLATE.md`.
