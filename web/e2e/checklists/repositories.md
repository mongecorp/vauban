# Manual accessibility pass — Repositories

> The repositories this install declares, narrowed by name. Copy to `repositories-YYYY-MM-DD.md`,
> fill it in, commit it, as `TEMPLATE.md` says; the checks below add what this screen asks beyond
> it.

- **Screen:** `/supply/repositories`
- **Date:** `YYYY-MM-DD`
- **Build:** `<git describe>`
- **Result:** pass / pass with notes / fail

## States

Walk every check in each of these, reached as the spec named reaches it, or by hand where none
does yet.

| State                          | What the screen shows                                                                                  | Reached by                                                                                                                  |
| ------------------------------ | ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- |
| Not served                     | "This install serves no repositories."                                                                 | not reachable, by design: the home offers it to every signed-in principal                                                   |
| Refused                        | the server's words, or "The repositories are unavailable for now…"                                     | `scenarios/repository-states.spec.ts` › "repositories that cannot be read are said to be unavailable for now"               |
| A filter the list doesn’t have | "This address asks for a filter the list doesn’t have: kind “cloud”." and "Clear kind"; no "Showing …" | `repositories.spec.ts`; by hand, at `/supply/repositories?kind=cloud`                                                       |
| No match                       | "No repository matches."                                                                               | `scenarios/repository-states.spec.ts` › "a name no repository starts with says no repository matches"                       |
| Narrowed                       | "Showing repositories whose name starts with “…”."                                                     | `journeys/repositories.spec.ts` › "a person finds a repository…"                                                            |
| Narrowed to npm                | "Showing repositories for npm.", kept when reloaded                                                    | `journeys/repositories.spec.ts` › "a person narrows the list to npm repositories…"                                          |
| Remote                         | "From {upstream} · Reachable since …", "⚠ Unreachable — serving from cache since …" or "Not asked yet" | `scenarios/repository-states.spec.ts` › "a remote in the list names its upstream…"                                          |
| Virtual                        | "Resolves through {members}, then {last}"                                                              | `scenarios/repository-states.spec.ts` › "a virtual repository in the list names its members…"                               |
| Virtual, some unnamed          | "Resolves through {members}, then {last}. {n} member(s) not named: you may not read …"                 | `repositories.spec.ts` › "says apart from the resolution how many members…"                                                 |
| No longer declared             | "No longer declared"                                                                                   | `scenarios/repository-states.spec.ts` › "a repository its configuration no longer declares is listed as no longer declared" |

## Checks

| Check                                                                                                             | Result | Note |
| ----------------------------------------------------------------------------------------------------------------- | ------ | ---- |
| Every check in `TEMPLATE.md`, in each state above                                                                 |        |      |
| The name filter is labelled, and what the list shows is read after typing                                         |        |      |
| After Clear ecosystem, the new sentence is read once, focus on it, never at the top                               |        |      |
| Opening an address with a filter the list doesn’t have, and clearing it, says only the sentence that ends up true |        |      |
| Whether each repository enforces policy, and whether it is still declared, is read as words                       |        |      |

**Notes**
