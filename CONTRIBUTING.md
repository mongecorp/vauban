# Contributing to Vauban

Vauban is EUPL-1.2, and what you contribute is licensed under it too.

## Before you start

- **Start from an issue.** It is the brief: for a change in what Vauban does, wait until the
  maintainer confirms it there.
- **A vulnerability never goes in an issue.** See [SECURITY.md](./SECURITY.md).

## Set up

The devcontainer in `.devcontainer/` has every tool the gates need. Then:

```bash
just up     # PostgreSQL + Garage, migrated, and the git hooks installed
just        # lint + test, the loop
just ci     # every gate, as CI runs it, before you push
```

`just up` runs PostgreSQL 17, and CI runs the oldest version Vauban supports, 14. The two can plan
one query differently: when a change depends on a plan, check it on both. `just image postgres-floor`
names the image CI uses.

## The rules

[CLAUDE.md](./CLAUDE.md) is the rule book, for people and coding agents alike;
[AGENTS.md](./AGENTS.md) points agents that read that name to it. Read its Design, Layout and
Code sections before your first change. The ones a first pull request most often misses:

- Test first: each step starts with a failing test named for the behaviour it adds.
- `contract/` and `web/libs/ui/` are generated: regenerate them, never edit them.
- Commits: [gitmoji](https://gitmoji.dev), one concern each.
- A change an agent wrote is still yours: read the diff as its reviewer before you open.

## Pull requests

Branch from `main`, keep one concern, and open once `just ci` is green; the template asks for
the rest. A pull request from a fork does not run `candidates`, which pushes images to the
project's registry: the maintainer runs it before merging.
