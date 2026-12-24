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

## Releasing

1. Write `releases/vX.Y.Z.md` in a pull request: what the release brings, what to do before and after the
   upgrade, its known limits, and how to verify it. `just release-notes vX.Y.Z` says which section is missing.
2. Tag the commit of `main` to release `vX.Y.Z`, or `vX.Y.Z-rc.N` for a candidate. CI runs every gate again,
   publishes the images and the chart, signs them, and creates the release's page with those notes. A tag
   without notes is refused before an image is built.
3. Raise the version in `deploy/chart/vauban/Chart.yaml` to the next minor, and copy `contract/openapi.json` as
   the tag has it to `contract/openapi.base.json`. Until both are done, `just newer-than-released` fails on
   every commit after the tag: `main`'s charts would sort below the release for an install that follows them.
