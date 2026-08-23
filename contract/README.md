# contract/

Generated, committed, diff-checked. Nothing here is written by hand.

```
axum handlers ──utoipa──▶ openapi.json ──openapi-typescript──▶ ts/api.d.ts
```

| File | What it is |
| --- | --- |
| `openapi.json` | From `vauban dump-openapi`. Regenerate with `just api-spec` |
| `openapi.base.json` | The last released spec, the `oasdiff breaking` baseline. Move it forward when a version ships |
| `ts/api.d.ts` | The client `web/` imports |

`just api-check` fails if either generated file is stale or uncommitted, or if the diff against
the baseline is breaking.
