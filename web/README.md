# vauban-web

The UI. Angular, **no SSR and no Node runtime**: the bundle is static bytes that
`vauban serve` hands out.

```bash
pnpm start          # ng serve on :4200
pnpm test           # unit, vitest via the Angular builder
pnpm e2e            # Playwright: journeys + AXE. Starts its own dev server
pnpm ui:add <name>  # vendor a spartan primitive into libs/ui
```

Set `VAUBAN_URL` to point `pnpm e2e` at a running deployment instead of a dev server.

## The rules that are not preferences

- **Never edit `libs/ui`** — vendored spartan, regenerable, MIT-attributed in `../NOTICE`. A
  primitive needing different behaviour gets wrapped in `src/app`, never forked.
- **Never name a colour outside the token layer.** No `bg-blue-500`, no hex, no `dark:*`
  literals. `--destructive` is a text colour: `text-destructive` over `bg-destructive/10`.
- **The tokens live in `src/styles.css`** and nowhere else. One definition, light and dark.

`e2e/` is mandatory: `a11y/` sweeps every route in `e2e/routes.ts`, `journeys/` walks the three
user journeys, `fixtures/` seeds the non-happy states through the API rather than by mocking,
and `checklists/` holds the dated manual keyboard and screen-reader passes.
