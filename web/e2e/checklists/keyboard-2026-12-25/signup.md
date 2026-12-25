# Keyboard record: `/signup`

- **Build:** a7f8d96670e37683468ba2e4518a4a4ed39c6b77
- **Date:** 2026-12-25
- **Walked:** in Chromium, by keyboard alone, in the light and the dark theme

| Check                        | Light | Dark |
| ---------------------------- | ----- | ---- |
| Focus order follows the page | pass  | pass |
| Visible focus on every stop  | pass  | pass |
| No focus trap                | pass  | pass |
| Every action reachable       | pass  | pass |

## Focus order

The same in both themes.

```
a “Vauban”
a “Sign in”
left the page
```

## The form, sent empty

Sign-up was closed on the install the order above was walked on, so the page offered only the way back to sign in. With sign-up open, the page opens with focus on the page itself, and Enter on the empty form moves focus to "Name (required)". The fields are checked by the browser, which says "Please fill out this field."; the sign-in form says its own "Name is required.".

**Result:** pass
