# Keyboard record: `/login`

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
input “name”
input “password”
button “Show password”
button “Sign in”
button “Sign in with your identity provider”
left the page
```

## The form, sent empty

The page opens with focus in "Name (required)". Enter on the empty form keeps focus in "Name (required)", marked invalid, and says "Name is required." and "Password is required.".

**Result:** pass
