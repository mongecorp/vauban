#!/usr/bin/env bash
# No colour outside the token layer, web/src/styles.css — no hex, no colour function,
# no palette class, no named colour. Keywords that name no colour (transparent, currentColor,
# inherit) pass.
# Usage: colours.sh <dir or file>
set -euo pipefail

target=${1:?a directory or file to check}
edge='([^[:alnum:]_-]|$)'
hex="(^|[^[:alnum:]_&])#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})$edge"
function_="\\b(rgba?|hsla?|oklch|oklab|lab|lch|hwb|color-mix)\\("
utility='bg|text|border(-[trblxy])?|ring|ring-offset|fill|stroke|outline|decoration|divide|from|via|to|shadow|accent|caret|placeholder'
palette='slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|black|white'
class="(^|[^[:alnum:]_-])([a-z0-9-]+:)*($utility)-($palette)(-[0-9]{2,3})?(/[0-9]+)?$edge"
property='color|background|background-color|fill|stroke|border(-(top|right|bottom|left))?-color|outline-color|caret-color|accent-color'
named="(^|[;{\"'[:space:]])($property)[[:space:]]*:[[:space:]]*[a-zA-Z]+[[:space:]]*(;|\\}|\"|'|$)"
keyword=':[[:space:]]*(transparent|currentcolor|inherit|initial|unset|revert|none)[[:space:]]*(;|\}|"|'"'"'|$)'

found=$(
  {
    grep -rnHE --include='*.ts' --include='*.html' --include='*.css' -e "$hex" -e "$function_" -e "$class" "$target" || true
    grep -rnHiE --include='*.ts' --include='*.html' --include='*.css' -e "$named" "$target" | grep -viE "$keyword" || true
  } | { grep -v '/styles\.css:' || true; } | sort -u
)

if [[ -n $found ]]; then
  echo "Literal colours outside the token layer; use a token from web/src/styles.css:"
  echo "$found"
  exit 1
fi
