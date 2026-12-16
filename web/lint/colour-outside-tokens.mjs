const utilities =
  'text|bg|border(?:-[xytrblse])?|ring|ring-offset|inset-ring|outline|fill|stroke|from|via|to|decoration|divide|accent|caret|shadow|inset-shadow|drop-shadow|placeholder';
const palette =
  'slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|black|white';
const paletteClass = new RegExp(
  `(?:^|[\\s:'"!])(?:${utilities})-(?:${palette})(?:-\\d{2,3})?(?:\\/\\d+)?(?=$|[\\s'"])`,
);
const hexColour = /(?:^|[\s:(,'"[])#(?:[\da-f]{3,4}|[\da-f]{6}|[\da-f]{8})(?=$|[\s;),'"\]])/i;
const colourFunction = /\b(?:rgba?|hsla?|hwb|oklch|oklab|lab|lch|color|color-mix)\(/;
const namedColourInStyle =
  /(?:^|[;\s])(?:color|background(?:-color)?|border(?:-[a-z]+)*-color|fill|stroke|outline-color)\s*:[^;]*\b(?:red|green|blue|white|black|gray|grey|orange|yellow|purple|pink)\b/i;

/** A component's inline template, which the template rule reads as a template. */
function isComponentTemplate(node) {
  const value = node.type === 'TemplateElement' ? node.parent : node;
  const property = value.parent;
  return (
    property?.type === 'Property' &&
    property.value === value &&
    (property.key.name ?? property.key.value) === 'template'
  );
}

function isColour(text) {
  return (
    paletteClass.test(text) ||
    hexColour.test(text) ||
    colourFunction.test(text) ||
    namedColourInStyle.test(text)
  );
}

export default {
  meta: {
    type: 'problem',
    docs: { description: 'Colour comes from the token layer in styles.css, never from the app.' },
    messages: {
      colourOutsideTokens: 'Use a colour token; palette classes and literal colours stay out.',
    },
    schema: [],
  },
  create(context) {
    function check(node, text) {
      if (typeof text === 'string' && !isComponentTemplate(node) && isColour(text)) {
        context.report({ node, messageId: 'colourOutsideTokens' });
      }
    }
    return {
      Literal: (node) => check(node, node.value),
      TemplateElement: (node) => check(node, node.value.cooked),
      TextAttribute: (node) => check(node, node.value),
      LiteralPrimitive: (node) => check(node, node.value),
    };
  },
};
