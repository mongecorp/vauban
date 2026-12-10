const placeholder = 'Placeholder';
const word = /^[\p{L}][\p{L}'’-]*[.,:;!?…]*$/u;
const capitalised = /^\p{Lu}/u;

function isProse(text) {
  const tokens = text.trim().split(/\s+/);
  return (
    tokens.length >= 2 && capitalised.test(tokens[0]) && tokens.every((token) => word.test(token))
  );
}

function isLocalized(template) {
  const parent = template.parent;
  return (
    parent.type === 'TaggedTemplateExpression' &&
    parent.tag.type === 'Identifier' &&
    parent.tag.name === '$localize'
  );
}

export default {
  meta: {
    type: 'problem',
    docs: { description: 'User-facing text in TypeScript goes through $localize.' },
    messages: { textOutsideLocalize: 'User-facing text goes through $localize.' },
    schema: [],
  },
  create(context) {
    return {
      Literal(node) {
        if (
          typeof node.value === 'string' &&
          node.parent.type !== 'TSLiteralType' &&
          isProse(node.value)
        ) {
          context.report({ node, messageId: 'textOutsideLocalize' });
        }
      },
      TemplateLiteral(node) {
        const text = node.quasis.map((quasi) => quasi.value.cooked ?? '').join(` ${placeholder} `);
        if (!isLocalized(node) && isProse(text)) {
          context.report({ node, messageId: 'textOutsideLocalize' });
        }
      },
    };
  },
};
