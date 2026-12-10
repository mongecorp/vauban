const placeholder = 'Placeholder';
const word = /^[\p{L}][\p{L}'’-]*[.,:;!?…]*$/u;
const capitalised = /^\p{Lu}/u;
const letter = /\p{L}/u;
const shownProperties = new Set([
  'label',
  'title',
  'heading',
  'ariaLabel',
  'placeholder',
  'meaning',
  'trail',
]);

function isProse(text) {
  const tokens = text.trim().split(/\s+/);
  return (
    tokens.length >= 2 && capitalised.test(tokens[0]) && tokens.every((token) => word.test(token))
  );
}

function shownProperty(node) {
  let value = node;
  while (value.parent.type === 'ConditionalExpression' && value.parent.test !== value) {
    value = value.parent;
  }
  const property = value.parent;
  if (property.type !== 'Property' || property.value !== value) {
    return undefined;
  }
  return property.key.type === 'Identifier' ? property.key.name : property.key.value;
}

function isShown(node, text) {
  return shownProperties.has(shownProperty(node)) && letter.test(text);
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
          (isProse(node.value) || isShown(node, node.value))
        ) {
          context.report({ node, messageId: 'textOutsideLocalize' });
        }
      },
      TemplateLiteral(node) {
        const quasis = node.quasis.map((quasi) => quasi.value.cooked ?? '');
        const text = quasis.join(` ${placeholder} `);
        if (!isLocalized(node) && (isProse(text) || isShown(node, quasis.join('')))) {
          context.report({ node, messageId: 'textOutsideLocalize' });
        }
      },
    };
  },
};
