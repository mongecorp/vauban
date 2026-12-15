const letter = /\p{L}/u;
const phrase = /\p{L}\s+\p{L}|\p{L}\s+$|^\s+\p{L}/u;

/** How a literal is shown: through an interpolation, joined into a binding, or not at all. */
function shownAs(node) {
  let value = node;
  let parent = node.parent;
  let isJoined = false;
  while (
    (parent.type === 'Conditional' && parent.condition !== value) ||
    (parent.type === 'Binary' && parent.operation === '+')
  ) {
    isJoined ||= parent.type === 'Binary';
    value = parent;
    parent = parent.parent;
  }
  if (parent.type === 'Interpolation') {
    return 'interpolated';
  }
  return parent.type === 'ASTWithSource' && isJoined ? 'joined' : undefined;
}

function isShownText(node) {
  switch (shownAs(node)) {
    case 'interpolated':
      return letter.test(node.value);
    case 'joined':
      return phrase.test(node.value);
    default:
      return false;
  }
}

export default {
  meta: {
    type: 'problem',
    docs: {
      description: 'Text a template shows from an expression is translated, not written in it.',
    },
    messages: {
      textInTemplateExpression: 'Text shown from a template expression goes through i18n.',
    },
    schema: [],
  },
  create(context) {
    return {
      LiteralPrimitive(node) {
        if (typeof node.value === 'string' && isShownText(node)) {
          context.report({ node, messageId: 'textInTemplateExpression' });
        }
      },
    };
  },
};
