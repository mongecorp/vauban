const CHARACTERS: Readonly<Record<string, string>> = {
  signAttention: '⚠',
  signCheck: '✓',
  signCross: '✕',
  signQuestion: '?',
};

/** A copy of an element where each sign is a character, so a test reads it with the words. */
export function withSigns(element: Element): Element {
  const copy = element.cloneNode(true) as Element;
  const holder = document.createElement('div');
  holder.append(copy);
  holder.querySelectorAll('[data-sign]').forEach((sign) => {
    sign.textContent = CHARACTERS[sign.getAttribute('data-sign') ?? ''] ?? '';
  });
  return copy;
}
