/** An RFC 6570 URI template filled from `values`: `{name}` simple, `{+name}` reserved. */
export function expanded(template: string, values: Readonly<Record<string, string>>): string {
  return template.replace(/\{(\+?)([A-Za-z0-9_]+)\}/g, (_, operator: string, name: string) => {
    const value = values[name] ?? '';
    return operator === '+' ? encodeURI(value) : simplyEncoded(value);
  });
}

/** Every character but the unreserved ones percent-encoded, as a simple expansion requires. */
function simplyEncoded(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}
