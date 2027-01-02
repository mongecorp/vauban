/** An upstream as people name it: HTTPS goes without saying, anything else is said. */
export function withoutHttps(upstream: string): string {
  return upstream.replace(/^https:\/\//, '');
}
