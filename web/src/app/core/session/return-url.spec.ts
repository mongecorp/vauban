import { applicationPath } from './return-url';

describe('applicationPath', () => {
  it.each(['/supply', '/supply/artefacts?repository=team-a%2Fapi#latest', '/supply/findings'])(
    'returns to an application path: %s',
    (path) => {
      expect(applicationPath(path)).toBe(path);
    },
  );

  it.each([
    ['nothing', undefined],
    ['an empty value', ''],
    ['a protocol-relative URL', '//evil.example'],
    ['a protocol-relative URL with a path', '//evil.example/supply'],
    ['an absolute URL elsewhere', 'https://evil.example/supply'],
    ['an absolute URL to this very origin', 'https://vauban.example.com/supply'],
    ['a backslash the browser reads as a slash', '/\\evil.example'],
    ['two backslashes', '\\\\evil.example'],
    ['a tab between the slashes', '/\t/evil.example'],
    ['a newline between the slashes', '/\n/evil.example'],
    ['an encoded protocol-relative URL', '%2F%2Fevil.example'],
    ['an encoded backslash', '/%5Cevil.example'],
    ['an encoded scheme', 'https%3A%2F%2Fevil.example'],
    ['a twice-encoded protocol-relative URL', '%252F%252Fevil.example'],
    ['a script URL', 'javascript:alert(1)'],
    ['a relative path', 'supply/artefacts'],
    ['a malformed encoding', '/supply%E0%A4%A'],
  ])('returns nowhere for %s', (_, candidate) => {
    expect(applicationPath(candidate)).toBeUndefined();
  });
});
