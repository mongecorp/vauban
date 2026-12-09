import { expanded } from './uri-template';

describe('expanded', () => {
  it('fills a simple variable', () => {
    expect(expanded('/api/denials/{reference}', { reference: 'd-42' })).toBe('/api/denials/d-42');
  });

  it('percent-encodes reserved characters in a simple variable', () => {
    expect(expanded('/api/denials/{reference}', { reference: "a/b c?!'" })).toBe(
      '/api/denials/a%2Fb%20c%3F%21%27',
    );
  });

  it('keeps a slash in a reserved expansion', () => {
    expect(expanded('/api/repositories/{+name}', { name: 'released/team-a' })).toBe(
      '/api/repositories/released/team-a',
    );
  });

  it('still percent-encodes what a reserved expansion may not carry', () => {
    expect(expanded('/api/repositories/{+name}', { name: 'a b%' })).toBe(
      '/api/repositories/a%20b%25',
    );
  });

  it('leaves an unnamed variable empty', () => {
    expect(expanded('/api/denials/{reference}', {})).toBe('/api/denials/');
  });
});
