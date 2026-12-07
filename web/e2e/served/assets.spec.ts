import { expect, test } from '@playwright/test';

test('the shell loads every asset from its own origin, never from a CDN', async ({
  page,
  baseURL,
}) => {
  const elsewhere: string[] = [];
  page.on('request', (request) => {
    if (new URL(request.url()).origin !== new URL(baseURL ?? '').origin) {
      elsewhere.push(request.url());
    }
  });

  await page.goto('/login');
  await expect(page.locator('vb-root > *').first()).toBeAttached();
  await page.waitForLoadState('networkidle');

  expect(elsewhere).toEqual([]);
});

test('the shell runs only the scripts it hashes, its fallbacks ignored under strict-dynamic', async ({
  page,
}) => {
  await page.goto('/login');
  const policy = await page
    .locator('meta[http-equiv="Content-Security-Policy"]')
    .getAttribute('content');
  const scriptSources = (policy ?? '')
    .split(';')
    .map((directive) => directive.trim().split(/\s+/))
    .find(([name]) => name === 'script-src')
    ?.slice(1);

  expect(scriptSources).toContain("'strict-dynamic'");
  expect(scriptSources?.some((source) => source.startsWith("'sha256-"))).toBe(true);
  expect(
    scriptSources?.filter(
      (source) =>
        !source.startsWith("'sha256-") &&
        !["'strict-dynamic'", 'https:', "'unsafe-inline'"].includes(source),
    ),
  ).toEqual([]);
});
