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
