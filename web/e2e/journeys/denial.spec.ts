import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('the address a refused pull prints opens its denial, through the template the API home offers', async ({
  page,
}) => {
  const read = page.waitForRequest(
    (request) => new URL(request.url()).pathname === '/api/denials/dn_0000',
  );

  await page.goto('/supply/denials/dn_0000');

  await read;
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Refused');
  await expect(
    page.getByText('No denial you may read is known under this reference.'),
  ).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on a denial').toEqual([]);
});
