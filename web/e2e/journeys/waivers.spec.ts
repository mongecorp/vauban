import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('the waiver register opens from the rail, through the link the API home offers', async ({
  page,
}) => {
  const register = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/api/waivers',
  );
  await page.goto('/supply');

  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Waivers' })
    .click();

  expect((await register).status()).toBe(200);
  await expect(
    page.getByRole('heading', { level: 2, name: 'Expiring within 7 days' }),
  ).toBeVisible();
  await expect(page.getByRole('heading', { level: 2, name: 'In force' })).toBeVisible();
  await expect(page.getByRole('heading', { level: 2, name: 'Ended' })).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on Waivers').toEqual([]);
});
