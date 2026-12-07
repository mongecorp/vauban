import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('an administrator finds where this install connects from Settings', async ({ page }) => {
  await page.goto('/supply/settings');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Settings');

  await page.getByRole('link', { name: 'Feeds' }).click();

  await expect(page).toHaveURL(/\/supply\/settings\/feeds$/);
  const outbound = page.getByRole('table', { name: 'Outbound destinations' });
  await expect(outbound.getByRole('row', { name: /^DATABASE_URL/ })).toContainText(
    'localhost:5432',
  );
  expect(await accessibilityViolations(page), 'AXE violations on Feeds').toEqual([]);
});
