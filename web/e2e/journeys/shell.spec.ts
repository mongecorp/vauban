import { expect, test } from '@playwright/test';

test('the app shell renders and names the product', async ({ page }) => {
  await page.goto('/');

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Vauban');
  await expect(page.locator('main')).toBeVisible();
});

test('the token layer is applied, not merely imported', async ({ page }) => {
  await page.goto('/');

  const background = await page.evaluate(() =>
    getComputedStyle(document.body).getPropertyValue('background-color'),
  );
  expect(background).not.toBe('rgba(0, 0, 0, 0)');
});
