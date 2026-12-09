import { expect, test } from '@playwright/test';

test('a person finds a repository in the filtered list and reads its settings', async ({
  page,
}) => {
  await page.goto('/supply/repositories');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Repositories');

  await page.getByLabel('Name starts with').fill('journeys/');
  await page.getByRole('link', { name: 'journeys/waivers' }).click();

  await expect(page).toHaveURL(/\/supply\/repositories\/journeys\/waivers$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('journeys/waivers');
  await expect(page.getByText('Not enforced')).toBeVisible();
});
