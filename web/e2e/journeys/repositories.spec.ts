import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('a person finds a repository in the filtered list and reads its settings', async ({
  page,
}) => {
  await page.goto('/supply/repositories');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Repositories');

  await expect(page.getByText('Showing every repository you may read.')).toBeVisible();
  await page.getByLabel('Name starts with').fill('journeys/');
  await expect(
    page.getByText('Showing repositories whose name starts with “journeys/”.'),
  ).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on a narrowed list').toEqual([]);
  await page.getByRole('link', { name: 'journeys/waivers' }).click();

  await expect(page).toHaveURL(/\/supply\/repositories\/journeys\/waivers$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('journeys/waivers');
  await expect(page.getByText('Not enforced')).toBeVisible();
  await expect(page.getByText('Local', { exact: true })).toBeVisible();
  await expect(page.getByText('OCI', { exact: true })).toBeVisible();
});

test('a person narrows the list to npm repositories, and finds it so when they come back', async ({
  page,
}) => {
  await page.goto('/supply/repositories');
  await page.getByLabel('Ecosystem').selectOption('npm');
  await expect(page.getByText('Showing repositories for npm.')).toBeVisible();
  await expect(page).toHaveURL(/\/supply\/repositories\?ecosystem=npm$/);
  await page.reload();

  await expect(page.getByText('Showing repositories for npm.')).toBeVisible();
  await expect(page.getByLabel('Ecosystem')).toHaveValue('npm');
  await expect(page.getByRole('row', { name: 'journeys/npm' })).toContainText('npm');
  await expect(page.getByRole('link', { name: 'journeys/waivers' })).toHaveCount(0);
});
