import { expect, test } from '@playwright/test';

const RAIL = [
  ['Overview', '/supply'],
  ['Artefacts', '/supply/artefacts'],
  ['Find affected', '/supply/affected'],
  ['Findings', '/supply/findings'],
  ['Policies', '/supply/policies'],
  ['Waivers', '/supply/waivers'],
  ['Repositories', '/supply/repositories'],
  ['Audit', '/supply/audit'],
  ['Settings', '/supply/settings'],
] as const;

test('the root lands on the overview, inside the supply frame', async ({ page }) => {
  await page.goto('/');

  await expect(page).toHaveURL(/\/supply$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  await expect(page.getByRole('navigation', { name: 'Supply' })).toBeVisible();
});

test('the rail lists the nine entries of the information architecture, in order', async ({
  page,
}) => {
  await page.goto('/supply');

  const rail = page.getByRole('navigation', { name: 'Supply' });
  await expect(rail.getByRole('link')).toHaveText(RAIL.map(([label]) => label));
});

for (const [label, path] of RAIL) {
  test(`the rail entry ${label} opens ${path} and marks itself current`, async ({ page }) => {
    await page.goto('/supply');

    await page
      .getByRole('navigation', { name: 'Supply' })
      .getByRole('link', { name: label })
      .click();

    await expect(page).toHaveURL(new RegExp(`${path}$`));
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(label);
    await expect(page.getByRole('link', { name: label })).toHaveAttribute('aria-current', 'page');
  });
}

test('the sign-in screen stands alone, without the supply frame', async ({ page }) => {
  await page.goto('/login');

  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[data-slot="sidebar-wrapper"]')).toHaveCount(0);
});

test('the sign-up screen stands alone, without the supply frame', async ({ page }) => {
  await page.goto('/signup');

  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[data-slot="sidebar-wrapper"]')).toHaveCount(0);
});

test('every rail icon is registered, so none renders empty', async ({ page }) => {
  await page.goto('/supply');

  const icons = page.getByRole('navigation', { name: 'Supply' }).locator('ng-icon svg');
  await expect(icons).toHaveCount(RAIL.length);
});

test('the token layer is applied, not merely imported', async ({ page }) => {
  await page.goto('/supply');

  const background = await page.evaluate(() =>
    getComputedStyle(document.body).getPropertyValue('background-color'),
  );
  expect(background).not.toBe('rgba(0, 0, 0, 0)');
});
