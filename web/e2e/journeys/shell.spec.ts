import { expect, test } from '@playwright/test';
import { landingOf } from '../landing';

const RAIL = [
  ['Overview', '/'],
  ['Artefacts', '/artefacts'],
  ['Find affected', '/affected'],
  ['Findings', '/findings'],
  ['Advisories', '/advisories'],
  ['Policies', '/policies'],
  ['Waivers', '/waivers'],
  ['Repositories', '/repositories'],
  ['Audit', '/audit'],
  ['Settings', '/settings'],
] as const;

test('the root lands on the overview, or on Get started while it is incomplete', async ({
  page,
}) => {
  const landing = await landingOf(page, () => page.goto('/'));

  await expect(page).toHaveURL(landing);
  await expect(page.getByRole('navigation', { name: 'Vauban' })).toBeVisible();
});

test('the rail lists the ten entries of the information architecture, in order', async ({
  page,
}) => {
  await page.goto('/');

  const rail = page.getByRole('navigation', { name: 'Vauban' });
  await expect(rail.getByRole('link')).toContainText(RAIL.map(([label]) => label));
});

test('the rail tells an administrator, in words, what needs attention', async ({ page }) => {
  await page.goto('/');

  const rail = page.getByRole('navigation', { name: 'Vauban' });
  await expect(rail.getByRole('link', { name: /^Findings/ })).toHaveText(
    /^Findings \d+ advisories found$/,
  );
  await expect(rail.getByRole('link', { name: /^Waivers/ })).toHaveText(
    /^Waivers \d+ expiring soon$/,
  );
});

test('the frame says the install stands alone, and on which advisory set', async ({ page }) => {
  await page.goto('/');

  await expect(page.getByText(/Standalone · advisory set \d+/)).toBeVisible();
});

for (const [label, path] of RAIL) {
  test(`the rail entry ${label} opens ${path} and marks itself current`, async ({ page }) => {
    await page.goto('/');

    const entry = page
      .getByRole('navigation', { name: 'Vauban' })
      .getByRole('link', { name: new RegExp(`^${label}`) });
    await entry.click();

    await expect(page).toHaveURL(new RegExp(`${path}$`));
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(label);
    await expect(entry).toHaveAttribute('aria-current', 'page');
  });
}

test('the sign-in screen stands alone, without the frame', async ({ page }) => {
  await page.goto('/login');

  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[data-slot="sidebar-wrapper"]')).toHaveCount(0);
});

test('the sign-up screen stands alone, without the frame', async ({ page }) => {
  await page.goto('/signup');

  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[data-slot="sidebar-wrapper"]')).toHaveCount(0);
});

test('the rail parts the questions from the working surfaces', async ({ page }) => {
  await page.goto('/');

  const rail = page.getByRole('navigation', { name: 'Vauban' });
  await expect(rail.locator('[data-sidebar="separator"]')).toHaveCount(1);
});

test('at full width the rail shows its labels, without icons', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto('/');

  const rail = page.getByRole('navigation', { name: 'Vauban' });
  await expect(rail.getByText('Artefacts')).toBeVisible();
  await expect(rail.locator('ng-icon').first()).toBeHidden();
});

test('between 640 and 1024 pixels the rail collapses to icons that keep their names', async ({
  page,
}) => {
  await page.setViewportSize({ width: 900, height: 800 });
  await page.goto('/');

  const rail = page.getByRole('navigation', { name: 'Vauban' });
  await expect(rail.locator('ng-icon svg')).toHaveCount(RAIL.length);
  await expect(rail.locator('ng-icon').first()).toBeVisible();
  await rail.getByRole('link', { name: 'Policies' }).click();
  await expect(page).toHaveURL(/\/policies$/);
});

test('below 640 pixels the rail opens from the top bar', async ({ page }) => {
  await page.setViewportSize({ width: 600, height: 800 });
  await page.goto('/');

  await expect(page.getByRole('navigation', { name: 'Vauban' })).toBeHidden();
  await page.getByRole('button', { name: 'Open navigation' }).click();
  await expect(page.getByRole('navigation', { name: 'Vauban' })).toBeVisible();
});

test('the trail names the screen', async ({ page }) => {
  await page.goto('/artefacts');

  const trail = page.getByRole('navigation', { name: 'Breadcrumb' });
  await expect(trail.getByRole('link')).toHaveCount(0);
  await expect(trail.getByText('Artefacts')).toHaveAttribute('aria-current', 'page');
});

test('on the overview the trail names the overview alone', async ({ page }) => {
  await page.goto('/findings');
  await page
    .getByRole('navigation', { name: 'Vauban' })
    .getByRole('link', { name: 'Overview' })
    .click();
  await expect(page).toHaveURL(/\/$/);

  const trail = page.getByRole('navigation', { name: 'Breadcrumb' });
  await expect(trail.getByRole('link')).toHaveCount(0);
  await expect(trail.getByText('Overview')).toHaveAttribute('aria-current', 'page');
});

test('jump to opens any screen of the rail', async ({ page }) => {
  await page.goto('/');

  await page.getByRole('button', { name: 'Jump to' }).click();
  await page.getByRole('menuitem', { name: 'Repositories' }).click();
  await expect(page).toHaveURL(/\/repositories$/);
});

test('the token layer is applied, not merely imported', async ({ page }) => {
  await page.goto('/');

  const background = await page.evaluate(() =>
    getComputedStyle(document.body).getPropertyValue('background-color'),
  );
  expect(background).not.toBe('rgba(0, 0, 0, 0)');
});

test('an address kept from before the screens moved to the root still opens its screen', async ({
  page,
}) => {
  await page.goto('/supply/artefacts?q=api');

  await expect(page).toHaveURL(/\/artefacts\?q=api$/);
  await expect(page).not.toHaveURL(/supply/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Artefacts');
});
