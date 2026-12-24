import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { landed } from '../landing';
import { signInAsOperator } from '../principal';

test.use({ storageState: { cookies: [], origins: [] } });

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('a person gets set up: mints a token shown once, copies the login, and revokes it', async ({
  page,
}) => {
  const name = `laptop-${Date.now()}`;
  await page.goto('/login');
  await landed(page, () => signInAsOperator(page));
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();
  await expect(page).toHaveURL(/\/supply\/settings\/tokens$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get set up');
  await expect(page.getByText('This token is shown once and never again.')).toBeVisible();
  await expect(page.getByText(`docker login localhost:4200 -u ${OPERATOR}`)).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on Get set up').toEqual([]);

  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();

  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();
  await expect(page.getByRole('button', { name: `Copy the token ${name}` })).toBeVisible();
  await page.getByRole('button', { name: `Revoke ${name}…` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click();
  await expect(page.getByRole('button', { name: `Revoke ${name}…` })).toBeHidden();
  await expect(page.getByText(/kept for audit/).first()).toBeVisible();
});

test('leaving while a minted secret is on screen asks first, and staying keeps it', async ({
  page,
}) => {
  const name = `kept-${Date.now()}`;
  await page.goto('/login');
  await landed(page, () => signInAsOperator(page));
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
  await expect(
    page.getByText('Leaving this page loses it, and the page asks before you leave.'),
  ).toBeVisible();
  await expect(page.getByRole('button', { name: 'Create token' })).toBeEnabled();
  expect(await accessibilityViolations(page), 'AXE violations on a shown secret').toEqual([]);

  const asked: string[] = [];
  page.once('dialog', (dialog) => {
    asked.push(dialog.message());
    void dialog.dismiss();
  });
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Overview' })
    .click();

  await expect
    .poll(() => asked)
    .toEqual([`Leave? The token ${name} is shown only here, and leaving loses it.`]);
  await expect(page).toHaveURL(/\/supply\/settings\/tokens$/);
  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();
});

test('a person narrows a token to a repository they may read', async ({ page }) => {
  await page.goto('/login');
  await landed(page, () => signInAsOperator(page));
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();

  await expect(page.getByLabel('read on journeys/waivers')).toBeVisible();
});

test('a ticked box is drawn in the primary colour, not the browser’s own', async ({ page }) => {
  await page.goto('/login');
  await landed(page, () => signInAsOperator(page));
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();
  const box = page.getByLabel('read on journeys/waivers');
  await box.check();

  const primary = await page.evaluate(() => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--primary)';
    document.body.append(probe);
    const color = getComputedStyle(probe).color;
    probe.remove();
    return color;
  });
  expect(await box.evaluate((input) => getComputedStyle(input).accentColor)).toBe(primary);
});

test('a box to tick is as large as the text beside it, 16 pixels square', async ({ page }) => {
  await page.goto('/login');
  await landed(page, () => signInAsOperator(page));
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();

  const size = await page.getByLabel('read on journeys/waivers').boundingBox();

  expect([size?.width, size?.height]).toEqual([16, 16]);
});
