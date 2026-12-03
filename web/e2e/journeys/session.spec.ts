import { expect, test } from '@playwright/test';
import { signInAsOperator } from '../principal';

test.use({ storageState: { cookies: [], origins: [] } });

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('signed out, a supply screen sends to sign in, and sign-in returns to it', async ({
  page,
}) => {
  await page.goto('/supply/findings');

  await expect(page).toHaveURL(/\/login\?return=%2Fsupply%2Ffindings$/);
  await signInAsOperator(page);

  await expect(page).toHaveURL(/\/supply\/findings$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Findings');
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
});

test('a session ended under the person sends to sign in, and sign-in returns to the same URL', async ({
  page,
  playwright,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page).toHaveURL(/\/supply$/);
  await page.goto('/supply/policies');
  const [cookie] = await page.context().cookies();
  const elsewhere = await playwright.request.newContext({
    baseURL: test.info().project.use.baseURL,
    extraHTTPHeaders: {
      Cookie: `${cookie.name}=${cookie.value}`,
      Origin: new URL(page.url()).origin,
    },
  });
  expect((await elsewhere.delete('/api/session')).status()).toBe(204);

  await page.reload();

  await expect(page).toHaveURL(/\/login\?return=%2Fsupply%2Fpolicies$/);
  await signInAsOperator(page);
  await expect(page).toHaveURL(/\/supply\/policies$/);
});

test('a URL to return to that names another origin is ignored', async ({ page }) => {
  await page.goto('/login?return=%2F%2Fevil.example%2Fsupply');
  await signInAsOperator(page);

  await expect(page).toHaveURL('/supply');
});

test('signing out from the top bar ends the session', async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page).toHaveURL(/\/supply$/);

  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();

  await expect(page).toHaveURL(/\/login$/);
  await page.goto('/supply');
  await expect(page).toHaveURL(/\/login\?return=%2Fsupply$/);
});

test('sign-up is not offered while an administrator has not opened it', async ({ page }) => {
  await page.goto('/login');

  await expect(page.getByRole('button', { name: 'Login' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Sign up' })).toHaveCount(0);
});
