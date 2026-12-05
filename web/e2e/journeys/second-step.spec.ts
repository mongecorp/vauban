import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { signInAs } from '../principal';
import { principalWithTotp, totpCode } from '../second-factors';

test.use({ storageState: { cookies: [], origins: [] } });

test('a principal with a code signs in with it, and lands where it was going', async ({
  page,
  playwright,
  baseURL,
}) => {
  const principal = await principalWithTotp(playwright, baseURL!);
  await page.goto('/supply/findings');
  await expect(page).toHaveURL(/\/login\?return=%2Fsupply%2Ffindings$/);

  await signInAs(page, principal);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Finish signing in');
  expect(await accessibilityViolations(page), 'AXE violations on the second step').toEqual([]);
  await page.getByLabel('Code from your authenticator app').fill(totpCode(principal.secret, 1));
  await page.getByRole('button', { name: 'Verify' }).click();

  await expect(page).toHaveURL(/\/supply\/findings$/);
  await expect(page.getByRole('button', { name: `Signed in as ${principal.name}` })).toBeVisible();
});

test('a wrong code is refused beside the field, and the session stays pending', async ({
  page,
  playwright,
  baseURL,
}) => {
  const principal = await principalWithTotp(playwright, baseURL!);
  await page.goto('/login');

  await signInAs(page, principal);
  await page.getByLabel('Code from your authenticator app').fill('000000');
  await page.getByRole('button', { name: 'Verify' }).click();

  await expect(page.getByLabel('Code from your authenticator app')).toHaveAccessibleDescription(
    /not right/,
  );
  await page.goto('/supply');
  await expect(page).toHaveURL(/\/login\?return=%2Fsupply$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Finish signing in');
});

test('a principal with a code signs in with a recovery code instead', async ({
  page,
  playwright,
  baseURL,
}) => {
  const principal = await principalWithTotp(playwright, baseURL!);
  await page.goto('/login');

  await signInAs(page, principal);
  await page.getByLabel('Recovery code').fill(principal.recoveryCodes[0]);
  await page.getByRole('button', { name: 'Use recovery code' }).click();

  await expect(page).toHaveURL(/\/supply$/);
  await expect(page.getByRole('button', { name: `Signed in as ${principal.name}` })).toBeVisible();
});
