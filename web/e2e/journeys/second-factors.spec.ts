import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { signInAs } from '../principal';
import { principalWithTotp, totpCode } from '../second-factors';

test.use({ storageState: { cookies: [], origins: [] } });

test('after a recovery-code sign-in, a principal names a new factor, and the invitation leaves', async ({
  page,
  playwright,
  baseURL,
}) => {
  const principal = await principalWithTotp(playwright, baseURL!);
  await page.goto('/login');
  await signInAs(page, principal);
  await page.getByLabel('Recovery code').fill(principal.recoveryCodes[0]);
  await page.getByRole('button', { name: 'Use recovery code' }).click();

  const invitation = page.getByRole('region', { name: 'You signed in with a recovery code' });
  await expect(invitation).toContainText('9 are left.');
  await invitation.getByRole('link', { name: 'Your second factors' }).click();
  await expect(page).toHaveURL(/\/supply\/settings\/second-factors$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Your second factors');
  expect(await accessibilityViolations(page), 'AXE violations on the invitation').toEqual([]);

  await page.getByRole('button', { name: 'Add an authenticator app' }).click();
  const secret = await page.locator('code').first().textContent();
  await page.getByLabel('Name of the authenticator app').fill('New phone');
  await page.getByLabel('Code from your authenticator app').fill(totpCode(secret!.trim()));
  await page.getByRole('button', { name: 'Confirm' }).click();

  await expect(page.getByRole('button', { name: 'Remove New phone' })).toBeVisible();
  await expect(invitation).toBeHidden();
});
