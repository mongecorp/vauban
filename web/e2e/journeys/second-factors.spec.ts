import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { signInAs } from '../principal';
import { invited, operator, principalWithTotp, totpCode } from '../second-factors';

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
  await expect(page).toHaveURL(/\/settings\/second-factors$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Your second factors');
  expect(await accessibilityViolations(page), 'AXE violations on the invitation').toEqual([]);

  await page.getByRole('button', { name: 'Add an authenticator app' }).click();
  const secret = await page.locator('code').first().textContent();
  await expect(page.getByLabel('Name of the authenticator app')).toBeFocused();
  await page.getByLabel('Name of the authenticator app').fill('New phone');
  await page.getByLabel('Code from your authenticator app').fill(totpCode(secret!.trim()));
  await page.getByRole('button', { name: 'Confirm' }).click();

  await expect(page.getByRole('button', { name: 'Remove New phone…' })).toBeVisible();
  await expect(invitation).toBeHidden();
  const codes = page.getByRole('region', { name: 'Recovery codes' });
  await expect(codes).toContainText('9 of 10 left');
  await expect(codes.getByRole('listitem')).toHaveCount(0);
});

test('a principal’s first factor shows its ten recovery codes, once', async ({
  page,
  playwright,
  baseURL,
}) => {
  const inviter = await operator(playwright, baseURL!);
  const { principal } = await invited(playwright, baseURL!, inviter);
  await inviter.dispose();
  await page.goto('/login');
  await signInAs(page, principal);
  await expect(page.getByRole('button', { name: `Signed in as ${principal.name}` })).toBeVisible();
  await page.goto('/settings/second-factors');

  await page.getByRole('button', { name: 'Add an authenticator app' }).click();
  const secret = await page.locator('code').first().textContent();
  await page.getByLabel('Name of the authenticator app').fill('Phone');
  await page.getByLabel('Code from your authenticator app').fill(totpCode(secret!.trim()));
  await page.getByRole('button', { name: 'Confirm' }).click();

  const codes = page.getByRole('region', { name: 'Recovery codes' });
  await expect(codes.getByText('Your recovery codes — shown once, here, now')).toBeFocused();
  await expect(codes.getByRole('listitem')).toHaveCount(10);
  await expect(codes).toContainText('10 of 10 left');
  expect(await accessibilityViolations(page), 'AXE violations on the codes shown').toEqual([]);
  await page.reload();
  await expect(codes).toContainText('10 of 10 left');
  await expect(codes.getByRole('listitem')).toHaveCount(0);
});
