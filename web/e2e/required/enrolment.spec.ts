import { expect, Page, Playwright, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { signInAs } from '../principal';
import { Caller, invited, proveOperator, totpCode } from '../second-factors';
import { OPERATOR_SESSION } from './policy';

test.use({ storageState: { cookies: [], origins: [] } });

async function expectNoAccessibilityViolations(page: Page, screen: string) {
  expect(await accessibilityViolations(page), `AXE violations on ${screen}`).toEqual([]);
}

/** A principal the operator invites from the session that required the factor. */
async function invitedPrincipal(playwright: Playwright, baseURL: string) {
  const inviter = await Caller.resumed(playwright, baseURL, OPERATOR_SESSION);
  await proveOperator(inviter);
  const { principal, joined, caller } = await invited(playwright, baseURL, inviter);
  await Promise.all([inviter.dispose(), caller.dispose()]);
  expect(joined.status()).toBe(202);
  return principal;
}

test('a principal enrols a code, keeps its recovery codes once, and lands where it was going', async ({
  page,
  playwright,
  baseURL,
}) => {
  const principal = await invitedPrincipal(playwright, baseURL!);
  await page.goto('/supply/audit');
  await expect(page).toHaveURL(/\/login\?return=%2Fsupply%2Faudit$/);

  await signInAs(page, principal);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Set up a second factor');
  await expectNoAccessibilityViolations(page, 'the enrolment');
  await page.getByRole('button', { name: 'Use an authenticator app' }).click();
  const secret = (await page.locator('code').first().textContent())!.trim();
  await expectNoAccessibilityViolations(page, 'the setup key');
  await page.getByLabel('Code from your authenticator app').fill(totpCode(secret));
  await page.getByRole('button', { name: 'Confirm' }).click();

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Save your recovery codes');
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
  await expect(page.getByRole('listitem')).toHaveCount(10);
  const firstCode = (await page.getByRole('listitem').first().textContent())!.trim();
  await expectNoAccessibilityViolations(page, 'the recovery codes');
  await page.getByRole('button', { name: 'Copy the 10 recovery codes' }).click();
  await expect(page.getByRole('status')).toHaveText('Copied the 10 recovery codes.');
  await page.getByRole('button', { name: 'Continue' }).click();

  await expect(page).toHaveURL(/\/supply\/audit$/);
  await expect(page.getByRole('button', { name: `Signed in as ${principal.name}` })).toBeVisible();
  await page.goBack();
  await expect(page.getByText(firstCode)).toHaveCount(0);
});

test('a principal enrols a passkey, then signs in with it', async ({
  page,
  playwright,
  baseURL,
}) => {
  const authenticator = await page.context().newCDPSession(page);
  await authenticator.send('WebAuthn.enable');
  await authenticator.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const principal = await invitedPrincipal(playwright, baseURL!);
  await page.goto('/login');

  await signInAs(page, principal);
  await page.getByRole('button', { name: 'Use a passkey' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Save your recovery codes');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page).toHaveURL(/\/supply$/);
  await page.getByRole('button', { name: `Signed in as ${principal.name}` }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);

  await signInAs(page, principal);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Finish signing in');
  await page.getByRole('button', { name: 'Use a passkey' }).click();

  await expect(page).toHaveURL(/\/supply$/);
  await expect(page.getByRole('button', { name: `Signed in as ${principal.name}` })).toBeVisible();
});
