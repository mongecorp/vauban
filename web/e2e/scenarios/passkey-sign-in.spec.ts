import { Browser, Page } from '@playwright/test';
import { signInAs, signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

/** A person signed up and approved by the operator, as the sign-up scenario walks it. */
async function approvedPerson(
  browser: Browser,
  page: Page,
): Promise<{ name: string; password: string }> {
  const person = { name: `robin-${Date.now()}`, password: 'amber lantern hums slowly' };
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  await administrator.goto('/supply/settings/principals');
  await administrator.getByRole('button', { name: 'Open sign-up' }).click();
  await expect(administrator.getByText('Sign-up is open.')).toBeVisible();

  await page.goto('/signup');
  await page.getByRole('textbox', { name: /name/i }).fill(person.name);
  await page
    .getByLabel(/password/i)
    .first()
    .fill(person.password);
  await page.getByRole('button', { name: /sign up|ask|request/i }).click();
  await expect(page.getByRole('status')).toContainText(/approv/i);

  await administrator.reload();
  await administrator.getByRole('button', { name: `Approve ${person.name}` }).click();
  await expect(administrator.getByRole('button', { name: `Approve ${person.name}` })).toBeHidden();
  await administrator.getByRole('button', { name: 'Close sign-up' }).click();
  await expect(administrator.getByText('Sign-up is closed.')).toBeVisible();
  await administrator.context().close();
  return person;
}

/** A platform authenticator that holds the passkeys this page creates and answers at once. */
async function withPasskeyAuthenticator(page: Page): Promise<void> {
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
}

test('a person adds a passkey, then finishes signing in with it, under the policy the build serves', async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  await withPasskeyAuthenticator(page);
  const person = await approvedPerson(browser, page);
  await page.goto('/login');
  await signInAs(page, person);
  await expect(page.getByRole('button', { name: `Signed in as ${person.name}` })).toBeVisible();

  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name of the passkey (required)').fill('Work laptop');
  await page.getByRole('button', { name: 'Create the passkey' }).click();
  await expect(page.getByRole('region', { name: 'Passkeys' })).toContainText('Work laptop');
  await expectAccessible(page, 'Your second factors, a passkey added');

  await page.getByRole('button', { name: `Signed in as ${person.name}` }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
  await signInAs(page, person);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Finish signing in');
  await expectAccessible(page, 'Finish signing in, a passkey offered');
  await page.getByRole('button', { name: 'Use a passkey' }).click();

  await expect(page.getByRole('button', { name: `Signed in as ${person.name}` })).toBeVisible();
});
