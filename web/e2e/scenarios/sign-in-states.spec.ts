import { execFileSync } from 'node:child_process';
import { Browser, Page } from '@playwright/test';
import { landed } from '../landing';
import { signInAs, signInAsOperator } from '../principal';
import { expect, expectAccessible, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PASSWORD = 'violet tractor mumbles quietly';

/** A platform authenticator that holds the passkeys this page creates and answers at once. */
async function withPasskeyAuthenticator(page: Page): Promise<() => Promise<void>> {
  const authenticator = await page.context().newCDPSession(page);
  await authenticator.send('WebAuthn.enable');
  const { authenticatorId } = await authenticator.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return async () => {
    await authenticator.send('WebAuthn.clearCredentials', { authenticatorId });
  };
}

/** An administrator signed in, in a browser of their own. */
async function administratorSignedIn(browser: Browser): Promise<Page> {
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  return administrator;
}

/** The link the administrator invites `name` by. */
async function invitedBy(administrator: Page, name: string): Promise<string> {
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  await expect(
    administrator.getByText(`The link for ${name} — shown once, here, now`),
  ).toBeVisible();
  return (await administrator.getByText(/\/join#/).textContent())!.trim();
}

/** The link an administrator, in a browser of their own, invites `name` by. */
async function invitationLink(browser: Browser, name: string): Promise<string> {
  const administrator = await administratorSignedIn(browser);
  const link = await invitedBy(administrator, name);
  await administrator.context().close();
  return link;
}

/** A person invited, who joined and added a passkey, left on "Finish signing in". */
async function atTheSecondStep(browser: Browser, page: Page): Promise<{ name: string }> {
  const person = { name: `quinn-${Date.now()}`, password: PASSWORD };
  await page.goto(await invitationLink(browser, person.name));
  await page.getByLabel('Choose a password (required)').fill(person.password);
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${person.name}` })).toBeVisible();
  await page.goto('/settings/second-factors');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name of the passkey (required)').fill('Work laptop');
  await page.getByRole('button', { name: 'Create the passkey' }).click();
  await expect(page.getByRole('region', { name: 'Passkeys' })).toContainText('Work laptop');
  await page.getByRole('button', { name: `Signed in as ${person.name}` }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
  await signInAs(page, person);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Finish signing in');
  return person;
}

/** Ends every session of `name`, signed in or pending, as an expiry or a sign-out elsewhere does. */
function endTheSessionsOf(name: string): void {
  const principal = `(SELECT id FROM principal WHERE name = '${name}')`;
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `DELETE FROM session WHERE principal_id = ${principal};
     DELETE FROM pending_session WHERE principal_id = ${principal}`,
  ]);
}

test.describe('signed out', () => {
  test.use({ refusals: ['502 POST /api/session'] });

  test('signing in with nothing typed says what each field needs', async ({ page }) => {
    await page.goto('/login');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();

    await expect(page.getByText('Name is required.')).toBeVisible();
    await expect(page.getByText('Password is required.')).toBeVisible();
    await expectAccessible(page, 'Sign in, nothing typed');
  });

  test('signing in while the server cannot answer says to try again', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Name').fill(OPERATOR);
    await page
      .getByLabel('Password (required)')
      .fill(process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '');
    await whileServeIsStopped(async () => {
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.getByRole('alert')).toHaveText(
        'Signing in is unavailable for now. Try again in a moment.',
      );
      await expectAccessible(page, 'Sign in, the server unavailable');
    });
  });

  test('a sign-in the identity provider returns unstarted is refused in words', async ({
    page,
  }) => {
    await page.goto('/api/session/provider/callback?state=never-started&code=never-started');

    await expect(page).toHaveURL(/\/login\?/);
    await expect(page.getByRole('alert')).toHaveText(
      'This sign-in has ended or was never started here. Sign in again.',
    );
    await expectAccessible(page, 'Sign in, refused by the identity provider');
  });
});

test.describe('signed in', () => {
  test.use({ refusals: ['401 GET /api/artefacts'] });

  test('a session that ends under a person sends them to sign in, saying so', async ({ page }) => {
    await page.goto('/login');
    await landed(page, () => signInAsOperator(page));
    endTheSessionsOf(OPERATOR);
    await page
      .getByRole('navigation', { name: 'Vauban' })
      .getByRole('link', { name: 'Artefacts' })
      .click();

    await expect(page.getByRole('status').filter({ hasText: 'Your session ended' })).toHaveText(
      'Your session ended. Sign in again to return where you were.',
    );
    await expectAccessible(page, 'Sign in, a session ended');
  });
});

test.describe('at the second step', () => {
  test.use({
    refusals: ['401 POST /api/session/recovery-code'],
  });

  test('a recovery code that is not one is refused beside its field', async ({ page, browser }) => {
    await withPasskeyAuthenticator(page);
    await atTheSecondStep(browser, page);
    await page.getByLabel('Recovery code (required)').fill('nothing-like-a-code');
    await page.getByRole('button', { name: 'Use recovery code' }).click();

    await expect(page.locator('#recovery-code-refusal')).toBeVisible();
    await expect(page.getByLabel('Recovery code (required)')).toHaveAccessibleDescription(
      (await page.locator('#recovery-code-refusal').innerText()).trim(),
    );
    await expectAccessible(page, 'Finish signing in, a recovery code refused');
  });

  test('a passkey that does not answer says so, and offers another way', async ({
    page,
    browser,
  }) => {
    test.setTimeout(120_000);
    const forgetThePasskey = await withPasskeyAuthenticator(page);
    await atTheSecondStep(browser, page);
    await forgetThePasskey();
    await page.getByRole('button', { name: 'Use a passkey' }).click();

    await expect(page.getByRole('alert')).toHaveText(
      'The passkey did not answer. It works only at the address where it was added. Try again, use another way to sign in, or ask an administrator to reset your second factors.',
      { timeout: 90_000 },
    );
    await expect(page.getByLabel('Recovery code (required)')).toBeVisible();
    await expectAccessible(page, 'Finish signing in, the passkey silent');
  });

  test('a pending sign-in that ended under a step sends back to sign in, saying why', async ({
    page,
    browser,
  }) => {
    await withPasskeyAuthenticator(page);
    const person = await atTheSecondStep(browser, page);
    endTheSessionsOf(person.name);
    await page.getByLabel('Recovery code (required)').fill('nothing-like-a-code');
    await page.getByRole('button', { name: 'Use recovery code' }).click();

    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in to your account');
    await expect(page.getByRole('alert')).not.toBeEmpty();
    await expectAccessible(page, 'Sign in, the pending sign-in ended');
  });
});

test.describe('enrolling', () => {
  test.use({ refusals: ['422 POST /api/session/enrolment/totp/*/confirmation'] });

  test('a code that does not match the setup key is refused while enrolling', async ({
    page,
    browser,
  }) => {
    const administrator = await administratorSignedIn(browser);
    await administrator.goto('/settings/principals');
    await administrator.getByRole('button', { name: 'Require of everyone' }).click();
    await expect(administrator.getByText('Required of everyone.', { exact: true })).toBeVisible();
    try {
      await page.goto(await invitedBy(administrator, `remy-${Date.now()}`));
      await page.getByLabel('Choose a password (required)').fill(PASSWORD);
      await page.getByRole('button', { name: 'Join' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('Set up a second factor');
      await expect(page.getByRole('button', { name: 'Use an authenticator app' })).toBeFocused();
      await page.getByRole('button', { name: 'Use an authenticator app' }).click();
      const code = page.getByLabel(/Code from your authenticator app/);
      await expect(code).toBeFocused();
      await code.fill('000000');
      await page.getByRole('button', { name: 'Confirm' }).click();

      await expect(code).toHaveAccessibleDescription(/not right/);
      await expect(code).toHaveAttribute('aria-invalid', 'true');
      await expectAccessible(page, 'Set up a second factor, a code refused');
    } finally {
      await administrator.reload();
      await administrator.getByRole('button', { name: 'Leave to each' }).click();
      await expect(administrator.getByText('Left to each.', { exact: true })).toBeVisible();
      await administrator.context().close();
    }
  });
});
