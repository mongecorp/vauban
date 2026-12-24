import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { totpCode } from '../second-factors';
import {
  announced,
  expect,
  expectAccessible,
  letFiveMinutesPass,
  listenForAnnouncements,
  test,
  whileServeIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

/** A person an administrator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<string> {
  const name = `morgan-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  await administrator.goto('/supply/settings/principals');
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return name;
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

/** An authenticator that is there, but whose person declines every ceremony. */
async function withADecliningAuthenticator(page: Page): Promise<void> {
  const authenticator = await page.context().newCDPSession(page);
  await authenticator.send('WebAuthn.enable');
  await authenticator.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: false,
      isUserConsenting: false,
      automaticPresenceSimulation: true,
    },
  });
}

test.use({
  refusals: [
    '502 GET /api/second-factors',
    '403 POST /api/second-factors/recovery-codes',
    '403 POST /api/second-factors/passkeys',
    '422 POST /api/second-factors/totp/*/confirmation',
  ],
});

test('second factors that cannot be read are said to be unavailable for now', async ({
  page,
  browser,
}) => {
  const name = await joined(browser, page);
  await whileServeIsStopped(async () => {
    await page.getByRole('button', { name: `Signed in as ${name}` }).click();
    await page.getByRole('menuitem', { name: 'Your second factors' }).click();
    await expect(
      page.getByText('Your second factors are unavailable for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Your second factors, unavailable');
  });
});

test('issuing new recovery codes more than five minutes after signing in asks to prove the second factor', async ({
  page,
  browser,
}) => {
  await withPasskeyAuthenticator(page);
  const name = await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name of the passkey (required)').fill('Work laptop');
  await page.getByRole('button', { name: 'Create the passkey' }).click();
  await expect(page.getByRole('region', { name: 'Passkeys' })).toContainText('Work laptop');
  letFiveMinutesPass(name);
  await page.getByRole('button', { name: 'Issue new recovery codes…' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Issue new codes' }).click();

  await expect(page.getByRole('dialog', { name: 'Prove it is you' })).toBeVisible();
  await expectAccessible(page, 'Your second factors, proof asked');
});

test('a wrong first code is refused beside its field, without an error code', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add an authenticator app' }).click();
  await page.getByLabel('Name of the authenticator app (required)').fill('Phone');
  const code = page.getByLabel('Code from your authenticator app (required)');
  await code.fill('000000');
  await code.press('Enter');

  await expect(code).toHaveAccessibleDescription(/not right/);
  await expect(code).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByRole('button', { name: 'Copy error code' })).toHaveCount(0);
  await expectAccessible(page, 'Your second factors, a first code refused');
});

test('cancelling an authenticator app puts the focus back on adding one', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add an authenticator app' }).click();

  await page.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByRole('button', { name: 'Add an authenticator app' })).toBeFocused();
  await expectAccessible(page, 'Your second factors, an authenticator app cancelled');
});

test('adding a passkey puts the focus in its name', async ({ page, browser }) => {
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');

  await page.getByRole('button', { name: 'Add a passkey' }).click();

  await expect(page.getByLabel('Name of the passkey (required)')).toBeFocused();
  await expectAccessible(page, 'Your second factors, a passkey being named');
});

test('cancelling a passkey puts the focus back on adding one', async ({ page, browser }) => {
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add a passkey' }).click();

  await page.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByRole('button', { name: 'Add a passkey' })).toBeFocused();
  await expectAccessible(page, 'Your second factors, a passkey cancelled');
});

/** Names and creates a passkey through the page, as a person does. */
async function addedPasskey(page: Page, name: string): Promise<void> {
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name of the passkey (required)').fill(name);
  await page.getByRole('button', { name: 'Create the passkey' }).click();
}

/** Names an authenticator app and confirms it with the code its setup key gives, as a person does. */
async function addedAuthenticatorApp(page: Page, name: string): Promise<void> {
  await page.getByRole('button', { name: 'Add an authenticator app' }).click();
  const secret = (await page.locator('code').first().textContent())!.trim();
  await page.getByLabel('Name of the authenticator app (required)').fill(name);
  const code = page.getByLabel('Code from your authenticator app (required)');
  await code.fill(totpCode(secret));
  await code.press('Enter');
}

/** Watches `section` for its status to change, and keeps what had the focus at that moment. */
function watchFocusWhenSaid(page: Page, section: string): Promise<void> {
  return page.evaluate((section) => {
    const region = document.querySelector(`[aria-labelledby="${section}"]`)!;
    const seen = window as unknown as { focusedWhenSaid?: string };
    new MutationObserver((_, observer) => {
      if (region.querySelector('[role="status"]')?.textContent?.trim()) {
        seen.focusedWhenSaid = document.activeElement?.textContent?.trim();
        observer.disconnect();
      }
    }).observe(region, { childList: true, subtree: true, characterData: true });
  }, section);
}

function focusedWhenSaid(page: Page): Promise<string | undefined> {
  return page.evaluate(() => (window as unknown as { focusedWhenSaid?: string }).focusedWhenSaid);
}

test('a first passkey added leaves the focus on the recovery codes it brings, and says it was added', async ({
  page,
  browser,
}) => {
  await withPasskeyAuthenticator(page);
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await expect(page.getByRole('button', { name: 'Add a passkey' })).toBeVisible();
  await listenForAnnouncements(page);

  await addedPasskey(page, 'Work laptop');

  await expect(page.getByText('Your recovery codes — shown once, here, now')).toBeFocused();
  await expect.poll(() => announced(page)).toBe('Passkey “Work laptop” added.');
  await expectAccessible(page, 'Your second factors, a first passkey added');
});

test('a passkey added after an authenticator app puts the focus back on adding one, then says it was added', async ({
  page,
  browser,
}) => {
  await withPasskeyAuthenticator(page);
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await addedAuthenticatorApp(page, 'Phone');
  await expect(page.getByText('Your recovery codes — shown once, here, now')).toBeFocused();
  await expect(page.getByText('Authenticator app “Phone” added.')).toBeVisible();
  await listenForAnnouncements(page);
  await watchFocusWhenSaid(page, 'passkeys');

  await addedPasskey(page, 'Work laptop');

  await expect(page.getByRole('button', { name: 'Add a passkey' })).toBeFocused();
  await expect.poll(() => announced(page)).toBe('Passkey “Work laptop” added.');
  expect(await focusedWhenSaid(page)).toBe('Add a passkey');
  await expectAccessible(page, 'Your second factors, a passkey added after another factor');
});

test('an authenticator app added after a passkey puts the focus back on adding one, then says it was added', async ({
  page,
  browser,
}) => {
  await withPasskeyAuthenticator(page);
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await addedPasskey(page, 'Work laptop');
  await expect(page.getByText('Your recovery codes — shown once, here, now')).toBeFocused();
  await expect(page.getByText('Passkey “Work laptop” added.')).toBeVisible();
  await listenForAnnouncements(page);
  await watchFocusWhenSaid(page, 'authenticator-apps');

  await addedAuthenticatorApp(page, 'Phone');

  await expect(page.getByRole('button', { name: 'Add an authenticator app' })).toBeFocused();
  await expect.poll(() => announced(page)).toBe('Authenticator app “Phone” added.');
  expect(await focusedWhenSaid(page)).toBe('Add an authenticator app');
  await expectAccessible(
    page,
    'Your second factors, an authenticator app added after another factor',
  );
});

test('a passkey whose fresh proof is cancelled is not said to be added, and stays to be created', async ({
  page,
  browser,
}) => {
  await withPasskeyAuthenticator(page);
  const name = await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await addedAuthenticatorApp(page, 'Phone');
  await expect(page.getByText('Authenticator app “Phone” added.')).toBeVisible();
  letFiveMinutesPass(name);
  await listenForAnnouncements(page);
  await addedPasskey(page, 'Work laptop');
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });

  await proof.getByRole('button', { name: 'Cancel' }).click();

  await expect(proof).toBeHidden();
  await expect(page.getByLabel('Name of the passkey (required)')).toHaveValue('Work laptop');
  await expect(page.getByRole('region', { name: 'Passkeys' })).toContainText(
    'No passkey enrolled.',
  );
  expect(await announced(page)).not.toContain('added');
  await expectAccessible(page, 'Your second factors, a passkey whose proof was cancelled');
});

test('a passkey the person declines to create is refused, and says to try again', async ({
  page,
  browser,
}) => {
  await withADecliningAuthenticator(page);
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await page.getByLabel('Name of the passkey (required)').fill('Work laptop');
  await page.getByRole('button', { name: 'Create the passkey' }).click();

  await expect(page.getByRole('alert')).toHaveText('The passkey did not answer. Try again.');
  await expectAccessible(page, 'Your second factors, a passkey refused');
});

test('new recovery codes are shown once, and leaving is said to lose them', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/second-factors');
  await page.getByRole('button', { name: 'Issue new recovery codes…' }).click();
  const asking = page.getByRole('dialog', { name: 'Replace your recovery codes?' });
  await expect(asking).toContainText('The codes you hold now stop working at once.');
  await expectAccessible(page, 'Your second factors, asked before replacing the codes');
  await asking.getByRole('button', { name: 'Issue new codes' }).click();

  await expect(page.getByText('New recovery codes issued — shown once, here, now')).toBeVisible();
  await expect(page.getByText('Leaving this page loses these.')).toBeVisible();
  await expectAccessible(page, 'Your second factors, new codes shown once');
});
