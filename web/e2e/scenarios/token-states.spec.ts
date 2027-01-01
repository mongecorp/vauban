import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  expect,
  expectAccessible,
  letFiveMinutesPass,
  test,
  whileServeIsStopped,
  whileServeNamesNoPublicAddress,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PASSWORD = process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({
  refusals: ['502 GET /api/tokens', '403 POST /api/tokens', '404 DELETE /api/tokens/*'],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Opens Get set up from the menu, as a person signed in does. */
async function openGetSetUp(page: Page): Promise<void> {
  await page.getByRole('button', { name: `Signed in as ${OPERATOR}` }).click();
  await page.getByRole('menuitem', { name: 'Get set up' }).click();
}

test('tokens that cannot be read are said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await whileServeIsStopped(async () => {
    await openGetSetUp(page);
    await expect(
      page.getByText('Your tokens are unavailable for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Get set up, tokens unavailable');
  });
});

test('minting a token more than five minutes after signing in asks to prove it is them, then leads to its secret', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/settings/tokens');
  letFiveMinutesPass(OPERATOR);
  const name = `build-agent-${Date.now()}`;
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();

  const asking = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(asking).toBeVisible();
  await expectAccessible(page, 'Get set up, proof asked');
  await asking.getByLabel('Your password (required)').fill(PASSWORD);
  await asking.getByRole('button', { name: 'Confirm' }).click();

  await expect(asking).toBeHidden();
  await expect(page.getByText(`${name} — shown once, here, now`)).toBeFocused();
});

test('an install that names no public address says where registry clients log in is unnamed', async ({
  page,
}) => {
  await signedIn(page);
  await whileServeNamesNoPublicAddress(async () => {
    await page.goto('/supply/settings/tokens');
    await expect(
      page.getByText('The operator has not named where registry clients log in.'),
    ).toBeVisible();
    await expectAccessible(page, 'Get set up, no registry named');
  });
});

test('revoking a token already revoked elsewhere is refused over the page, until it is closed', async ({
  page,
}) => {
  const name = `old-laptop-${Date.now()}`;
  await signedIn(page);
  const minted = await page.request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name, expiresInDays: 30 },
  });
  expect(minted.status(), await minted.text()).toBe(201);
  await page.goto('/supply/settings/tokens');
  const elsewhere = await page.context().newPage();
  await elsewhere.goto('/supply/settings/tokens');
  await elsewhere.getByRole('button', { name: `Revoke ${name}…` }).click();
  await elsewhere.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click();
  await expect(
    elsewhere.getByRole('main').getByRole('listitem').filter({ hasText: name }),
  ).toContainText('kept for audit');
  await elsewhere.close();

  await page.getByRole('button', { name: `Revoke ${name}…` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click();

  await expect(toasts(page)).toContainText(`Could not revoke the token ${name}.`);
  await expectAccessible(page, 'Get set up, a revocation refused');

  const asked = page.getByRole('button', { name: `Revoke ${name}…` });
  await asked.focus();
  await page.keyboard.press('Alt+t');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Close toast' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(toasts(page)).toHaveCount(0);
  await expect(asked).toBeFocused();
});
