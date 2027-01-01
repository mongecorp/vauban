import { execFileSync } from 'node:child_process';
import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  expect,
  expectAccessible,
  letFiveMinutesPass,
  test,
  whileServeIsStopped,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({
  refusals: [
    '502 GET /api/invitations',
    '502 GET /api/sign-up-requests',
    '502 GET /api/principals',
    '502 GET /api/second-factor-policy',
    '502 PUT /api/second-factor-policy',
    '403 PUT /api/second-factor-policy',
    '403 POST /api/session/proof',
  ],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** A person invited by the operator on `administrator`, who joined in a browser of their own. */
async function joined(browser: Browser, administrator: Page): Promise<string> {
  const name = `jesse-${Date.now()}`;
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  const joining = await (await browser.newContext()).newPage();
  await joining.goto(link!.trim());
  await joining.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await joining.getByRole('button', { name: 'Join' }).click();
  await expect(joining.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return name;
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

test('principals that cannot be read are refused in words', async ({ page }) => {
  await signedIn(page);
  await page.goto('/settings');
  await whileServeIsStopped(async () => {
    await page.getByRole('link', { name: /Principals/ }).click();
    await expect(page.getByRole('alert')).not.toBeEmpty();
    await expectAccessible(page, 'Principals, unavailable');
  });
});

test('with no invitation pending and no request waiting, each list says so', async ({ page }) => {
  seeded('DELETE FROM invitation; DELETE FROM sign_up_request');
  await signedIn(page);
  await page.goto('/settings/principals');

  await page.getByRole('tab', { name: 'Invitations (0)' }).click();
  await expect(page.getByText('No invitation is pending.')).toBeVisible();
  await page.getByRole('tab', { name: 'Sign-up (0)' }).click();
  await expect(page.getByText('No request is waiting.')).toBeVisible();
  await expectAccessible(page, 'Principals, nothing pending');
});

test('a wrong password asked as proof is refused in the dialog, and nothing changes', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/settings/principals');
  letFiveMinutesPass(OPERATOR);
  await page.getByRole('button', { name: 'Require of everyone' }).click();
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await proof.getByLabel('Your password (required)').fill('not the password at all');
  await proof.getByRole('button', { name: 'Confirm' }).click();

  await expect(proof.getByRole('alert')).not.toBeEmpty();
  await expectAccessible(page, 'Principals, a proof refused');
  await proof.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByText('Left to each.', { exact: true })).toBeVisible();
});

test('resetting a person’s second factors asks first, then says it is done', async ({
  page,
  browser,
}) => {
  await signedIn(page);
  const name = await joined(browser, page);
  await page.goto('/settings/principals');
  await page.getByRole('button', { name: `Reset second factors of ${name}…` }).click();
  await expectAccessible(page, 'Principals, asked before resetting second factors');
  await page.getByRole('button', { name: 'Reset second factors', exact: true }).click();

  await expect(toasts(page)).toHaveText(`The second factors of ${name} are reset.`);
  await expectAccessible(page, 'Principals, second factors reset');
});

test('a switch the server cannot answer is refused over the page, and stays as it was', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/settings/principals');
  await expect(page.getByText('Left to each.', { exact: true })).toBeVisible();
  await whileServeIsStopped(async () => {
    await page.getByRole('button', { name: 'Require of everyone' }).click();
    await expect(toasts(page)).toContainText('Could not require a second factor');
    await expect(page.getByText('Left to each.', { exact: true })).toBeVisible();
    await expectAccessible(page, 'Principals, a switch refused');
  });
});
