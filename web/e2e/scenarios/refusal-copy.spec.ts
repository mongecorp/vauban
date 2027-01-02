import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['422 POST /api/sign-up-requests', '422 POST /api/invitations'] });

/** Opens sign-up as the operator, and answers a page signed out on the sign-up screen. */
async function signUpOpen(page: Page): Promise<Page> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/settings/principals');
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await expect(page.getByText(/^Sign-up is (open|closed)\.$/)).toBeVisible();
  if (await page.getByRole('button', { name: 'Open sign-up' }).isVisible()) {
    await page.getByRole('button', { name: 'Open sign-up' }).click();
  }
  await expect(page.getByText('Sign-up is open.')).toBeVisible();
  const visitor = await page
    .context()
    .browser()!
    .newContext({ storageState: { cookies: [], origins: [] } });
  const asking = await visitor.newPage();
  await asking.goto('/signup');
  return asking;
}

/** Leaves sign-up closed, as the scenarios after these expect to find it. */
async function signUpClosed(page: Page): Promise<void> {
  await page.goto('/settings/principals');
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await page.getByRole('button', { name: 'Close sign-up' }).click();
  await expect(page.getByText('Sign-up is closed.')).toBeVisible();
}

test('a refused name reads as a sentence, without markup', async ({ page }) => {
  const asking = await signUpOpen(page);
  await asking.getByLabel('Name (required)').fill('Jordan Lee');
  await asking.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await asking.getByRole('button', { name: 'Ask for an account' }).click();

  const refusal = asking.getByRole('alert');
  await expect(refusal).toContainText(/^A name /);
  await expect(refusal).not.toContainText('`');
  await signUpClosed(page);
});

test('a refused password names the rule as the field states it', async ({ page }) => {
  const asking = await signUpOpen(page);
  await asking.getByLabel('Name (required)').fill(`jordan-${Date.now()}`);
  await asking.getByLabel('Choose a password (required)').fill('password123');
  await asking.getByRole('button', { name: 'Ask for an account' }).click();

  await expect(asking.getByRole('alert')).toContainText(/at least 15 characters/i);
  await signUpClosed(page);
});

test('an invitation refused for its name reads as a sentence, without markup', async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/settings/principals');
  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill('Jordan Lee');
  await page.getByRole('button', { name: 'Invite', exact: true }).click();

  await expect(page.getByRole('alert').first()).toContainText('A name ');
  await expect(page.getByRole('alert').first()).not.toContainText('`');
});
