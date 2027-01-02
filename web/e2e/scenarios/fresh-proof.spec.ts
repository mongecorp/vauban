import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, letFiveMinutesPass, signUpLeft, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PASSWORD = process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '';

test.use({
  refusals: [
    '403 POST /api/invitations',
    '403 PUT /api/second-factor-policy',
    '403 PUT /api/sign-up',
  ],
});

/**
 * Signs in, opens Principals with sign-up closed, and lets five minutes pass, as an administrator
 * coming back to it.
 */
async function onPrincipalsFiveMinutesLater(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await signUpLeft(page, 'closed');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Principals');
  letFiveMinutesPass(OPERATOR);
}

/** Answers the proof a change asks for with the operator's password. */
async function proveItIsThem(page: Page): Promise<void> {
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(proof).toBeVisible();
  await expectAccessible(page, 'the proof a change asks for');
  await proof.getByLabel('Your password (required)').fill(PASSWORD);
  await proof.getByRole('button', { name: 'Confirm' }).click();
  await expect(proof).toBeHidden();
}

test('an administrator signed in more than five minutes ago invites a person once they prove it is them', async ({
  page,
}) => {
  const name = `invitee-${Date.now()}`;
  await onPrincipalsFiveMinutesLater(page);

  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await proveItIsThem(page);

  await expect(page.getByText(`The link for ${name} — shown once, here, now`)).toBeVisible();
  await expectAccessible(page, 'an invitation just issued');
});

test('an administrator signed in more than five minutes ago requires a second factor of everyone once they prove it is them', async ({
  page,
}) => {
  await onPrincipalsFiveMinutesLater(page);

  await page.getByRole('button', { name: 'Require of everyone' }).click();
  await proveItIsThem(page);

  await expect(page.getByText('Required of everyone.', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Leave to each' }).click();
  await expect(page.getByText('Left to each.', { exact: true })).toBeVisible();
});

test('an administrator signed in more than five minutes ago opens sign-up once they prove it is them', async ({
  page,
}) => {
  await onPrincipalsFiveMinutesLater(page);

  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await page.getByRole('button', { name: 'Open sign-up' }).click();
  await proveItIsThem(page);

  await expect(page.getByText('Sign-up is open.')).toBeVisible();
  await page.getByRole('button', { name: 'Close sign-up' }).click();
  await expect(page.getByText('Sign-up is closed.')).toBeVisible();
});
