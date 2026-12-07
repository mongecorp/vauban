import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

const PASSWORD = process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '';

test('an administrator invites a person, copies the link once, and withdraws the invitation', async ({
  page,
}) => {
  const name = `invitee-${Date.now()}`;
  await page.goto('/supply/settings/principals');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Principals');

  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const issued = page.getByText(`The link for ${name} — shown once, here, now`);
  const proof = page.getByRole('dialog');
  await expect(issued.or(proof)).toBeVisible();
  if (await proof.isVisible()) {
    await proof.getByLabel('Your password (required)').fill(PASSWORD);
    await proof.getByRole('button', { name: 'Confirm' }).click();
  }

  await expect(issued).toBeVisible();
  await expect(page.getByText(/http:\/\/localhost:4200\/join#/)).toBeVisible();
  await page.mouse.move(0, 0);
  expect(await accessibilityViolations(page), 'AXE violations on Principals').toEqual([]);
  await page.getByRole('button', { name: `Withdraw the invitation for ${name}` }).click();
  await expect(
    page.getByRole('button', { name: `Withdraw the invitation for ${name}` }),
  ).toBeHidden();
});
