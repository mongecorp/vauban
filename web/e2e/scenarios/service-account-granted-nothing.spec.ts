import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('a token for a service account granted nothing is said to reach nothing', async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/settings/service-accounts');
  const name = `ci-${Date.now()}`;
  await page.getByRole('button', { name: 'Create a service account' }).click();
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create service account' }).click();

  await page.getByRole('button', { name: `Issue a token to ${name}` }).click();

  await expect(
    page.getByText(`${name} is granted nothing yet, so a token would reach nothing.`),
  ).toBeVisible();
  await expectAccessible(page, 'Service accounts, issuing to an account granted nothing');
});
