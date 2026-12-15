import { signInAsOperator } from '../principal';
import { expect, expectAccessible, letFiveMinutesPass, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['403 POST /api/tokens'] });

test('an operator signed in more than five minutes ago creates a token from Get started, once they prove it is them', async ({
  page,
}) => {
  const name = `laptop-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/start');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get started');
  await expectAccessible(page, 'Get started');
  letFiveMinutesPass(OPERATOR);

  await page.getByRole('link', { name: 'Get set up' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get set up');
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(proof).toBeVisible();
  await expectAccessible(page, 'the proof a token asks for');
  await proof
    .getByLabel('Your password (required)')
    .fill(process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '');
  await proof.getByRole('button', { name: 'Confirm' }).click();

  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();
  await expect(page.getByRole('button', { name: `Copy the token ${name}` })).toBeVisible();
  await expectAccessible(page, 'a token just created');
});
