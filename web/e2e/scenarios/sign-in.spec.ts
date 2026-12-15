import { landingOf } from '../landing';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('an operator signs in with a name and a password and lands where the install stands', async ({
  page,
}) => {
  await page.goto('/login');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in to your account');
  await expectAccessible(page, 'Sign in');

  const landing = await landingOf(page, () => signInAsOperator(page));

  await expect(page).toHaveURL(landing);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await expectAccessible(page, landing);
});
