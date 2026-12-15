import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('signed out, an address the SPA does not know says so and offers a way on', async ({
  page,
}) => {
  await page.goto('/supply/no-such-screen');

  await expect(page).toHaveURL(/\/supply\/no-such-screen$/);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByRole('main').getByRole('link')).not.toHaveCount(0);
  await expectAccessible(page, 'an unknown address, signed out');
});

test('signed in, an address the SPA does not know says so and offers a way on', async ({
  page,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();

  await page.goto('/no-such-screen');

  await expect(page).toHaveURL(/\/no-such-screen$/);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByRole('main').getByRole('link')).not.toHaveCount(0);
  await expectAccessible(page, 'an unknown address, signed in');
});
