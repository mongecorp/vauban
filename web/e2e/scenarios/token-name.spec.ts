import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['422 POST /api/tokens'] });

test('a token named as a person names their laptop is refused for its name, and the field says the rule', async ({
  page,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/tokens');
  const name = page.getByLabel('Name (required)');
  await expect(name).toHaveAccessibleDescription(/lowercase/i);

  await name.fill('Dogfood laptop');
  await page.getByRole('button', { name: 'Create token' }).click();

  await expect(page.getByText('urn:vauban:problem:token-name-invalid')).toBeVisible();
  await expect(page.getByText('Dogfood laptop — shown once, here, now')).toBeHidden();
  await expectAccessible(page, 'Get set up, a name refused');
});
