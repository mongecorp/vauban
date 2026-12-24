import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['422 POST /api/tokens', '409 POST /api/tokens'] });

test('a token named as a person names their laptop is refused by its name field, which says the rule', async ({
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

  await expect(name).toHaveAccessibleDescription(/A token's name is 1 to 64/);
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(name).toBeFocused();
  await expect(page.getByRole('button', { name: 'Copy error code' })).toHaveCount(0);
  await expect(page.getByText('Dogfood laptop — shown once, here, now')).toBeHidden();
  await expectAccessible(page, 'Get set up, a name refused');
});

test('a token’s name already taken is refused by its field, which is left once it is edited', async ({
  page,
}) => {
  const taken = `laptop-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/tokens');
  const name = page.getByLabel('Name (required)');
  await name.fill(taken);
  await page.getByRole('button', { name: 'Create token' }).click();
  await expect(page.getByText(`${taken} — shown once, here, now`)).toBeFocused();

  await name.fill(taken);
  await page.getByRole('button', { name: 'Create token' }).click();

  await expect(name).toHaveAccessibleDescription(/already held/);
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(name).toBeFocused();
  await expectAccessible(page, 'Get set up, a name taken');
  await name.fill(`${taken}-2`);
  await expect(name).not.toHaveAccessibleDescription(/already held/);
});
