import { expect, test } from './scenario';

test('the password reveal names one action and conveys its state by being pressed', async ({
  page,
}) => {
  await page.goto('/login');
  await page.getByLabel('Password (required)').fill('a secret being typed');
  const reveal = page.getByRole('button', { name: 'Show password' });

  await reveal.click();

  await expect(page.getByLabel('Password (required)')).toHaveAttribute('type', 'text');
  await expect(page.getByRole('button', { name: 'Show password', pressed: true })).toBeVisible();
});
