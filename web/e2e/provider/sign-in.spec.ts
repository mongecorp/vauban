import { expect, test } from '@playwright/test';

// The person deploy/local/dex.yaml declares.
const EMAIL = 'journey@vauban.localhost';
const PASSWORD = 'journey-password';
const NAME = 'journey';

test('a person signs in through the identity provider and lands signed in', async ({ page }) => {
  await page.goto('/login');

  await page.getByRole('button', { name: 'Sign in with your identity provider' }).click();
  await page.getByPlaceholder('email address').fill(EMAIL);
  await page.getByPlaceholder('password').fill(PASSWORD);
  // The identity provider's own form, in its own words.
  await page.getByRole('button', { name: 'Login' }).click();

  await expect(page).toHaveURL(/\/supply$/);
  const session = await page.request.get('/api/session');
  expect(session.status()).toBe(200);
  expect((await session.json()).principal.name).toBe(NAME);
});
