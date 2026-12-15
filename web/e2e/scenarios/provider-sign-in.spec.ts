import { expect, expectAccessible, test } from './scenario';

/** The person deploy/local/dex.yaml declares. */
const PERSON = { email: 'journey@vauban.localhost', password: 'journey-password', name: 'journey' };

test('a person signs in through the identity provider, under the policy the build serves', async ({
  page,
}) => {
  await page.goto('/login');
  await expectAccessible(page, 'Sign in, the identity provider offered');
  await page.getByRole('button', { name: 'Sign in with your identity provider' }).click();
  await page.getByPlaceholder('email address').fill(PERSON.email);
  await page.getByPlaceholder('password').fill(PERSON.password);
  // The identity provider's own form, in its own words.
  await page.getByRole('button', { name: 'Login' }).click();

  await expect(page).toHaveURL(/\/supply$/);
  await expect(page.getByRole('button', { name: `Signed in as ${PERSON.name}` })).toBeVisible();
});
