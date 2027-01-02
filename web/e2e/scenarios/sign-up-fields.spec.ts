import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['422 POST /api/sign-up-requests'] });

async function signUpOpen(page: Page): Promise<Page> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/settings/principals');
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await expect(page.getByText(/^Sign-up is (open|closed)\.$/)).toBeVisible();
  if (await page.getByRole('button', { name: 'Open sign-up' }).isVisible()) {
    await page.getByRole('button', { name: 'Open sign-up' }).click();
  }
  await expect(page.getByText('Sign-up is open.')).toBeVisible();
  const visitor = await page
    .context()
    .browser()!
    .newContext({ storageState: { cookies: [], origins: [] } });
  const asking = await visitor.newPage();
  await asking.goto('/signup');
  return asking;
}

/** Leaves sign-up closed, as the scenarios after these expect to find it. */
async function signUpClosed(page: Page): Promise<void> {
  await page.goto('/settings/principals');
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await page.getByRole('button', { name: 'Close sign-up' }).click();
  await expect(page.getByText('Sign-up is closed.')).toBeVisible();
}

test('sign-up says what a name may hold before anything is typed', async ({ page }) => {
  const asking = await signUpOpen(page);

  await expect(asking.getByLabel('Name (required)')).toHaveAccessibleDescription(/lowercase/i);
  await signUpClosed(page);
});

test('a refused name is marked on the name field and described there', async ({ page }) => {
  const asking = await signUpOpen(page);
  await asking.getByLabel('Name (required)').fill('Jordan Lee');
  await asking.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await asking.getByRole('button', { name: 'Ask for an account' }).click();

  const name = asking.getByLabel('Name (required)');
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(name).toHaveAccessibleDescription(/A name /);
  await expect(asking.getByLabel('Choose a password (required)')).not.toHaveAttribute(
    'aria-invalid',
    'true',
  );
  await expectAccessible(asking, 'Sign up, a name refused');
  await signUpClosed(page);
});

test('a refused password is marked on the password field and described there', async ({ page }) => {
  const asking = await signUpOpen(page);
  await asking.getByLabel('Name (required)').fill(`jordan-${Date.now()}`);
  await asking.getByLabel('Choose a password (required)').fill('password123');
  await asking.getByRole('button', { name: 'Ask for an account' }).click();

  const password = asking.getByLabel('Choose a password (required)');
  await expect(password).toHaveAttribute('aria-invalid', 'true');
  await expect(password).toHaveAccessibleDescription(/15 characters/);
  await expectAccessible(asking, 'Sign up, a password refused');
  await signUpClosed(page);
});
