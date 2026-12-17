import { Page } from '@playwright/test';

/** Where the setup project keeps the bootstrap principal's signed-in browser state. */
export const SIGNED_IN = 'e2e/.auth/signed-in.json';

/** Signs in through the sign-in screen as the bootstrap principal tests/e2e/run.sh gives serve. */
export async function signInAsOperator(page: Page): Promise<void> {
  await signInAs(page, {
    name: process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '',
    password: process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '',
  });
}

/** Signs in through the sign-in screen with a name and a password. */
export async function signInAs(
  page: Page,
  principal: { name: string; password: string },
): Promise<void> {
  await page.getByLabel('Name').fill(principal.name);
  await page.getByLabel('Password (required)').fill(principal.password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}
