import { Page } from '@playwright/test';

/** Where the setup project keeps the bootstrap principal's signed-in browser state. */
export const SIGNED_IN = 'e2e/.auth/signed-in.json';

/** Signs in through the login screen as the bootstrap principal tests/e2e/run.sh gives serve. */
export async function signInAsOperator(page: Page): Promise<void> {
  await page.getByLabel('Name').fill(process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '');
  await page.getByLabel('Password').fill(process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '');
  await page.getByRole('button', { name: 'Login' }).click();
}
