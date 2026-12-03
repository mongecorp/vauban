import { expect, test as setup } from '@playwright/test';
import { SIGNED_IN, signInAsOperator } from './principal';

setup('sign in as the bootstrap principal', async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);

  await expect(page).toHaveURL(/\/supply$/);
  await page.context().storageState({ path: SIGNED_IN });
});
