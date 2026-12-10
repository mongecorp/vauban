import { expect, test as setup } from '@playwright/test';
import { landingOf } from './landing';
import { SIGNED_IN, signInAsOperator } from './principal';

setup('sign in as the bootstrap principal', async ({ page }) => {
  await page.goto('/login');
  const landing = await landingOf(page, () => signInAsOperator(page));

  await expect(page).toHaveURL(landing);
  await page.context().storageState({ path: SIGNED_IN });
});
