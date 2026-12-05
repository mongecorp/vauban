import { test as setup } from '@playwright/test';
import { operator, requireSecondFactors } from '../second-factors';
import { OPERATOR_SESSION } from './policy';

setup('require a second factor of every local principal', async ({ playwright, baseURL }) => {
  const caller = await operator(playwright, baseURL!);
  await caller.keepAt(OPERATOR_SESSION);

  await requireSecondFactors(caller, true);
  await caller.dispose();
});
