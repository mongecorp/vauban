import { test as teardown } from '@playwright/test';
import { Caller, proveOperator, requireSecondFactors } from '../second-factors';
import { OPERATOR_SESSION } from './policy';

teardown('leave the second factor to each principal again', async ({ playwright, baseURL }) => {
  const caller = await Caller.resumed(playwright, baseURL!, OPERATOR_SESSION);
  await proveOperator(caller);

  await requireSecondFactors(caller, false);
  await caller.dispose();
});
