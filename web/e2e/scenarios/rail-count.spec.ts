import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test, untilWorkHasCaughtUp } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test("the rail's Get started count follows a step done from a terminal", async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await untilWorkHasCaughtUp();
  await page.goto('/supply/start');
  const progress = page.getByRole('main').getByText(/^\d of 5$/);
  const before = Number((await progress.innerText()).charAt(0));

  applyDeclaration(`scenarios/rail-count;read=${OPERATOR};enforce`);
  const rail = page.getByRole('navigation', { name: 'Supply' });
  await rail.getByRole('link', { name: 'Overview' }).click();
  await rail.getByRole('link', { name: /^Get started/ }).click();

  await expect(progress).toHaveText(`${before + 1} of 5`);
  await expect(rail.getByRole('link', { name: /^Get started/ })).toHaveAccessibleName(
    new RegExp(`${before + 1} of 5`),
  );
});
