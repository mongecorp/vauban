import { accessibilityViolations } from '../a11y/axe';
import { signInAsOperator } from '../principal';
import { expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

for (const colorScheme of ['light', 'dark'] as const) {
  test(`a primary button the pointer rests on reads at AA contrast in the ${colorScheme} theme`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme });
    await page.goto('/login');
    await signInAsOperator(page);
    await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
    await page.goto('/supply/settings/tokens');

    await page.getByRole('button', { name: 'Create token' }).hover();

    expect(await accessibilityViolations(page), 'AXE violations under the pointer').toEqual([]);
  });

  test(`a primary button the keyboard rests on reads at AA contrast in the ${colorScheme} theme`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme });
    await page.goto('/login');
    await signInAsOperator(page);
    await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
    await page.goto('/supply/settings/tokens');

    await page.getByRole('button', { name: 'Create token' }).focus();

    expect(await accessibilityViolations(page), 'AXE violations under the focus').toEqual([]);
  });
}
