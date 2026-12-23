import { expect, test } from '@playwright/test';
import { ROUTES } from '../routes';
import { accessibilityViolations } from './axe';

for (const colorScheme of ['light', 'dark'] as const) {
  for (const route of ROUTES) {
    test(`no accessibility violations on ${route} in the ${colorScheme} theme`, async ({
      page,
    }) => {
      await page.emulateMedia({ colorScheme });
      await page.goto(route);
      await expect(page.locator('main')).toBeVisible();

      expect(await accessibilityViolations(page), `AXE violations on ${route}`).toEqual([]);
    });
  }
}
