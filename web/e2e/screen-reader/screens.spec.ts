import { expect, test } from '@playwright/test';
import { ROUTES } from '../routes';
import { steady } from './heard';

/** The routes a person reaches before signing in. */
const SIGNED_OUT_ROUTES: readonly string[] = ['/login', '/signup', '/join'];

for (const route of ROUTES) {
  test(`what a screen reader finds on ${route} is as recorded`, async ({ browser, page }) => {
    const reader = SIGNED_OUT_ROUTES.includes(route)
      ? await (await browser.newContext()).newPage()
      : page;
    await reader.goto(route);
    await expect(reader.getByRole('heading', { level: 1 })).toBeVisible();
    await reader.waitForLoadState('networkidle');

    const tree = steady(await reader.locator('body').ariaSnapshot());

    expect(tree).toMatchSnapshot(
      `${route.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'overview'}.yaml`,
    );
  });
}
