import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('an administrator sees how far the install has come from Get started', async ({ page }) => {
  await page.goto('/supply/start');

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get started');
  await expect(page.getByText(/^\d of 5$/)).toBeVisible();
  await expect(page.getByRole('heading', { level: 2 })).toHaveText([
    '1 · Create a repository',
    '2 · Push an artefact',
    '3 · Review its composition',
    '4 · Preview what policy blocks',
    '5 · Turn on enforcement',
  ]);
  expect(await accessibilityViolations(page), 'AXE violations on Get started').toEqual([]);
});
