import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('the policy in force opens from the rail as rules and as text, through the link the API home offers', async ({
  page,
}) => {
  const read = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/api/policy',
  );
  await page.goto('/supply');

  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Policies' })
    .click();

  expect((await read).status()).toBe(200);
  await expect(page.getByRole('heading', { level: 2, name: 'Rules in force' })).toBeVisible();
  await expect(page.getByRole('textbox', { name: 'Policy as text' })).toHaveValue(/\[\[rules\]\]/);
  expect(await accessibilityViolations(page), 'AXE violations on Policies').toEqual([]);
});
