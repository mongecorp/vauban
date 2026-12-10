import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('the artefacts list opens from the rail, through the link the API home offers', async ({
  page,
}) => {
  const list = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/api/artefacts',
  );
  await page.goto('/supply/waivers');

  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Artefacts' })
    .click();

  expect((await list).status()).toBe(200);
  await expect(
    page.getByText('Showing every artefact you may read, newest push first.'),
  ).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on Artefacts').toEqual([]);
});

test('a person narrows the list to the artefacts not yet judged, and the list says so', async ({
  page,
}) => {
  await page.goto('/supply/artefacts');
  await page.getByLabel('Verdict').selectOption('pending');
  const narrowed = page.waitForResponse(
    (response) => new URL(response.url()).searchParams.get('verdict') === 'pending',
  );
  await page.getByRole('button', { name: 'Filter' }).click();

  expect((await narrowed).status()).toBe(200);
  await expect(page.getByText('Showing artefacts pending, newest push first.')).toBeVisible();
});

test('pressing / puts the cursor in the search', async ({ page }) => {
  await page.goto('/supply/artefacts');
  await expect(page.getByText('newest push first.', { exact: false }).first()).toBeVisible();

  await page.keyboard.press('/');

  await expect(page.getByLabel('Search')).toBeFocused();
});
