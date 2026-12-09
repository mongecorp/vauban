import { expect, test } from '@playwright/test';
import { accessibilityViolations } from './axe';

/** Leaves the frame's main region holding only read-only text taller than the viewport. */
async function longReadOnlyPage(page: import('@playwright/test').Page) {
  await page.goto('/supply');
  await expect(page.locator('main')).toBeVisible();
  await page.locator('main').evaluate((main) => {
    const lines = Array.from({ length: 200 }, (_, at) => {
      const line = document.createElement('p');
      line.textContent = `Line ${at + 1} of a read-only page longer than the viewport.`;
      return line;
    });
    main.replaceChildren(...lines);
  });
}

test('a long read-only page scrolls by keyboard', async ({ page }) => {
  await longReadOnlyPage(page);

  expect(await accessibilityViolations(page), 'AXE violations on a long page').toEqual([]);
});

test('the main region shows where focus is once it takes it, and does not take it on load', async ({
  page,
}) => {
  await longReadOnlyPage(page);
  const main = page.locator('main');

  await expect(main).not.toBeFocused();
  await main.focus();
  await page.keyboard.press('ArrowDown');

  await expect(main).toBeFocused();
  await expect.poll(() => main.evaluate((element) => element.scrollTop)).toBeGreaterThan(0);
  expect(await main.evaluate((element) => getComputedStyle(element).boxShadow)).not.toBe('none');
});
