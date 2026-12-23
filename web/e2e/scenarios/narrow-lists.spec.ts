import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const LONG = 'scenarios/averyveryverylongrepositorysegmentwithnowheretobreak';

/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

/** Pushes an image under the long name, and records turning its enforcement on and off. */
test.beforeAll(async ({ browser }) => {
  applyDeclaration(`${LONG};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`);
  const page = await browser.newPage();
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await pushedImage(page.request, OPERATOR, LONG, 'latest', []);
  const switched = `/api/repository-enforcement/${LONG}`;
  expect((await page.request.put(switched, { headers: SAME_ORIGIN })).status()).toBeLessThan(300);
  expect((await page.request.delete(switched, { headers: SAME_ORIGIN })).status()).toBeLessThan(
    300,
  );
  await page.close();
});

/** Each piece of a table that spills out of its cell, or out of a page that does not scroll it. */
function spilled(page: Page): Promise<string[]> {
  return page.locator('main').evaluate((main) => {
    const width = document.documentElement.clientWidth;
    const spills: string[] = [];
    main.querySelectorAll('table tr').forEach((row, r) => {
      row.querySelectorAll('th, td').forEach((cell, c) => {
        const bounds = cell.getBoundingClientRect();
        const isScrolled = ['auto', 'scroll'].includes(
          getComputedStyle(cell.closest('table')!.parentElement!).overflowX,
        );
        if (!isScrolled && bounds.right > width + 1) spills.push(`${r}:${c} out of the page`);
        cell.querySelectorAll('*').forEach((piece) => {
          for (const box of Array.from(piece.getClientRects())) {
            if (box.width === 0) continue;
            if (box.left < bounds.left - 1 || box.right > bounds.right + 1) {
              spills.push(
                `${r}:${c} ${piece.tagName.toLowerCase()} ${piece.textContent?.trim().slice(0, 30)}`,
              );
              return;
            }
          }
        });
      });
    });
    return spills;
  });
}

async function opened(page: Page, path: string, width: number, colorScheme: 'light' | 'dark') {
  await page.setViewportSize({ width, height: 800 });
  await page.emulateMedia({ colorScheme });
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto(path);
  await expect(page.locator('main table tbody tr').first()).toBeVisible();
}

for (const width of [320, 420]) {
  for (const colorScheme of ['light', 'dark'] as const) {
    const at = `${width} px wide, in the ${colorScheme} theme`;

    test(`the artefacts list keeps a long name in its cell, its link whole, ${at}`, async ({
      page,
    }) => {
      await opened(page, `/supply/artefacts?q=${encodeURIComponent(LONG)}`, width, colorScheme);
      const name = page.getByRole('link', { name: LONG });
      await expect(name).toBeVisible();
      expect(await spilled(page)).toEqual([]);
      const lines = await name.evaluate((link) =>
        Array.from(link.getClientRects()).map(({ right, top, height }) => ({ right, top, height })),
      );
      const last = lines.at(-1)!;
      await page.mouse.click(last.right - 2, last.top + last.height / 2);
      await expect(page).toHaveURL(/\/supply\/artefacts\/sha256:/);
    });

    for (const [list, path] of [
      ['audit', '/supply/audit'],
      ['feeds', '/supply/settings/feeds'],
      ['repositories', `/supply/repositories?prefix=${encodeURIComponent(LONG)}`],
    ] as const) {
      test(`the ${list} list keeps each cell's content in its cell, ${at}`, async ({ page }) => {
        await opened(page, path, width, colorScheme);

        expect(await spilled(page)).toEqual([]);
      });
    }
  }
}
