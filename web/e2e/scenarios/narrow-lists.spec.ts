import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, syncAdvisory, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const LONG = 'scenarios/averyveryverylongrepositorysegmentwithnowheretobreak';
/** A tag as a signature carries one: the signed digest, with no place to break. */
const LONG_TAG = `sha256-${'5e'.repeat(32)}.sig`;
const TAGGED = 'scenarios/narrow-tags';

/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

/** Pushes an image under the long name, and records turning its enforcement on and off. */
test.beforeAll(async ({ browser }) => {
  applyDeclaration(
    `${LONG};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR},${TAGGED};read=${OPERATOR};write=${OPERATOR}`,
  );
  const page = await browser.newPage();
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await pushedImage(page.request, OPERATOR, LONG, 'latest', []);
  await pushedImage(page.request, OPERATOR, TAGGED, LONG_TAG, []);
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

/** Whether the page is wider than the window, so it pans sideways. */
function scrollsSideways(page: Page): Promise<boolean> {
  return page.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
  );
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

    test(`the artefacts list wraps a long tag in its cell, and does not scroll sideways, ${at}`, async ({
      page,
    }) => {
      await opened(page, `/supply/artefacts?q=${encodeURIComponent(TAGGED)}`, width, colorScheme);

      await expect(page.getByText(LONG_TAG).first()).toBeVisible();
      expect(await spilled(page)).toEqual([]);
      expect(await scrollsSideways(page)).toBe(false);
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

test('an advisory opened in the findings register shows what it affects without scrolling sideways, 320 px wide', async ({
  page,
}) => {
  const at = Date.now();
  const advisory = `SCENARIOS-NARROW-${at}`;
  const affected = { name: `scenarios-a-package-with-a-long-name-${at}`, version: '1.0' };
  syncAdvisory({
    id: advisory,
    modified: new Date().toISOString(),
    summary: `A flaw in ${affected.name}.`,
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: affected.name },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  await opened(page, '/supply/artefacts', 320, 'light');
  await pushedImage(page.request, OPERATOR, LONG, `narrow-${at}`, [affected]);
  const row = page.getByRole('row').filter({ hasText: advisory });
  await expect(async () => {
    await page.goto('/supply/findings');
    await expect(row).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 60_000 });

  await row.getByRole('button', { name: advisory }).click();

  const region = page.getByRole('region', { name: 'Findings' });
  const detail = region.locator('vb-affected-artefacts');
  await expect(detail.getByText(LONG).first()).toBeVisible();
  const [shown, within] = await Promise.all([detail.boundingBox(), region.boundingBox()]);
  expect(shown!.x + shown!.width).toBeLessThanOrEqual(within!.x + within!.width + 1);
});

test('every tab of an artefact page is in view when it has focus, 320 px wide', async ({
  page,
}) => {
  await opened(page, `/supply/artefacts?q=${encodeURIComponent(LONG)}`, 320, 'light');
  await page.getByRole('link', { name: LONG }).first().click();
  const tabs = page.getByRole('tablist', { name: 'Facets of this artefact' }).getByRole('tab');
  await tabs.first().focus();

  for (const tab of await tabs.all()) {
    await expect(tab).toBeFocused();
    const shown = (await tab.boundingBox())!;
    expect([shown.x >= 0, shown.x + shown.width <= 320]).toEqual([true, true]);
    await page.keyboard.press('ArrowRight');
  }
});

test('Get set up offers a long repository to narrow a token to, and says it is reached, without scrolling sideways, 320 px wide', async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/tokens');

  const choice = page.getByText(`read on ${LONG}`, { exact: true });
  await expect(choice).toBeVisible();
  const reached = page.getByRole('listitem').filter({ hasText: LONG }).last();
  for (const piece of [choice, reached.getByText(LONG), reached.getByText('read write')]) {
    const shown = (await piece.boundingBox())!;
    expect(shown.x + shown.width).toBeLessThanOrEqual(320);
  }
  expect(await scrollsSideways(page)).toBe(false);
});

for (const width of [420, 390, 320]) {
  test(`What is affected keeps each word of its counts in its own column, ${width} px wide`, async ({
    page,
  }) => {
    const advisory = `SCENARIOS-NARROW-COUNTS-${width}-${Date.now()}`;
    syncAdvisory({
      id: advisory,
      modified: new Date().toISOString(),
      summary: 'A flaw in nothing held.',
      affected: [
        {
          package: { ecosystem: 'Debian:12', name: 'scenarios-nothing-held' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
        },
      ],
    });
    await page.setViewportSize({ width, height: 800 });
    await page.goto('/login');
    await signInAsOperator(page);
    await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
    await page.goto(`/supply/affected/${advisory}`);

    const counts = page.getByRole('region', { name: 'What it affects' });
    await expect(counts).toBeVisible();
    const overrun = await counts.evaluate((region) =>
      Array.from(region.children).flatMap((column) => {
        const bounds = column.getBoundingClientRect();
        return Array.from(column.querySelectorAll('p, span, li'))
          .filter((piece) => {
            const range = document.createRange();
            range.selectNodeContents(piece);
            const shown = range.getBoundingClientRect();
            return (
              shown.width > 0 && (shown.left < bounds.left - 1 || shown.right > bounds.right + 1)
            );
          })
          .map((piece) => piece.textContent?.trim());
      }),
    );
    expect(overrun).toEqual([]);
  });
}
