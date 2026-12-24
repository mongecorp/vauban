import { Cookie, Page } from '@playwright/test';
import { deletedManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  joined,
  syncAdvisory,
  test,
  untilWorkHasCaughtUp,
  whileNoFeedHasSynced,
  whileServeIsStopped,
  whileTheFeedsAreADayOld,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/findings';
/** A repository whose one artefact has more findings than a page of the register holds. */
const PAGED = 'scenarios/findings-paged';
const PER_PAGE = 50;

test.use({
  refusals: [
    '403 GET /api/getting-started',
    '502 GET /api/findings',
    '502 GET /api/findings/total',
  ],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
}

/** An advisory `id` against every version of the Debian package `affected`. */
function flawIn(affected: string, id: string) {
  return {
    id,
    modified: new Date().toISOString(),
    summary: `A flaw in ${affected}.`,
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: affected },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  };
}

/** An advisory against a package only the artefact pushed with it holds, and that artefact's digest. */
async function affectedArtefact(page: Page, advisory: string): Promise<string> {
  const affected = `scenarios-findings-${Date.now()}`;
  syncAdvisory(flawIn(affected, advisory));
  return pushedImage(page.request, OPERATOR, REPOSITORY, `findings-${Date.now()}`, [
    { name: affected, version: '1.0' },
  ]);
}

/** The findings row naming `advisory`, reloaded until the artefact pushed for it is matched. */
async function rowOf(page: Page, advisory: string) {
  const row = page.getByRole('button', { name: new RegExp(`^${advisory}\\b`) });
  await expect(async () => {
    await page.goto('/supply/findings');
    await expect(row).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 60_000 });
  return row;
}

test('a finding expands to the artefacts its advisory affects, and where each is held', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  const advisory = `SCENARIOS-FINDINGS-${Date.now()}`;
  const digest = await affectedArtefact(page, advisory);
  const row = await rowOf(page, advisory);

  await row.click();

  await expect(row).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByRole('link', { name: digest })).toBeVisible();
  await expect(page.getByText(`Held, in ${REPOSITORY}`)).toBeVisible();
  await expectAccessible(page, 'Findings, row expanded');
});

test('an expanded finding folds away when its advisory is activated again', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  const advisory = `SCENARIOS-FINDINGS-${Date.now()}`;
  const digest = await affectedArtefact(page, advisory);
  const row = await rowOf(page, advisory);
  await row.click();
  await expect(page.getByRole('link', { name: digest })).toBeVisible();

  await row.click();

  await expect(row).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByRole('link', { name: digest })).toBeHidden();
});

test('a person who may read nothing is told there are no findings, as of which advisory set', async ({
  page,
  browser,
}) => {
  const administrator = await (await browser.newContext()).newPage();
  await signedIn(administrator);
  await joined(administrator, page, `ines-${Date.now()}`);
  await administrator.context().close();

  await page.goto('/supply/findings');

  await expect(
    page.getByText(/No findings across the repositories you can read, as of advisory set \d+\./),
  ).toBeVisible();
  await expectAccessible(page, 'Findings, nothing found');
});

test.describe('to a person who reads one repository, of more findings than a page holds', () => {
  let session: Cookie[] = [];
  let affected = '';
  let digest = '';

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(180_000);
    const at = Date.now();
    affected = `scenarios-paged-${at}`;
    const administrator = await (await browser.newContext()).newPage();
    const reader = await (await browser.newContext()).newPage();
    await signedIn(administrator);
    await joined(administrator, reader, `lena-${at}`);
    applyDeclaration(`${PAGED};read=${OPERATOR}+lena-${at};write=${OPERATOR}`);
    syncAdvisory(
      ...Array.from({ length: PER_PAGE + 1 }, (_, nth) =>
        flawIn(affected, `SCENARIOS-PAGED-${at}-${nth}`),
      ),
    );
    digest = await pushedImage(administrator.request, OPERATOR, PAGED, `paged-${at}`, [
      { name: affected, version: '1.0' },
    ]);
    await expect(async () => {
      await reader.goto('/supply/findings');
      await expect(reader.getByRole('button', { name: 'Show more' })).toBeVisible({
        timeout: 2_000,
      });
    }).toPass({ timeout: 60_000 });
    session = await reader.context().cookies();
    await reader.context().close();
    await administrator.context().close();
  });

  test.beforeEach(({ page }) => page.context().addCookies(session));

  /** Takes the artefact away, so its findings crowd no other scenario's off the first page. */
  test.afterAll(async ({ browser }) => {
    const administrator = await (await browser.newContext()).newPage();
    await signedIn(administrator);
    applyDeclaration(`${PAGED};read=${OPERATOR};write=${OPERATOR}`);
    await deletedManifest(administrator.request, OPERATOR, PAGED, digest);
    await untilWorkHasCaughtUp();
    await administrator.context().close();
  });

  function rows(page: Page) {
    return page.getByRole('row').filter({ hasText: 'SCENARIOS-PAGED-' });
  }

  test('until the findings are read, their place is held, hidden from assistive technology', async ({
    page,
  }) => {
    let answer = () => {};
    const held = new Promise<void>((resolve) => (answer = resolve));
    await page.route('**/api/findings', async (route) => {
      await held;
      await route.continue();
    });

    await page.goto('/supply/findings');

    await expect(page.locator('main [aria-hidden="true"] > hlm-skeleton')).toHaveCount(5);
    await expectAccessible(page, 'Findings, loading');
    answer();
    await expect(rows(page)).toHaveCount(PER_PAGE);
  });

  test('a filter nothing passes says so, and clears alone', async ({ page }) => {
    await page.goto('/supply/findings');
    await page.getByLabel('Released only').check();
    await page.getByRole('button', { name: 'Filter', exact: true }).click();

    await expect(page.getByText('No advisory matches these filters.')).toBeVisible();
    await expectAccessible(page, 'Findings, a filter matching nothing');

    await page.getByRole('button', { name: 'Clear released' }).click();
    await expect(rows(page)).toHaveCount(PER_PAGE);
  });

  test('before any feed synced, the findings say that none has', async ({ page }) => {
    await whileNoFeedHasSynced(async () => {
      await page.goto('/supply/findings');

      await expect(page.getByText(/· no feed has synced yet/)).toBeVisible();
      await expectAccessible(page, 'Findings, before any sync');
    });
  });

  test('with the feeds a day old, advisory feeds are said to be degraded above the findings', async ({
    page,
  }) => {
    await whileTheFeedsAreADayOld(async () => {
      await page.goto('/supply/findings');

      await expect(page.getByText(/Degraded: advisory feeds/)).toBeVisible();
      await expect(rows(page)).toHaveCount(PER_PAGE);
      await expectAccessible(page, 'Findings, advisory feeds degraded');
    });
  });

  test('a sync between two pages is said, and the findings are read again from the start', async ({
    page,
  }) => {
    await page.goto('/supply/findings');
    await expect(rows(page)).toHaveCount(PER_PAGE);
    syncAdvisory(flawIn(`${affected}-held-nowhere`, `SCENARIOS-BETWEEN-PAGES-${Date.now()}`));

    await page.getByRole('button', { name: 'Show more' }).click();

    await expect(
      page.getByText(/Advisory set \d+ was committed while this list was read/),
    ).toBeVisible();
    await expect(rows(page)).toHaveCount(PER_PAGE);
    await expectAccessible(page, 'Findings, a sync between two pages');

    await page.getByRole('button', { name: /^Read from the start, as of advisory set/ }).click();
    await page.getByRole('button', { name: 'Show more' }).click();
    await expect(rows(page)).toHaveCount(PER_PAGE + 1);
  });

  test('once the server is gone, the total is said not to be counted, then the findings not to be read', async ({
    page,
  }) => {
    let count = () => {};
    const held = new Promise<void>((resolve) => (count = resolve));
    await page.route('**/api/findings/total', async (route) => {
      await held;
      await route.continue();
    });
    await page.goto('/supply/findings');
    await expect(rows(page)).toHaveCount(PER_PAGE);

    await whileServeIsStopped(async () => {
      count();
      await expect(page.getByText('The total cannot be counted for now.')).toBeVisible();
      await expect(rows(page)).toHaveCount(PER_PAGE);
      await expectAccessible(page, 'Findings, the total refused');

      await page.getByRole('button', { name: 'Filter', exact: true }).click();
      await expect(page.getByRole('alert')).toContainText(
        'The findings cannot be read for now. Try again in a moment.',
      );
      await expectAccessible(page, 'Findings, refused');
    });
  });
});
