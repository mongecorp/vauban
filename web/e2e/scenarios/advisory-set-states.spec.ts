import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, syncAdvisory, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** Where tests/scenarios/advisories keeps what the scenarios' feed holds. */
const SEEDED = join(__dirname, '../../../tests/scenarios/advisories');
/** Every advisory the scenarios' feed holds: the seeded ones, and the one tests/scenarios/run.sh adds. */
const HELD = [
  { id: 'scenarios-newest' },
  ...readdirSync(SEEDED).map(
    (file) => JSON.parse(readFileSync(join(SEEDED, file), 'utf8')) as { id: string },
  ),
];

test.use({
  refusals: [
    '404 GET /api/advisory-sets/99999/changes',
    '502 GET /api/advisory-sets/*/changes',
    '502 GET /api/advisory-feeds',
  ],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

test('an advisory set never committed is said not to exist', async ({ page }) => {
  await signedIn(page);
  await page.goto('/advisories/99999');

  await expect(page.getByRole('alert')).toContainText(
    'No advisory set was committed under this version.',
  );
  await expectAccessible(page, 'Advisory set, unknown version');
});

test('the first set says no released artefact became non-compliant under it', async ({ page }) => {
  await signedIn(page);
  await page.goto('/advisories/1');

  await expect(page.getByText('The first advisory set this install committed.')).toBeVisible();
  await expect(page.getByText('No released artefact became non-compliant under it.')).toBeVisible();
  await expectAccessible(page, 'Advisory set 1');
});

test('a set whose only advisory changed again in a later set says it changed no advisory', async ({
  page,
}) => {
  await signedIn(page);
  for (const held of HELD) {
    syncAdvisory({ ...held, modified: new Date().toISOString() });
  }
  await page.goto('/advisories/1');

  await expect(page.getByText('It changed no advisory.')).toBeVisible();
  await expectAccessible(page, 'Advisory set, no advisory changed');
});

test('an advisory set that cannot be read is said to be unavailable for now', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await page.goto('/findings');
  const leading = page
    .getByRole('main')
    .getByRole('link', { name: /advisory set/ })
    .first();
  await expect(leading).toBeVisible();
  await whileServeIsStopped(async () => {
    await leading.click();
    await expect(page.getByRole('alert')).toContainText(
      'The advisory set cannot be read for now. Try again in a moment.',
    );
    await expectAccessible(page, 'Advisory set, unavailable');
  });
});
