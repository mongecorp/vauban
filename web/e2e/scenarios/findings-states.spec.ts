import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, syncAdvisory, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/findings';

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
}

/** An advisory against a package only the artefact pushed with it holds, and that artefact's digest. */
async function affectedArtefact(page: Page, advisory: string): Promise<string> {
  const affected = `scenarios-findings-${Date.now()}`;
  syncAdvisory({
    id: advisory,
    modified: new Date().toISOString(),
    summary: `A flaw in ${affected}.`,
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: affected },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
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
