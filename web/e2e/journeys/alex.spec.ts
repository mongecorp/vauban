import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { pushedImage } from '../fixtures/registry';

/** The repository tests/e2e/run.sh declares for Alex, enforcement left to its screen. */
const REPOSITORY = 'journeys/alex';
/** The CVE tests/e2e/advisories gives the journeys, the record behind it, and its package. */
const CVE = 'CVE-2099-10401';
const RECORD = 'JOURNEYS-ROBIN-1';
const VULNERABLE = { name: 'journeys-robin-lib', version: '1.3' };

test('Alex, day 0: install to informed decision', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/supply/start');
  await expect(page.getByRole('heading', { level: 1, name: 'Get started' })).toBeVisible();
  await expect(
    page.getByRole('listitem').filter({ hasText: '1 · Create a repository' }),
  ).toHaveText(/^\s*✓ 1 · Create a repository\s*Done\s*$/);
  expect(await accessibilityViolations(page), 'AXE violations on Get started').toEqual([]);

  const digest = await pushedImage(
    page.request,
    process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '',
    REPOSITORY,
    `alex-${Date.now()}`,
    [VULNERABLE],
  );
  await expect
    .poll(
      async () => {
        const answer = await page.request.get(`/api/advisories/${CVE}/affected`);
        const body = (await answer.json()) as { affected: { artefacts: { digest: string }[] } };
        return body.affected.artefacts.map((artefact) => artefact.digest);
      },
      { timeout: 120_000 },
    )
    .toContain(digest);

  await page.goto(`/supply/artefacts/${digest}`);
  await expect(page.getByText(`${VULNERABLE.name}`).first()).toBeVisible();
  await page.getByRole('tab', { name: /^Findings/ }).click();
  await expect(page.getByRole('tabpanel').getByText(RECORD).first()).toBeVisible();
  await expect(
    page.getByRole('link', { name: /^advisory set \d+, which the verdict in / }).first(),
  ).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on the artefact').toEqual([]);

  await page.goto(`/supply/repositories/${REPOSITORY}`);
  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  const preview = page.getByRole('dialog');
  await expect(preview).toContainText(
    new RegExp(`would refuse [1-9]\\d* of the \\d+ artefacts ${REPOSITORY} holds`),
  );
  await expect(preview.getByRole('region', { name: 'Refused by rule' })).toContainText(
    /no-critical: [1-9]\d*/,
  );
  expect(await accessibilityViolations(page), 'AXE violations on the preview').toEqual([]);

  await preview.getByRole('button', { name: 'Adjust policy' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Policies' })).toBeVisible();
  await page
    .getByRole('link', { name: `Back to the enforcement preview of ${REPOSITORY}` })
    .click();
  await expect(preview).toContainText(
    new RegExp(`would refuse [1-9]\\d* of the \\d+ artefacts ${REPOSITORY} holds`),
  );

  await preview.getByRole('button', { name: 'Cancel' }).click();
  await expect(preview).toBeHidden();
  await expect(page.getByRole('button', { name: 'Enforce policy…' })).toBeVisible();
});
