import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { pushedImage } from '../fixtures/registry';

/** The CVE tests/e2e/advisories gives the journeys, and the package it is filed against. */
const CVE = 'CVE-2099-10401';
const VULNERABLE = { name: 'journeys-robin-lib', version: '1.3' };

test('Robin: a named CVE, from question to defensible answer', async ({ page }) => {
  test.setTimeout(150_000);
  const tag = `robin-${Date.now()}`;
  const digest = await pushedImage(
    page.request,
    process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '',
    'journeys/robin',
    tag,
    [VULNERABLE],
  );
  const affectedArtefact = page.locator(`a[href="/supply/artefacts/${digest}"]`);

  await page.goto('/supply');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Find affected' })
    .click();
  await page.getByLabel('Advisory id').fill(CVE.toLowerCase());
  await page.getByRole('button', { name: 'Find' }).click();

  await expect(page).toHaveURL(`/supply/affected/${CVE.toLowerCase()}`);
  await expect(page.getByRole('heading', { level: 1, name: /affects/ })).toBeVisible();
  await expect(async () => {
    await page.reload();
    await expect(affectedArtefact).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 120_000 });
  await expect(page.getByRole('list', { name: 'Records' })).toContainText('JOURNEYS-ROBIN-1');
  const figures = page.getByRole('region', { name: 'What it affects' });
  await expect(figures).toContainText(/Affected\s*[1-9]\d*/);
  await expect(figures).toContainText(/Undetermined — cannot tell\s*\d+/);
  await expect(figures).toContainText(/Unaffected\s*\d+/);
  await expect(page.getByLabel('Advisory id')).toHaveValue(CVE.toLowerCase());
  expect(await accessibilityViolations(page), 'AXE violations on what a CVE affects').toEqual([]);

  await affectedArtefact.click();

  await expect(page).toHaveURL(`/supply/artefacts/${digest}`);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(`robin:${tag}`);
  await expect(
    page.getByRole('navigation', { name: 'Breadcrumb' }).getByText(`robin:${tag}`),
  ).toHaveAttribute('aria-current', 'page');
  await page.getByRole('tab', { name: /^Findings/ }).click();
  await expect(page.getByRole('tabpanel').getByText('JOURNEYS-ROBIN-1').first()).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on the affected artefact').toEqual(
    [],
  );
});
