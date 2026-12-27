import { expect, Page, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'journeys/waivers';

/** Grants a waiver the operator may grant, from the signed-in page; answers its id. */
async function grantWaiver(page: Page): Promise<string> {
  const grant = {
    advisory: 'CVE-2099-10501',
    repository: REPOSITORY,
    scope: { kind: 'artefact', artefact: `sha256:${'a1'.repeat(32)}` },
    justification: 'Walking the audit journey.',
    expiresAt: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
  };
  return page.evaluate(async (body) => {
    const answer = await fetch('/api/waivers', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return ((await answer.json()) as { id: string }).id;
  }, grant);
}

async function filterTo(page: Page, waiver: string) {
  await page.getByLabel('Actor').fill(OPERATOR);
  await page.getByLabel('Action').selectOption('waive');
  await page.getByLabel('Target').fill(waiver);
  await page.getByLabel('Target').press('Enter');
}

test('an administrator finds who granted a waiver, on whose authority, and how it ended', async ({
  page,
}) => {
  await page.goto('/supply/audit');
  const waiver = await grantWaiver(page);

  await filterTo(page, waiver);

  await expect(
    page.getByText(`Showing records by ${OPERATOR}, action waive, on ${waiver}, newest first.`),
  ).toBeVisible();
  const rows = page.locator('tbody tr');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText(OPERATOR);
  await expect(rows.first()).toContainText('waiver_granted');
  await expect(rows.first()).toContainText(REPOSITORY);
  await expect(rows.first()).toContainText('Permitted');
  expect(await accessibilityViolations(page), 'AXE violations on Audit').toEqual([]);
});

test('an administrator exports the records the filters select, as CSV', async ({ page }) => {
  await page.goto('/supply/audit');
  const waiver = await grantWaiver(page);
  await filterTo(page, waiver);
  await expect(page.locator('tbody tr')).toHaveCount(1);

  const href = await page.getByRole('link', { name: 'Export as CSV' }).getAttribute('href');
  const exported = await page.request.get(href ?? '');

  expect(exported.headers()['content-type']).toContain('text/csv');
  const lines = (await exported.text()).trim().split('\r\n');
  expect(lines).toHaveLength(2);
  expect(lines[1]).toContain('waiver_granted');
});

test('a filter that matches nothing says so, and clearing it shows every record', async ({
  page,
}) => {
  await page.goto('/supply/audit');
  await page.getByLabel('Actor').fill(`nobody-${Date.now()}`);
  await page.getByRole('button', { name: 'Filter' }).click();

  await expect(page.getByText('No record matches these filters.')).toBeVisible();
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await expect(page.getByText('Showing every record, newest first.')).toBeVisible();
  await expect(page.getByLabel('Actor')).toHaveValue('');
});

test('a person whose filters match no record clears one of them on its own', async ({ page }) => {
  await page.goto('/supply/audit?actor=nobody-is-named-like-this');

  await expect(page.getByText('No record matches these filters.')).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on no record').toEqual([]);
  await page.getByRole('button', { name: 'Clear nobody-is-named-like-this' }).click();

  await expect(page.getByText('Showing every record, newest first.')).toBeVisible();
  await expect(page.getByLabel('Actor')).toHaveValue('');
});

test('the date filters are sized by the page, never as iOS sizes its own date fields', async ({
  page,
}) => {
  await page.goto('/supply/audit');

  await expect(page.getByLabel('From (UTC)')).toHaveCSS('appearance', 'none');
  await expect(page.getByLabel('Before (UTC)')).toHaveCSS('appearance', 'none');
});
