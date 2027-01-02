import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { toasts } from '../toasts';

/** The CVE tests/e2e/advisories gives the waiver journeys, an alias of the record it names. */
const WAIVED = 'CVE-2099-10501';

test('the waiver register opens from the rail, through the link the API home offers', async ({
  page,
}) => {
  const register = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/api/waivers',
  );
  await page.goto('/');

  await page
    .getByRole('navigation', { name: 'Vauban' })
    .getByRole('link', { name: 'Waivers' })
    .click();

  expect((await register).status()).toBe(200);
  await expect(page.getByRole('tab', { name: /^In force/, selected: true })).toBeVisible();
  await expect(page.getByRole('tab', { name: /^Ended/ })).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on Waivers').toEqual([]);
});

test('a person grants a waiver once shown what it suppresses, then revokes it, kept for audit', async ({
  page,
}) => {
  const advisory = WAIVED;
  const artefact = `sha256:${'0'.repeat(51)}${Date.now()}`;
  await page.goto('/waivers');

  await page.getByRole('button', { name: 'Grant a waiver' }).click();
  await page.getByLabel('Advisory (required)').fill(advisory);
  await page.getByLabel('Artefact digest (required)').fill(artefact);
  await page.getByLabel('Component purl (required)').fill('pkg:deb/debian/openssl@3.0.9-1');
  await page.getByLabel('Justification (required)').fill('Not reachable from the service');
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByText('It would suppress no finding.')).toBeVisible();
  await page.getByRole('button', { name: 'Grant waiver' }).click();

  const revoke = page.getByRole('button', {
    name: new RegExp(`^Revoke the waiver of ${advisory} for .* in ${artefact}`),
  });
  await revoke.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke waiver' }).click();
  await expect(
    toasts(page).filter({ hasText: `The waiver of ${advisory} is revoked.` }),
  ).toBeVisible();
  await expect(revoke).toBeHidden();

  await page.getByRole('tab', { name: /^Ended/ }).click();
  const ended = page.getByRole('region', { name: 'Waivers ended' });
  await expect(ended.getByRole('row').nth(1)).toContainText(/revoked \d{4}-\d{2}-\d{2}/);
  await ended.getByRole('button', { name: advisory }).first().click();
  await expect(ended).toContainText(artefact);
  expect(await accessibilityViolations(page), 'AXE violations on ended waivers').toEqual([]);
});
