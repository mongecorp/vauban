import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { Pulled, pulledManifest, pushedImage } from '../fixtures/registry';
import { toasts } from '../toasts';

/** The repository tests/e2e/run.sh declares enforcing policy, and the policy it sets refuses. */
const ENFORCED = 'journeys/jordan';
/** The CVE tests/e2e/advisories gives the journeys, and the package it is filed against. */
const CVE = 'CVE-2099-10401';
const VULNERABLE = { name: 'journeys-robin-lib', version: '1.3' };
const PRINCIPAL = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

/** A date `days` from today, as a date input takes it. */
function inDays(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

test('Jordan: a blocked pull, from refusal to resolution', async ({ page }) => {
  test.setTimeout(300_000);
  const digest = await pushedImage(page.request, PRINCIPAL, ENFORCED, `jordan-${Date.now()}`, [
    VULNERABLE,
  ]);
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

  let refused: Pulled = { status: 0 };
  await expect
    .poll(
      async () => {
        refused = await pulledManifest(page.request, PRINCIPAL, ENFORCED, digest);
        return refused.status;
      },
      { timeout: 120_000 },
    )
    .toBe(403);
  const address = new URL(refused.refusal?.errors[0]?.detail.address ?? '');

  await page.goto(address.pathname);
  await expect(page.getByRole('heading', { level: 1, name: 'Refused by policy' })).toBeVisible();
  await expect(page.getByText('This refusal still stands.')).toBeVisible();
  await expect(page.getByRole('region', { name: 'What you can do' })).toContainText(
    /Upgrade .*journeys-robin-lib.* to 1\.3\.1/,
  );
  expect(await accessibilityViolations(page), 'AXE violations on the denial').toEqual([]);

  await page.getByText('If you cannot upgrade').click();
  await page
    .getByLabel('Justification (required)')
    .fill('The journeys image runs no code that reaches the vulnerable library.');
  await page.getByLabel('Expires on (required)').fill(inDays(7));
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByText(/^It would suppress \d+ findings?\.$/)).toBeVisible();
  await page.getByRole('button', { name: 'Grant waiver' }).click();
  await expect(toasts(page).filter({ hasText: 'Waiver granted.' })).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on the waived denial').toEqual([]);

  await expect
    .poll(
      async () => {
        const answer = await page.request.get(`/api/artefacts/${digest}/verdicts`);
        const body = (await answer.json()) as {
          verdicts: { repository: string; verdict: string }[];
        };
        return body.verdicts.find((judged) => judged.repository === ENFORCED)?.verdict;
      },
      { timeout: 60_000 },
    )
    .toBe('compliant');
  expect((await pulledManifest(page.request, PRINCIPAL, ENFORCED, digest)).status).toBe(200);
});
