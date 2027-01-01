import { execFileSync } from 'node:child_process';
import { expect, Page, test } from '@playwright/test';
import { Pulled, pulledManifest, pushedImage } from '../fixtures/registry';
import { heardThrough } from './heard';
import { toasts } from '../toasts';

const PRINCIPAL = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** The CVE tests/e2e/advisories gives the journeys, the record behind it, and its package. */
const CVE = 'CVE-2099-10401';
const VULNERABLE = { name: 'journeys-robin-lib', version: '1.3' };

test.describe.configure({ mode: 'serial' });

/** Reloads the artefact's page until its verdict is said, as a person coming back to it would. */
async function untilJudged(page: Page): Promise<void> {
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole('main').getByText('Non-compliant').first()).toBeVisible({
      timeout: 2_000,
    });
  }).toPass({ timeout: 60_000 });
}

/** Asserts what a screen reader says walking `container` is what was recorded as `step`. */
async function heardAsRecorded(page: Page, step: string, container = 'main'): Promise<void> {
  expect((await heardThrough(page, container)).join('\n')).toMatchSnapshot(`${step}.txt`);
}

/** Waits until work has delivered everything published so far, so no judgement is still to come. */
async function untilWorkHasCaughtUp(): Promise<void> {
  await expect
    .poll(
      () =>
        execFileSync('psql', [
          process.env['DATABASE_URL'] ?? '',
          '-tAc',
          'SELECT count(*) FROM outbox WHERE available_at <= now()',
        ])
          .toString()
          .trim(),
      { timeout: 60_000 },
    )
    .toBe('0');
}

/** Pushes the vulnerable package into `repository`, and waits until it is matched and judged. */
async function pushedAndMatched(page: Page, repository: string, tag: string): Promise<string> {
  const digest = await pushedImage(page.request, PRINCIPAL, repository, tag, [VULNERABLE]);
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
  await untilWorkHasCaughtUp();
  return digest;
}

test('Robin is told what a named CVE affects, and why an artefact is affected', async ({
  page,
}) => {
  test.setTimeout(150_000);
  const tag = `robin-${Date.now()}`;
  const digest = await pushedAndMatched(page, 'journeys/robin', tag);
  await page.goto('/supply/affected');
  await page.getByLabel('Advisory id').fill(CVE.toLowerCase());
  await page.getByRole('button', { name: 'Find' }).click();
  const affectedArtefact = page.locator(`a[href="/supply/artefacts/${digest}"]`);
  await expect(affectedArtefact).toBeVisible();
  await heardAsRecorded(page, 'robin-1-what-it-affects');

  await affectedArtefact.click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(`robin:${tag}`);
  await untilJudged(page);
  await page.getByRole('tab', { name: /^Findings/ }).click();
  await expect(page.getByRole('tabpanel').getByText('JOURNEYS-ROBIN-1').first()).toBeVisible();
  await heardAsRecorded(page, 'robin-2-artefact-findings');
});

test('Alex is told, step by step, what turning enforcement on would refuse', async ({ page }) => {
  test.setTimeout(180_000);
  const repository = 'journeys/alex';
  await page.goto('/supply/start');
  await expect(page.getByRole('heading', { level: 1, name: 'Get started' })).toBeVisible();
  await heardAsRecorded(page, 'alex-1-get-started');

  const digest = await pushedAndMatched(page, repository, `alex-${Date.now()}`);
  await page.goto(`/supply/artefacts/${digest}`);
  await untilJudged(page);
  await page.getByRole('tab', { name: /^Findings/ }).click();
  await expect(page.getByRole('tabpanel').getByText('JOURNEYS-ROBIN-1').first()).toBeVisible();
  await heardAsRecorded(page, 'alex-2-artefact-findings');

  await page.goto(`/supply/repositories/${repository}`);
  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  const preview = page.getByRole('dialog');
  await expect(preview).toContainText(/would refuse [1-9]\d* of the \d+ artefacts/);
  await heardAsRecorded(page, 'alex-3-enforcement-preview', '[role="dialog"]');
});

test('Jordan is told why a pull was refused, and that the waiver was granted', async ({ page }) => {
  test.setTimeout(300_000);
  const repository = 'journeys/jordan';
  const digest = await pushedAndMatched(page, repository, `jordan-${Date.now()}`);
  let refused: Pulled = { status: 0 };
  await expect
    .poll(
      async () => {
        refused = await pulledManifest(page.request, PRINCIPAL, repository, digest);
        return refused.status;
      },
      { timeout: 120_000 },
    )
    .toBe(403);
  await page.goto(new URL(refused.refusal?.errors[0]?.detail.address ?? '').pathname);
  await expect(page.getByRole('heading', { level: 1, name: 'Refused by policy' })).toBeVisible();
  await heardAsRecorded(page, 'jordan-1-denial');

  await page.getByText('If you cannot upgrade').click();
  await page
    .getByLabel('Justification (required)')
    .fill('The journeys image runs no code that reaches the vulnerable library.');
  await page
    .getByLabel('Expires on (required)')
    .fill(new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10));
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByText(/^It would suppress \d+ findings?\.$/)).toBeVisible();
  await heardAsRecorded(page, 'jordan-2-waiver-reviewed');

  await page.getByRole('button', { name: 'Grant waiver' }).click();
  await expect(toasts(page).filter({ hasText: 'Waiver granted.' })).toBeVisible();
  await heardAsRecorded(page, 'jordan-3-waiver-granted');
});
