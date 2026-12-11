import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { pulledManifest, pushedImageOfUnknownComposition } from '../fixtures/registry';

/** The repository tests/e2e/run.sh declares enforcing policy. */
const ENFORCED = 'journeys/jordan';
const PRINCIPAL = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('an administrator sees how the platform is working and what changed since yesterday', async ({
  page,
}) => {
  await page.goto('/supply/start');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Overview' })
    .click();

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  const health = page.getByRole('list', { name: 'Health' });
  await expect(health).toContainText(/Feed|No advisory feed has synced yet/);
  await expect(health).toContainText(/Outbox \d+ (s|min|h|d) behind/);
  const changes = page.getByRole('region', { name: 'Since yesterday' });
  await expect(changes).toContainText(/\d+ artefacts ingested|Nothing changed since yesterday/);
  expect(await accessibilityViolations(page), 'AXE violations on Overview').toEqual([]);
});

test('a pull served without a verdict degrades pull enforcement, said politely', async ({
  page,
}) => {
  test.setTimeout(180_000);
  const tag = `overview-${Date.now()}`;
  await pushedImageOfUnknownComposition(page.request, PRINCIPAL, ENFORCED, tag);
  expect((await pulledManifest(page.request, PRINCIPAL, ENFORCED, tag)).status).toBe(200);

  await expect
    .poll(
      async () => {
        const answer = await page.request.get('/api/overview');
        const body = (await answer.json()) as { health: { degraded: { layer: string }[] } };
        return body.health.degraded.map((degraded) => degraded.layer);
      },
      { timeout: 150_000, intervals: [5_000] },
    )
    .toContain('pullEnforcement');
  await page.goto('/supply');
  const status = page.getByRole('main').getByRole('status');
  await expect(status).toContainText('Degraded: pull enforcement');
  await expect(
    status
      .getByRole('region', { name: /^Degraded: pull enforcement/ })
      .getByRole('button', { name: 'Not now' }),
  ).toBeVisible();
  await expect(status).toContainText('Being unevaluable is not a refusal');
  await expect(status).toHaveAttribute('aria-live', 'polite');
  expect(await accessibilityViolations(page), 'AXE violations on a degraded Overview').toEqual([]);
});
