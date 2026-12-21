import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['502 GET /api/advisory-feeds', '502 GET /api/outbound-destinations'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): string {
  return execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-tAc',
    statement,
  ]).toString();
}

/** Runs `act` as on an install whose feeds never synced, then gives the feeds back. */
async function whileNoFeedHasSynced(act: () => Promise<void>): Promise<void> {
  const kept = seeded("SELECT coalesce(json_agg(feed), '[]') FROM feed").trim();
  seeded('DELETE FROM feed');
  try {
    await act();
  } finally {
    seeded(
      `INSERT INTO feed SELECT * FROM json_populate_recordset(NULL::feed, '${kept}') ON CONFLICT DO NOTHING`,
    );
  }
}

test('feeds that cannot be read are said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/settings');
  await whileServeIsStopped(async () => {
    await page.getByRole('main').getByRole('link', { name: 'Feeds' }).click();
    await expect(page.getByRole('alert').first()).toContainText('unavailable for now');
    await expectAccessible(page, 'Feeds, unavailable');
  });
});

test('an install whose feeds never synced says no feed has synced yet', async ({ page }) => {
  await signedIn(page);
  await whileNoFeedHasSynced(async () => {
    await page.goto('/supply/settings/feeds');
    await expect(page.getByText('No feed has synced yet.')).toBeVisible();
    await expectAccessible(page, 'Feeds, none synced');
  });
});

test('a destination this server was not told about reads as not set', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/settings/feeds');

  await expect(
    page.getByRole('row').filter({ hasText: 'OTEL_EXPORTER_OTLP_ENDPOINT' }),
  ).toContainText('Not set');
  await expectAccessible(page, 'Feeds, a destination not set');
});
