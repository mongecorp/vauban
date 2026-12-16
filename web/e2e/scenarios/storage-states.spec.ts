import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['502 GET /api/cache-signals'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/**
 * Runs `act` with one replica's hour recording reads served around a cache error, as a replica
 * whose cache failed records it, then forgets that hour.
 */
async function whileAReplicaServedAroundItsCache(act: () => Promise<void>): Promise<void> {
  const replica = randomUUID();
  seeded(
    `INSERT INTO read_cache_signal (replica, hour, hits, evictions, bypasses)
       VALUES ('${replica}', date_trunc('hour', now()), 0, 0, 3)`,
  );
  try {
    await act();
  } finally {
    seeded(`DELETE FROM read_cache_signal WHERE replica = '${replica}'`);
  }
}

test('cache signals that cannot be read are said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/settings');
  await whileServeIsStopped(async () => {
    await page.getByRole('main').getByRole('link', { name: 'Storage and cache' }).click();
    await expect(page.getByRole('alert').first()).toContainText('unavailable for now');
    await expectAccessible(page, 'Storage and cache, unavailable');
  });
});

test('reads served around a cache error are counted', async ({ page }) => {
  await signedIn(page);
  await whileAReplicaServedAroundItsCache(async () => {
    await page.goto('/supply/settings/storage');
    await expect(page.getByText('3 reads served around a cache error')).toBeVisible();
    await expectAccessible(page, 'Storage and cache, reads around a cache error');
  });
});
