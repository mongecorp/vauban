import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  expect,
  expectAccessible,
  test,
  whileNoFeedHasSynced,
  whileServeIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['502 GET /api/advisory-feeds', '502 GET /api/outbound-destinations'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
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

test('an install that syncs no feed says none keeps the advisories up to date', async ({
  page,
}) => {
  await signedIn(page);
  await whileNoFeedHasSynced(async () => {
    await page.goto('/supply/settings/feeds');
    await expect(page.getByText('No feed keeps the advisories up to date.')).toBeVisible();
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
