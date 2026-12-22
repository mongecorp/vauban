import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  forgetWhatWasGivenUpOn,
  test,
  whileADeliveryIsGivenUpOn,
  whileAWaiverIsInForce,
  whileServeIsStopped,
  whileWorkIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository the operator may push to and waive in. */
const REPOSITORY = 'scenarios/overview';
/** The advisory tests/scenarios/advisories gives the scenarios that waive. */
const ADVISORY = 'SCENARIOS-WAIVED-1';

test.use({
  refusals: ['502 GET /api/overview', '502 GET /api/getting-started', '502 GET /api/frame'],
});

test.afterEach(forgetWhatWasGivenUpOn);

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

async function openOverview(page: Page): Promise<void> {
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Overview' })
    .click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/** Runs `act` with every feed last refreshed more than a day ago, then refreshes them again. */
async function whileTheFeedsAreADayOld(act: () => Promise<void>): Promise<void> {
  seeded("UPDATE feed SET last_refreshed_at = now() - interval '25 hours'");
  try {
    await act();
  } finally {
    seeded('UPDATE feed SET last_refreshed_at = now()');
  }
}

test('an overview that cannot be read says so', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/start');
  await whileServeIsStopped(async () => {
    await openOverview(page);
    await expect(page.getByRole('alert')).toContainText(
      'How the platform is working cannot be read for now.',
    );
    await expectAccessible(page, 'Overview, unavailable');
  });
});

test('a feed a day old is past its threshold, and advisory feeds are said to be degraded', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/start');
  await whileTheFeedsAreADayOld(async () => {
    await openOverview(page);
    await expect(page.getByRole('list', { name: 'Health' })).toContainText(
      /Feed .+ old, past its .+ threshold/,
    );
    await expect(page.getByRole('main').getByRole('status')).toContainText(
      'Degraded: advisory feeds',
    );
    await expectAccessible(page, 'Overview, a feed past its threshold');
  });
});

test('delivery behind past its threshold says to check work, and event delivery is said to be degraded', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR}`);
  await page.goto('/supply/start');
  await whileWorkIsStopped(async () => {
    await pushedImage(page.request, OPERATOR, REPOSITORY, `behind-${Date.now()}`, [
      { name: 'scenarios-behind-lib', version: '1.0' },
    ]);
    seeded(
      "UPDATE outbox SET enqueued_at = enqueued_at - interval '16 minutes', available_at = available_at - interval '16 minutes'",
    );
    await openOverview(page);
    await expect(page.getByRole('list', { name: 'Health' })).toContainText(
      /Outbox .+ behind, past its .+ threshold: check that work is running and keeping up/,
    );
    await expect(page.getByRole('main').getByRole('status')).toContainText(
      'Degraded: event delivery',
    );
    await expectAccessible(page, 'Overview, delivery behind');
  });
});

test('a delivery given up on is said to be, with how to release it, and event delivery to be degraded', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/start');
  await whileADeliveryIsGivenUpOn(async () => {
    await openOverview(page);
    await expect(page.getByRole('list', { name: 'Health' })).toContainText(
      /Outbox .+ behind; .+ given up on: release .+ README’s steps for VaubanOutboxParked/,
    );
    await expect(page.getByRole('main').getByRole('status')).toContainText(
      'Degraded: event delivery',
    );
    await expectAccessible(page, 'Overview, a delivery given up on');
  });
});

test('a waiver about to expire is counted among what changed since yesterday', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR}`);
  await page.goto('/supply/start');
  await whileAWaiverIsInForce(
    page,
    { repository: REPOSITORY, advisory: ADVISORY, days: 3 },
    async () => {
      await openOverview(page);
      await expect(page.getByRole('region', { name: 'Since yesterday' })).toContainText(
        /[1-9]\d* waivers expiring soon/,
      );
      await expectAccessible(page, 'Overview, a waiver expiring');
    },
  );
});
