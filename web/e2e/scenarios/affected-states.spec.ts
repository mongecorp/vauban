import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  expect,
  expectAccessible,
  syncAdvisory,
  test,
  unlistAdvisory,
  whileServeIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** The advisory tests/scenarios/advisories gives the scenarios. */
const SEEDED = 'SCENARIOS-POLICIES-1';

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/** Asks Find affected about `id`, as a person types it. */
async function asked(page: Page, id: string): Promise<void> {
  await page.goto('/supply/affected');
  await page.getByRole('textbox').first().fill(id);
  await page.getByRole('textbox').first().press('Enter');
  await expect(page).toHaveURL(new RegExp(`/supply/affected/${id}$`));
}

test('what an advisory affects that cannot be read is said to be unavailable for now', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/affected');
  await whileServeIsStopped(async () => {
    await page.getByRole('textbox').first().fill(SEEDED);
    await page.getByRole('textbox').first().press('Enter');
    await expect(
      page.getByText('What the advisory affects cannot be read for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Find affected, unavailable');
  });
});

test('a record its feed withdrew is said to be withdrawn, in words', async ({ page }) => {
  await signedIn(page);
  syncAdvisory({
    id: 'SCENARIOS-WITHDRAWN-1',
    modified: new Date().toISOString(),
    withdrawn: new Date().toISOString(),
    summary: 'A flaw in scenarios-withdrawn-lib, withdrawn by its feed.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-withdrawn-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
      },
    ],
  });
  await asked(page, 'SCENARIOS-WITHDRAWN-1');

  await expect(page.getByText(/withdrawn by its feed/)).toBeVisible();
  await expectAccessible(page, 'Find affected, a record withdrawn');
});

test('a record its feed no longer lists is said to be no longer listed, in words', async ({
  page,
}) => {
  await signedIn(page);
  syncAdvisory({
    id: 'SCENARIOS-UNLISTED-1',
    modified: new Date().toISOString(),
    summary: 'A flaw in scenarios-unlisted-lib, which its feed then stops listing.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-unlisted-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
      },
    ],
  });
  unlistAdvisory('SCENARIOS-UNLISTED-1');
  await asked(page, 'SCENARIOS-UNLISTED-1');

  await expect(page.getByText(/no longer listed by its feed/)).toBeVisible();
  await expectAccessible(page, 'Find affected, a record no longer listed');
});

test('with the feeds a day old, the answer says advisory feeds are degraded', async ({ page }) => {
  await signedIn(page);
  seeded("UPDATE feed SET last_refreshed_at = now() - interval '25 hours'");
  try {
    await asked(page, SEEDED);
    await expect(page.getByRole('main').getByRole('status')).toContainText(
      'Degraded: advisory feeds',
    );
    await expectAccessible(page, 'Find affected, advisory feeds degraded');
  } finally {
    seeded('UPDATE feed SET last_refreshed_at = now()');
  }
});
