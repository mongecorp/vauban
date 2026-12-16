import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/recorded';
/** How many records the audit screen reads at once. */
const AUDIT_PAGE = 50;
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({ refusals: ['503 GET /api/audit'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

function asMigration(statement: string): string {
  return execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-Atc',
    statement,
  ]).toString();
}

function recordsHeld(): number {
  return Number(asMigration('SELECT count(*) FROM audit_record'));
}

/** Runs `act` while the audit record cannot be read, as a fault in its store leaves it. */
async function whileTheRecordCannotBeRead(act: () => Promise<void>): Promise<void> {
  asMigration('REVOKE SELECT ON audit_record FROM vauban_audit_writer');
  try {
    await act();
  } finally {
    asMigration('GRANT SELECT ON audit_record TO vauban_audit_writer');
  }
}

/** Switches enforcement on and off until the audit record holds more than one page. */
async function recordedPastAPage(page: Page): Promise<void> {
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};set-policy=${OPERATOR}`);
  const switched = `/api/repository-enforcement/${REPOSITORY}`;
  while (recordsHeld() <= AUDIT_PAGE) {
    expect((await page.request.put(switched, { headers: SAME_ORIGIN })).status()).toBeLessThan(300);
    expect((await page.request.delete(switched, { headers: SAME_ORIGIN })).status()).toBeLessThan(
      300,
    );
  }
}

test('an audit record that cannot be read says so in the server’s words', async ({ page }) => {
  await signedIn(page);
  await whileTheRecordCannotBeRead(async () => {
    await page.goto('/supply/audit');
    await expect(page.getByText('The audit record is unavailable for now.')).toBeVisible();
    await expectAccessible(page, 'Audit, unavailable');
  });
});

test('an audit record longer than a page offers its older records', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await recordedPastAPage(page);
  await page.goto('/supply/audit');
  const rows = page.getByRole('table').getByRole('row');
  await expect(rows).toHaveCount(AUDIT_PAGE + 1);

  await page.getByRole('button', { name: 'Show older records' }).click();

  await expect.poll(() => rows.count()).toBeGreaterThan(AUDIT_PAGE + 1);
  await expectAccessible(page, 'Audit, older records shown');
});
