import { execFileSync } from 'node:child_process';
import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  maintained,
  test,
  whileAWaiverIsInForce,
  whileServeIsStopped,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository the operator may waive in. */
const REPOSITORY = 'scenarios/waiver-states';
/** The advisory tests/scenarios/advisories gives the scenarios that waive. */
const ADVISORY = 'SCENARIOS-WAIVED-1';
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({
  refusals: [
    '502 GET /api/waivers',
    '502 GET /api/getting-started',
    '422 POST /api/waiver-consequences',
    '422 POST /api/waivers',
    '404 DELETE /api/waivers/*',
    '409 DELETE /api/waivers/*',
  ],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};waive=${OPERATOR}`);
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/** Grants a waiver through the API, as the grant form does, and answers its id. */
async function granted(page: Page, days: number): Promise<string> {
  const answer = await page.request.post('/api/waivers', {
    headers: SAME_ORIGIN,
    data: {
      advisory: ADVISORY,
      scope: { kind: 'repository', repository: REPOSITORY },
      repository: REPOSITORY,
      justification: 'Accepted until the upstream fix ships.',
      expiresAt: new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString(),
    },
  });
  expect(answer.status(), await answer.text()).toBeLessThan(300);
  return ((await answer.json()) as { id: string }).id;
}

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<void> {
  const name = `riley-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
}

function region(page: Page, name: string) {
  return page.getByRole('region', { name });
}

test('a register that cannot be read is said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await page.goto('/start');
  await whileServeIsStopped(async () => {
    await page
      .getByRole('navigation', { name: 'Vauban' })
      .getByRole('link', { name: /^Waivers/ })
      .click();
    await expect(page.getByRole('alert').first()).toContainText(
      'The waiver register is unavailable for now. Try again in a moment.',
    );
    await expectAccessible(page, 'Waivers, unavailable');
  });
});

test('a waiver expiring within seven days is listed as expiring, with its day', async ({
  page,
}) => {
  await signedIn(page);
  await whileAWaiverIsInForce(
    page,
    { repository: REPOSITORY, advisory: ADVISORY, days: 3 },
    async () => {
      await page.goto('/waivers');
      await expect(region(page, 'Waivers in force').getByRole('row').nth(1)).toContainText(
        /\d{4}-\d{2}-\d{2}\s*within 7 days/,
      );
      await expectAccessible(page, 'Waivers, one expiring');
    },
  );
});

test('a waiver past its expiry reads expired, then lapsed once maintenance has run', async ({
  page,
}) => {
  await signedIn(page);
  const id = await granted(page, 3);
  seeded(
    `UPDATE waiver SET granted_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE id = '${id}'`,
  );
  await page.goto('/waivers');
  await page.getByRole('tab', { name: /^Ended/ }).click();
  await expect(
    region(page, 'Waivers ended')
      .getByRole('row')
      .filter({ hasText: /expired \d{4}-\d{2}-\d{2}/ })
      .first(),
  ).toBeVisible();
  await expectAccessible(page, 'Waivers, one expired');

  maintained();
  await page.reload();
  await page.getByRole('tab', { name: /^Ended/ }).click();
  await expect(
    region(page, 'Waivers ended')
      .getByRole('row')
      .filter({ hasText: /lapsed \d{4}-\d{2}-\d{2}/ })
      .first(),
  ).toBeVisible();
  await expectAccessible(page, 'Waivers, one lapsed');
});

test('a person who may waive nowhere is told so where the grant form would be', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/waivers');

  await expect(page.getByText('You may grant a waiver in no repository.')).toBeVisible();
  await expectAccessible(page, 'Waivers, may grant nowhere');
});

test('an expiry the server refuses at Grant is said by its field, with no code', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/waivers');
  await page.getByRole('button', { name: 'Grant a waiver' }).click();
  await page.getByLabel('Repository (required)').selectOption(REPOSITORY);
  await page.getByLabel('Advisory (required)').fill(ADVISORY);
  await page.getByLabel('Artefact digest (required)').fill(`sha256:${'1'.repeat(64)}`);
  await page
    .getByLabel('Component purl (required)')
    .fill('pkg:deb/debian/scenarios-waived-lib@2.0');
  await page.getByLabel('Justification (required)').fill('Accepted until the upstream fix ships.');
  const expiry = page.getByLabel('Expires on (required)');
  await expiry.fill('2026-01-01');
  await page.getByRole('button', { name: 'Review' }).click();
  await page.getByRole('button', { name: 'Grant waiver' }).click();

  await expect(expiry).toBeFocused();
  await expect(expiry).toHaveAccessibleDescription(/A waiver must expire in the future\./);
  await expect(page.getByText('urn:vauban:problem')).toBeHidden();
  await expectAccessible(page, 'Waivers, a grant refused');
});

test('revoking a waiver another tab already revoked is refused over the page', async ({ page }) => {
  await signedIn(page);
  const id = await granted(page, 30);
  await page.goto('/waivers');
  const row = region(page, 'Waivers in force')
    .getByRole('row')
    .filter({ hasText: ADVISORY })
    .first();
  await expect(row.getByRole('button', { name: /^Revoke/ })).toBeVisible();
  await page.request.delete(`/api/waivers/${id}`, { headers: SAME_ORIGIN });
  await row.getByRole('button', { name: /^Revoke/ }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke waiver' }).click();

  await expect(toasts(page)).toContainText(`Could not revoke the waiver of ${ADVISORY}.`);
  await expectAccessible(page, 'Waivers, a revocation refused');
});
