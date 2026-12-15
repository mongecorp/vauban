import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Mints a token through the API, as a script would, expiring in `days`. */
async function minted(page: Page, name: string, days: number): Promise<void> {
  const answer = await page.request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name, expiresInDays: days },
  });
  expect(answer.status(), await answer.text()).toBe(201);
}

/** Lets the token run past its expiry, by a day. */
function letExpire(name: string): void {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `UPDATE token SET expires_at = now() - interval '1 day' WHERE name = '${name}'`,
  ]);
}

/** The token's row on Get set up. */
function row(page: Page, name: string) {
  return page.getByRole('listitem').filter({ hasText: name });
}

test('a token past its expiry reads expired, and one within seven days of it says so in words', async ({
  page,
}) => {
  const expired = `ci-runner-${Date.now()}`;
  const expiring = `nightly-backup-${Date.now()}`;
  await signedIn(page);
  await minted(page, expired, 30);
  await minted(page, expiring, 1);
  letExpire(expired);

  await page.goto('/supply/settings/tokens');

  await expect(row(page, expired)).toContainText(/expired \d{4}-\d{2}-\d{2}/);
  await expect(row(page, expired)).not.toContainText('within 7 days');
  await expect(row(page, expiring)).toContainText(/expires \d{4}-\d{2}-\d{2}, within 7 days/);
  await expectAccessible(page, 'Get set up, a token expired and one about to');
});

test('closing the tab while a new token is on screen asks first, and staying keeps it', async ({
  page,
}) => {
  const name = `work-laptop-${Date.now()}`;
  await signedIn(page);
  await page.goto('/supply/settings/tokens');
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();

  const asked: string[] = [];
  page.once('dialog', (question) => {
    asked.push(question.type());
    void question.dismiss();
  });
  await page.close({ runBeforeUnload: true });

  await expect.poll(() => asked).toEqual(['beforeunload']);
  expect(page.isClosed()).toBe(false);
  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();
});
