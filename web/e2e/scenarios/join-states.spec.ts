import { execFileSync } from 'node:child_process';
import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({
  refusals: [
    '422 POST /api/invitation-acceptances',
    '404 POST /api/invitation-acceptances',
    '502 POST /api/invitation-acceptances',
  ],
});

/** The link an administrator, in a browser of their own, invites `name` by. */
async function invitationLink(browser: Browser, name: string): Promise<string> {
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
  await expect(
    administrator.getByText(`The link for ${name} — shown once, here, now`),
  ).toBeVisible();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  return link!.trim();
}

/** Lets the invitation of `name` run past its expiry, by a day. */
function letTheInvitationExpire(name: string): void {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `UPDATE invitation SET expires_at = now() - interval '1 day'
       WHERE principal_id = (SELECT id FROM principal WHERE name = '${name}')`,
  ]);
}

async function joining(page: Page, link: string, password: string): Promise<void> {
  await page.goto(link);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Join Vauban');
  await page.getByLabel('Choose a password (required)').fill(password);
}

test('a password the rule refuses is refused beside the field, with what would do', async ({
  page,
  browser,
}) => {
  const link = await invitationLink(browser, `rowan-${Date.now()}`);
  await joining(page, link, 'passwordpassword');
  await page.getByRole('button', { name: 'Join' }).click();

  await expect(page.getByRole('alert')).toContainText(
    'This password would be among the first an attacker tries.',
  );
  await expect(page).toHaveURL(/\/join/);
  await expectAccessible(page, 'Join, a password refused');
});

test('an invitation past its expiry cannot be accepted, and says so', async ({ page, browser }) => {
  const name = `sasha-${Date.now()}`;
  const link = await invitationLink(browser, name);
  letTheInvitationExpire(name);
  await joining(page, link, 'violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();

  await expect(page.getByRole('alert')).toHaveText(
    'This invitation cannot be accepted: it was used, withdrawn or has expired.',
  );
  await expect(page.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login');
  await expect(page.getByLabel('Choose a password (required)')).toBeHidden();
  await expectAccessible(page, 'Join, an invitation expired');
});

test('joining while the server cannot answer says to try again', async ({ page, browser }) => {
  const link = await invitationLink(browser, `taylor-${Date.now()}`);
  await joining(page, link, 'violet tractor mumbles quietly');
  await whileServeIsStopped(async () => {
    await page.getByRole('button', { name: 'Join' }).click();
    await expect(page.getByRole('alert')).toHaveText(
      'Joining is unavailable for now. Try again in a moment.',
    );
    await expectAccessible(page, 'Join, the server unavailable');
  });
});
