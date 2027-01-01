import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  letFiveMinutesPass,
  test,
  whileServeIsStopped,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/automation';

test.use({ refusals: ['403 POST /api/service-accounts', '409 POST /api/service-accounts'] });

/** The account of that name, with its tokens. */
function accountNamed(page: Page, name: string) {
  return page
    .getByRole('rowgroup')
    .filter({ has: page.getByRole('rowheader', { name: new RegExp(`^${name}`) }) });
}

/** Opens Service accounts from Settings, as an administrator does. */
async function opened(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/settings');
  await page.getByRole('main').getByRole('link', { name: 'Service accounts' }).click();
  await expect(page.getByRole('button', { name: 'Create a service account' })).toBeVisible();
}

/** Creates a service account named for the scenario alone; answers its name. */
async function created(page: Page): Promise<string> {
  const name = `ci-${Date.now()}`;
  await page.getByRole('button', { name: 'Create a service account' }).click();
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create service account' }).click();
  await expect(accountNamed(page, name)).toContainText('No token yet.');
  return name;
}

test('an administrator creates a service account, issues it a narrowed token shown once, and revokes it', async ({
  page,
}) => {
  await opened(page);
  const name = await created(page);
  applyDeclaration(`${REPOSITORY};read=${name};write=${name}`);
  await page.reload();
  const account = accountNamed(page, name);

  await account.getByRole('button', { name: `Issue a token to ${name}` }).click();
  await expect(page.getByLabel('Token name (required)')).toBeFocused();
  await page.getByLabel('Token name (required)').fill('pipeline');
  await page.getByLabel(`read on ${REPOSITORY}`).check();
  await expectAccessible(page, 'Service accounts, issuing a token');
  await page.getByRole('button', { name: 'Issue token' }).click();

  await expect(account.getByText(`${name} / pipeline — shown once, here, now`)).toBeFocused();
  await expect(account).toContainText(`read on ${REPOSITORY}`);
  await expectAccessible(page, 'Service accounts, a token shown once');

  await account.getByRole('button', { name: 'Revoke pipeline…' }).click();
  const asking = page.getByRole('dialog', { name: 'Revoke the token pipeline?' });
  await expectAccessible(page, 'Service accounts, asked before revoking a token');
  await asking.getByRole('button', { name: 'Revoke' }).click();
  await expect(account).toContainText('kept for audit');
  await expect(toasts(page).filter({ hasText: 'The token pipeline is revoked.' })).toBeVisible();
});

test('an account the access declaration lists is said to be, and to be out of use once taken off it', async ({
  page,
}) => {
  const name = `declared-${Date.now()}`;
  applyDeclaration(REPOSITORY, { 'service-accounts': { [name]: {} } });
  await opened(page);
  const account = accountNamed(page, name);
  await expect(account).toContainText('in the access declaration');
  await expectAccessible(page, 'Service accounts, one declared');

  applyDeclaration(REPOSITORY, { 'service-accounts': {} });
  await page.reload();

  await expect(account).toContainText('The access declaration no longer lists it');
  await expect(account.getByRole('button')).toHaveCount(0);
  await expectAccessible(page, 'Service accounts, one out of use');
});

test('a service account’s name already held is refused beside the name', async ({ page }) => {
  await opened(page);
  await page.getByRole('button', { name: 'Create a service account' }).click();
  await page.getByLabel('Name (required)').fill(OPERATOR);
  await page.getByRole('button', { name: 'Create service account' }).click();

  await expect(page.getByRole('alert')).toHaveText('That name is taken.');
  await expect(page.getByLabel('Name (required)')).toHaveValue(OPERATOR);
  await expectAccessible(page, 'Service accounts, a name taken');
});

test('creating a service account more than five minutes after signing in asks to prove it is them', async ({
  page,
}) => {
  await opened(page);
  letFiveMinutesPass(OPERATOR);
  const name = `ci-${Date.now()}`;
  await page.getByRole('button', { name: 'Create a service account' }).click();
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create service account' }).click();

  await expect(page.getByRole('dialog', { name: 'Prove it is you' })).toContainText(
    `To create the service account ${name}.`,
  );
  await expectAccessible(page, 'Service accounts, proof asked');
});

test('service accounts that cannot be read are said to be unavailable for now', async ({
  page,
}) => {
  await opened(page);
  await page.getByRole('navigation', { name: 'Breadcrumb' }).getByText('Settings').click();
  await whileServeIsStopped(async () => {
    await page.getByRole('main').getByRole('link', { name: 'Service accounts' }).click();
    await expect(
      page.getByText('The service accounts cannot be read for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Service accounts, unavailable');
  });
});
