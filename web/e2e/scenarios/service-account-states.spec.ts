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

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/automation';

test.use({ refusals: ['403 POST /api/service-accounts', '409 POST /api/service-accounts'] });

/** Opens Service accounts from Settings, as an administrator does. */
async function opened(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings');
  await page.getByRole('main').getByRole('link', { name: 'Service accounts' }).click();
  await expect(page.getByRole('button', { name: 'Create service account' })).toBeVisible();
}

/** Creates a service account named for the scenario alone; answers its name. */
async function created(page: Page): Promise<string> {
  const name = `ci-${Date.now()}`;
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create service account' }).click();
  await expect(page.getByRole('region', { name })).toContainText('No token yet.');
  return name;
}

test('an administrator creates a service account, issues it a narrowed token shown once, and revokes it', async ({
  page,
}) => {
  await opened(page);
  const name = await created(page);
  applyDeclaration(`${REPOSITORY};read=${name};write=${name}`);
  await page.reload();
  const account = page.getByRole('region', { name });

  await account.getByRole('button', { name: `Issue a token to ${name}` }).click();
  await account.getByLabel('Token name (required)').fill('pipeline');
  await account.getByLabel(`read on ${REPOSITORY}`).check();
  await expectAccessible(page, 'Service accounts, issuing a token');
  await account.getByRole('button', { name: 'Issue token' }).click();

  await expect(account).toContainText(`${name} / pipeline — shown once, here, now`);
  await expect(account.getByRole('listitem')).toContainText(`read on ${REPOSITORY}`);
  await expectAccessible(page, 'Service accounts, a token shown once');

  await account.getByRole('button', { name: 'Revoke pipeline' }).click();
  await expect(account.getByRole('listitem')).toContainText('kept for audit');
  await expect(page.getByText('Revoked pipeline.')).toBeVisible();
});

test('a token for a service account granted nothing is said to reach nothing', async ({ page }) => {
  await opened(page);
  const name = await created(page);

  await page.getByRole('button', { name: `Issue a token to ${name}` }).click();

  await expect(
    page.getByText(`${name} is granted nothing yet, so a token would reach nothing.`),
  ).toBeVisible();
  await expectAccessible(page, 'Service accounts, issuing to an account granted nothing');
});

test('a service account’s name already held is refused beside the name', async ({ page }) => {
  await opened(page);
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
