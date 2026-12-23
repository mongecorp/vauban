import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<string> {
  const name = `avery-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  await administrator.goto('/supply/settings/principals');
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return name;
}

test('a person who administers nothing is offered none of the administrator’s settings', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings');

  await expect(page.getByText('There is nothing here for you to set.')).toBeVisible();
  await expectAccessible(page, 'Settings, for a person who administers nothing');
});

test('a person who administers nothing is told there are no principals to administer', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/principals');

  await expect(page.getByText('There are no principals for you to administer.')).toBeVisible();
  await expectAccessible(page, 'Principals, not offered');
});

test('a person who administers nothing is told there are no feeds or destinations to read', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/feeds');

  await expect(
    page.getByText('This install offers no feeds or destinations to read.'),
  ).toBeVisible();
  await expectAccessible(page, 'Feeds, not offered');
});

test('a person who administers nothing is told there are no storage or cache signals to read', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/storage');

  await expect(
    page.getByText('This install offers no storage or cache signals to read.'),
  ).toBeVisible();
  await expectAccessible(page, 'Storage and cache, not offered');
});

test('a person who administers nothing is told there is nothing for them to set up', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/start');

  await expect(page.getByText('There is nothing for you to set up.')).toBeVisible();
  await expectAccessible(page, 'Get started, nothing to set up');
});

test('a person who administers nothing is told there is no audit record to read', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/audit');

  await expect(page.getByText('This install serves no audit record.')).toBeVisible();
  await expectAccessible(page, 'Audit, not offered');
});

test('a person who administers nothing finds what an advisory affects in the repositories they read', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Find affected' })
    .click();
  await page.getByRole('textbox').first().fill('SCENARIOS-POLICIES-1');
  await page.getByRole('textbox').first().press('Enter');

  await expect(page.getByRole('region', { name: 'What it affects' })).toHaveText(
    /Affected\s*0\s*Undetermined — cannot tell\s*0\s*Unaffected\s*0/,
  );
  await expectAccessible(page, 'Find affected, for a person who reads no repository');
});

test('a person who administers nothing is told there are no service accounts to administer', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/settings/service-accounts');

  await expect(
    page.getByText('There are no service accounts for you to administer.'),
  ).toBeVisible();
  await expectAccessible(page, 'Service accounts, not offered');
});
