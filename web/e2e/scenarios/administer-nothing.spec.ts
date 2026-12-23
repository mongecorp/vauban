import { Browser, Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, syncAdvisory, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository the person is given to read, and one they are not. */
const READ = 'scenarios/affected-read';
const UNREAD = 'scenarios/affected-unread';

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
  test.setTimeout(180_000);
  const reader = await joined(browser, page);
  const administrator = await signedInElsewhere(browser);
  applyDeclaration(
    `${READ};read=${OPERATOR}+${reader};write=${OPERATOR},${UNREAD};read=${OPERATOR};write=${OPERATOR}`,
  );
  const { advisory, read, unread } = await affectedInEach(administrator);
  await untilAffected(administrator, advisory, [read, unread]);
  await administrator.context().close();

  await page.goto('/supply');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Find affected' })
    .click();
  await page.getByRole('textbox').first().fill(advisory);
  await page.getByRole('textbox').first().press('Enter');

  await expect(page.locator(`a[href="/supply/artefacts/${read}"]`)).toBeVisible();
  await expect(page.locator(`a[href="/supply/artefacts/${unread}"]`)).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'What it affects' })).toContainText(
    /Affected\s*1\b/,
  );
  await expectAccessible(page, 'Find affected, for a reader of one repository');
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

/** The operator, signed in in a browser context of their own. */
async function signedInElsewhere(browser: Browser): Promise<Page> {
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  return administrator;
}

/** Pushes to each repository an image holding a package only the advisory returned affects. */
async function affectedInEach(
  administrator: Page,
): Promise<{ advisory: string; read: string; unread: string }> {
  const at = Date.now();
  const advisory = `SCENARIOS-AFFECTED-${at}`;
  const affected = { name: `scenarios-affected-${at}`, version: '1.0' };
  syncAdvisory({
    id: advisory,
    modified: new Date().toISOString(),
    summary: `A flaw in ${affected.name}.`,
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: affected.name },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  const read = await pushedImage(administrator.request, OPERATOR, READ, `read-${at}`, [affected]);
  const unread = await pushedImage(administrator.request, OPERATOR, UNREAD, `unread-${at}`, [
    affected,
  ]);
  return { advisory, read, unread };
}

/** Reads what `advisory` affects again until every one of `digests` is listed. */
async function untilAffected(page: Page, advisory: string, digests: string[]): Promise<void> {
  await expect(async () => {
    await page.goto(`/supply/affected/${advisory}`);
    for (const digest of digests) {
      await expect(page.locator(`a[href="/supply/artefacts/${digest}"]`)).toBeVisible({
        timeout: 2_000,
      });
    }
  }).toPass({ timeout: 120_000 });
}
