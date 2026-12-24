import { Browser, Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  syncAdvisory,
  test,
  whileAWaiverIsInForce,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const HELD = 'scenarios/register-held';
/** Two repositories that release what they hold, findings of the first being waived. */
const WAIVED = 'scenarios/register-waived';
const RELEASED = 'scenarios/register-released';

test.use({ refusals: ['403 GET /api/getting-started'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(administrator: Page, page: Page): Promise<string> {
  const name = `noor-${Date.now()}`;
  await administrator.goto('/supply/settings/principals');
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return name;
}

/** Declares the three repositories, the readers of the one that releases nothing being `readers`. */
function declared(readers: string): void {
  const release = `immutable;read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR}`;
  applyDeclaration(
    `${HELD};read=${readers};write=${OPERATOR},${WAIVED};${release},${RELEASED};${release}`,
  );
}

/** Pushes to each repository an artefact holding a package only the advisory returned affects. */
async function pushedToEach(page: Page): Promise<string> {
  const at = Date.now();
  const advisory = `SCENARIOS-REGISTER-${at}`;
  const affected = { name: `scenarios-register-${at}`, version: '1.0' };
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
  await pushedImage(page.request, OPERATOR, HELD, `held-${at}`, [affected]);
  await pushedImage(page.request, OPERATOR, WAIVED, `waived-${at}`, [affected]);
  await pushedImage(page.request, OPERATOR, RELEASED, `released-${at}`, [affected]);
  return advisory;
}

/** Reads Findings again until the row of `advisory` says what is held, released and waived. */
async function untilRowSays(
  page: Page,
  advisory: string,
  counts: { held: string; released: string; waived: string },
): Promise<void> {
  const cells = page.getByRole('row').filter({ hasText: advisory }).getByRole('cell');
  await expect(async () => {
    await page.goto('/supply/findings');
    await expect(cells).toHaveText(
      [
        'No severity stated No CVSS base score stated',
        counts.held,
        counts.released,
        'None published',
        counts.waived,
      ],
      { timeout: 2_000 },
    );
  }).toPass({ timeout: 60_000 });
}

test('an advisory’s row counts where it is held, where it is released and what is waived', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  declared(OPERATOR);
  const advisory = await pushedToEach(page);

  await whileAWaiverIsInForce(page, { repository: WAIVED, advisory, days: 7 }, async () => {
    await untilRowSays(page, advisory, {
      held: '3',
      released: '2',
      waived: '1 waived of 2 released',
    });
    await expectAccessible(page, 'Findings, an advisory held, released and waived');
  });
});

test('a reader of one repository is counted only what that repository holds', async ({
  page,
  browser,
}) => {
  test.setTimeout(180_000);
  const administrator = await signedInElsewhere(browser);
  const reader = await joined(administrator, page);
  declared(`${OPERATOR}+${reader}`);
  const advisory = await pushedToEach(administrator);
  await whileAWaiverIsInForce(
    administrator,
    { repository: WAIVED, advisory, days: 7 },
    async () => {
      await untilRowSays(administrator, advisory, {
        held: '3',
        released: '2',
        waived: '1 waived of 2 released',
      });

      await untilRowSays(page, advisory, {
        held: '1',
        released: '0',
        waived: '0 waived of 0 released',
      });
    },
  );
  await administrator.context().close();
});

/** The operator, signed in in a browser context of their own. */
async function signedInElsewhere(browser: Browser): Promise<Page> {
  const administrator = await (await browser.newContext()).newPage();
  await signedIn(administrator);
  return administrator;
}
