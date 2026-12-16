import { Browser, Page } from '@playwright/test';
import { pushedImage, pushedImageOfUnknownComposition } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, whileWorkIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/listed';

test.use({
  refusals: ['400 GET /api/artefacts', '403 GET /api/getting-started'],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<void> {
  const name = `sky-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await signedIn(administrator);
  await administrator.goto('/supply/settings/principals');
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
}

/** The list's row for the artefact tagged `tag`. */
function row(page: Page, tag: string) {
  return page.getByRole('row').filter({ hasText: tag });
}

test('a list asked for by an address it cannot answer is refused in the server’s words', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/artefacts?verdict=retired');

  await expect(page.getByRole('alert')).toContainText(
    'Name a known ecosystem, verdict and composition',
  );
  await expectAccessible(page, 'Artefacts, a list refused');
});

test('a person who may read nothing is told nothing they may read was pushed, and how to', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/supply/artefacts');

  await expect(
    page.getByText('Nothing you may read has been pushed yet. Log in, then push an image:'),
  ).toBeVisible();
  await expectAccessible(page, 'Artefacts, nothing pushed yet');
});

test('each row says its verdict in words: compliant, non-compliant or pending', async ({
  page,
}) => {
  test.setTimeout(120_000);
  const at = Date.now();
  await signedIn(page);
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
  await pushedImage(page.request, OPERATOR, ENFORCED, `clean-${at}`, [
    { name: 'scenarios-listed-lib', version: '1.0' },
  ]);
  await pushedImageOfUnknownComposition(page.request, OPERATOR, ENFORCED, `unknown-${at}`);
  await expect
    .poll(
      async () => {
        await page.goto('/supply/artefacts');
        return [
          await row(page, `clean-${at}`).innerText(),
          await row(page, `unknown-${at}`).innerText(),
        ].join(' | ');
      },
      { timeout: 60_000 },
    )
    .toMatch(/Compliant.* \| .*Non-compliant/s);
  await whileWorkIsStopped(async () => {
    await pushedImage(page.request, OPERATOR, ENFORCED, `pending-${at}`, [
      { name: 'scenarios-listed-lib', version: '2.0' },
    ]);
    await page.goto('/supply/artefacts');
    await expect(row(page, `pending-${at}`)).toContainText('Pending');
    await expectAccessible(page, 'Artefacts, a verdict in words on each row');
  });
});
