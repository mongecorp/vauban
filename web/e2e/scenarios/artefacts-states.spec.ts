import { Browser, Page } from '@playwright/test';
import {
  pushedImage,
  pushedImageOfUnknownComposition,
  pushedIndex,
  pushedReferrerAbout,
} from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, whileWorkIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/listed';
/** A repository where release notes are pushed as a referrer of the image they are about. */
const REFERRED = 'scenarios/referred';
const RELEASE_NOTES = 'application/vnd.example.release-notes';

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

/** The list's row for the artefact tagged `tag`. */
function row(page: Page, tag: string) {
  return page.getByRole('row').filter({ hasText: tag });
}

test('an address asking for a filter the list does not have says so, and clears it alone, focus on what is shown', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/artefacts?ecosystem=npm&verdict=retired');

  await expect(
    page.getByText('This address asks for a filter the list doesn’t have: verdict “retired”.'),
  ).toBeVisible();
  await expect(page.getByText(/^Showing/)).toBeHidden();
  await expectAccessible(page, 'Artefacts, a filter the list does not have');
  await page.getByRole('button', { name: 'Clear verdict' }).focus();
  await page.keyboard.press('Enter');

  const shown = page.getByText('Showing artefacts from npm, newest push first.');
  await expect(shown).toBeVisible();
  await expect(shown).toBeFocused();
  await expect(page).not.toHaveURL(/verdict=/);
});

test('a person who may read nothing is told nothing they may read was pushed, and where to get set up', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/artefacts');

  await expect(page.getByText('Nothing you may read has been pushed yet.')).toBeVisible();
  await expect(page.getByRole('main')).not.toContainText('docker');
  await expect(page.getByRole('main').getByRole('link', { name: 'Get set up' })).toHaveAttribute(
    'href',
    '/settings/tokens',
  );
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
        await page.goto('/artefacts');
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
    await page.goto('/artefacts');
    await expect(row(page, `pending-${at}`)).toContainText('Pending');
    await expectAccessible(page, 'Artefacts, a verdict in words on each row');
  });
});

test('a referrer judged on its own is listed, saying what it refers to and as what, with the way there', async ({
  page,
}) => {
  const tag = `about-${Date.now()}`;
  await signedIn(page);
  applyDeclaration(`${REFERRED};read=${OPERATOR};write=${OPERATOR}`);
  const image = await pushedImage(page.request, OPERATOR, REFERRED, tag, [
    { name: 'scenarios-referred-lib', version: '1.0' },
  ]);
  await pushedReferrerAbout(page.request, OPERATOR, REFERRED, image, RELEASE_NOTES);
  await page.goto('/artefacts');

  const said = page.getByText(`Refers to ${REFERRED}:${tag}, as ${RELEASE_NOTES}`);
  await expect(said).toBeVisible();
  await expectAccessible(page, 'Artefacts, a referrer listed');
  await said.getByRole('link', { name: `${REFERRED}:${tag}` }).click();

  await expect(page).toHaveURL(`/artefacts/${image}`);
});

test('each row says what kind of artefact it is: an image an OCI manifest, a multi-arch image an OCI index', async ({
  page,
}) => {
  const at = Date.now();
  await signedIn(page);
  applyDeclaration(`${REFERRED};read=${OPERATOR};write=${OPERATOR}`);
  const image = await pushedImage(page.request, OPERATOR, REFERRED, `amd64-${at}`, [
    { name: 'scenarios-referred-lib', version: '1.0' },
  ]);
  await pushedIndex(page.request, OPERATOR, REFERRED, `multi-${at}`, { amd64: image });
  await page.goto('/artefacts');

  await expect(row(page, `amd64-${at}`)).toContainText('OCI manifest');
  await expect(row(page, `multi-${at}`)).toContainText('OCI index');
  await expectAccessible(page, 'Artefacts, the kind of each');
});
