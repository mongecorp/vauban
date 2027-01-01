import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  expectAccessible,
  listenForAnnouncements,
  test,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/waivers';
/** The CVE tests/scenarios/advisories gives the scenarios, its record, and the package it affects. */
const CVE = 'CVE-2099-20001';
const RECORD = 'SCENARIOS-POLICIES-1';
const VULNERABLE = { name: 'scenarios-policies-lib', version: '2.0' };
const PURL = 'pkg:deb/debian/scenarios-policies-lib@2.0?distro=debian-12';

test('a person waives a finding of an artefact once shown what it suppresses, then revokes it, kept for audit', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, REPOSITORY, `waivers-${Date.now()}`, [
    VULNERABLE,
  ]);
  await expect
    .poll(
      async () => {
        const answer = await page.request.get(`/api/advisories/${CVE}/affected`);
        const body = (await answer.json()) as { affected: { artefacts: { digest: string }[] } };
        return body.affected.artefacts.map((artefact) => artefact.digest);
      },
      { timeout: 120_000 },
    )
    .toContain(digest);

  await page.goto(`/artefacts/${digest}`);
  await page.getByRole('tab', { name: /^Findings/ }).click();
  await expect(page.getByRole('tabpanel').getByText(RECORD, { exact: true })).toBeVisible();
  await page.getByRole('tab', { name: 'Waivers' }).click();
  await expect(page.getByRole('tabpanel').getByText('No waiver covers it.')).toBeVisible();

  await page
    .getByRole('navigation', { name: 'Vauban' })
    .getByRole('link', { name: /^Waivers/ })
    .click();
  await page.getByRole('button', { name: 'Grant a waiver' }).click();
  await page.getByLabel('Repository (required)').selectOption(REPOSITORY);
  await page.getByLabel('Advisory (required)').fill(RECORD);
  await page.getByLabel('Artefact digest (required)').fill(digest);
  await page.getByLabel('Component purl (required)').fill(PURL);
  await page.getByLabel('Justification (required)').fill('The service never loads the library.');
  await page.getByRole('button', { name: 'Review' }).click();
  await expect(page.getByText('It would suppress 1 finding.')).toBeVisible();
  await expectAccessible(page, 'the review of a waiver');
  await page.getByRole('button', { name: 'Grant waiver' }).click();

  const inForce = page.getByRole('region', { name: 'Waivers in force' });
  await expect(inForce).toContainText(RECORD);
  await expectAccessible(page, 'Waivers, one in force');
  await page.goto(`/artefacts/${digest}`);
  await page.getByRole('tab', { name: 'Waivers' }).click();
  await expect(page.getByRole('tabpanel').getByText(RECORD)).toBeVisible();
  await expect(page.getByRole('tabpanel').getByText('No waiver covers it.')).toBeHidden();

  await page
    .getByRole('navigation', { name: 'Vauban' })
    .getByRole('link', { name: /^Waivers/ })
    .click();
  await page.getByRole('button', { name: `Revoke the waiver of ${RECORD}` }).click();
  const asking = page.getByRole('dialog', { name: `Revoke the waiver of ${RECORD}` });
  await expectAccessible(page, 'Waivers, asked before revoking one');
  await asking.getByRole('button', { name: 'Revoke waiver' }).click();
  await expect(toasts(page)).toHaveText(`The waiver of ${RECORD} is revoked.`);
  await expect(toasts(page)).toBeInViewport({ ratio: 1 });
  await page.getByRole('tab', { name: /^Ended/ }).click();
  const ended = page.getByRole('region', { name: 'Waivers ended' });
  await expect(ended).toContainText(RECORD);
  await expect(ended.getByText(/revoked \d{4}-\d{2}-\d{2}/).first()).toBeVisible();
  await expectAccessible(page, 'Waivers, one revoked');
  await page.goto(`/artefacts/${digest}`);
  await page.getByRole('tab', { name: 'Waivers' }).click();
  await expect(page.getByRole('tabpanel').getByText('No waiver covers it.')).toBeVisible();
});

test('a person grants a waiver from the keyboard alone, told what changes and never losing their place', async ({
  page,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR}`);
  await page.goto('/waivers');
  await page.getByRole('button', { name: 'Grant a waiver' }).click();
  await page.getByLabel('Repository (required)').selectOption(REPOSITORY);
  await page.getByLabel('Advisory (required)').fill(RECORD);
  await page.getByLabel('Artefact digest (required)').fill(`sha256:${'0'.repeat(51)}${Date.now()}`);
  await page.getByLabel('Component purl (required)').fill(PURL);
  await page.getByLabel('Justification (required)').fill('The service never loads the library.');
  await listenForAnnouncements(page);

  await page.getByRole('button', { name: 'Review' }).press('Enter');

  await expect(page.getByRole('button', { name: 'Grant waiver' })).toBeFocused();
  await expect.poll(() => announced(page)).toContain('It would suppress no finding.');

  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Change it' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('button', { name: 'Review' })).toBeFocused();

  await page.keyboard.press('Enter');
  await expect(page.getByRole('button', { name: 'Grant waiver' })).toBeFocused();
  await page.keyboard.press('Enter');

  await expect(page.getByRole('heading', { name: 'Waivers', level: 1 })).toBeFocused();
  await expect.poll(() => announced(page)).toContain('Waiver granted.');
  await expectAccessible(page, 'Waivers, one just granted');
});
