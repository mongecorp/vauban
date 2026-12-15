import { Page } from '@playwright/test';
import { pulledManifest, pushedImage, pushedImageOfUnknownComposition } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/judged';
/** A package no advisory the scenarios seed names. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };

async function signedInWithEnforcedRepository(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
}

/** The artefact's holding in the enforced repository, as the artefact page lists it. */
function holding(page: Page) {
  return page
    .getByRole('region', { name: /^In \d+ repositor/ })
    .getByRole('listitem')
    .filter({ hasText: ENFORCED });
}

test('an artefact pushed with no finding into an enforcing repository is judged before its first pull', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedInWithEnforcedRepository(page);
  const digest = await pushedImage(page.request, OPERATOR, ENFORCED, `clean-${Date.now()}`, [
    CLEAN,
  ]);

  await expect
    .poll(
      async () => {
        await page.goto(`/supply/artefacts/${digest}`);
        return holding(page).innerText();
      },
      { timeout: 60_000 },
    )
    .toContain('Compliant');
  await expect(holding(page)).toContainText(/As of advisory set \d+, policy version \d+/);
  await expectAccessible(page, 'an artefact judged compliant');
  expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(200);
});

test('an artefact of unknown composition is judged and refused under the rule that asks for a known one', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedInWithEnforcedRepository(page);
  const digest = await pushedImageOfUnknownComposition(
    page.request,
    OPERATOR,
    ENFORCED,
    `unknown-${Date.now()}`,
  );

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status, {
      timeout: 60_000,
    })
    .toBe(403);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(holding(page)).toContainText(/As of advisory set \d+, policy version \d+/);
  await expectAccessible(page, 'an artefact of unknown composition, refused');
});
