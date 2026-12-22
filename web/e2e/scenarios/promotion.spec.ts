import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, untilWorkHasCaughtUp } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const VAUBAN = process.env['VAUBAN_URL'] ?? '';
/** Where artefacts are pushed before they are promoted. */
const STAGING = 'scenarios/promotion-staging';
/** Where promotions go: policy is enforced there, and a tag once set never moves. */
const RELEASE = 'scenarios/promotion-release';
/** A repository anyone may read, which the remote below pulls through from. */
const ORIGIN = 'scenarios/promotion-origin';
/** A remote whose upstream is the repository above, as Vauban serves it. */
const MIRROR = 'scenarios/promotion-mirror';
/** A package no advisory of the scenarios' feed affects. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    [
      `${STAGING};read=${OPERATOR};write=${OPERATOR}`,
      `${RELEASE};immutable;read=${OPERATOR};promote=${OPERATOR};enforce`,
      `${ORIGIN};anonymous-read;read=${OPERATOR};write=${OPERATOR}`,
      `${MIRROR}=${VAUBAN}/${ORIGIN};read=${OPERATOR}`,
    ].join(','),
  );
}

/** Promotes `digest` from `from` into the release repository through its page, as `tag`. */
async function promoted(page: Page, digest: string, from: string, tag: string): Promise<void> {
  await untilWorkHasCaughtUp();
  await page.goto(`/supply/artefacts/${digest}`);
  const source = page
    .locator('div')
    .filter({ has: page.getByText(`From ${from}`, { exact: true }) })
    .last();
  await source.getByRole('button', { name: `Promote into ${RELEASE}` }).click();
  const dialog = page.getByRole('dialog', { name: `Promote from ${from} into ${RELEASE}?` });
  await dialog.getByLabel(`Tag in ${RELEASE}`).fill(tag);
  await dialog.getByRole('button', { name: 'Promote', exact: true }).click();
  await expect(page.getByText(`Promoted into ${RELEASE} as ${tag}.`)).toBeVisible({
    timeout: 30_000,
  });
  await expectAccessible(page, 'Artefact, promoted');
}

test('a single-platform image is promoted into an enforcing repository', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `single-${Date.now()}`, [
    CLEAN,
  ]);
  const tag = `single-${Date.now()}`;

  await promoted(page, digest, STAGING, tag);

  expect((await pulledManifest(page.request, OPERATOR, RELEASE, tag)).status).toBe(200);
});

test('an image pulled through a remote is promoted from it', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const source = `through-${Date.now()}`;
  const digest = await pushedImage(page.request, OPERATOR, ORIGIN, source, [CLEAN]);
  expect((await pulledManifest(page.request, OPERATOR, MIRROR, source)).status).toBe(200);
  const tag = `through-${Date.now()}`;

  await promoted(page, digest, MIRROR, tag);

  expect((await pulledManifest(page.request, OPERATOR, RELEASE, tag)).status).toBe(200);
});
